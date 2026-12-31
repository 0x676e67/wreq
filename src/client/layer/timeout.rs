//! Middleware for setting a timeout on the response.

pub mod body;
mod future;

use std::{
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response};
use tower::{BoxError, Layer, Service};

use self::future::ResponseFuture;
use crate::{
    Body,
    config::{RequestConfig, impl_request_config_value},
    rt::{DynRuntime, Timer as _},
};

/// Request total and read timeouts.
#[derive(Clone, Copy, Default)]
pub struct Timeouts {
    read_timeout: Option<Duration>,
    total_timeout: Option<Duration>,
}

impl Timeouts {
    /// Sets the read timeout.
    #[inline]
    pub fn read_timeout(&mut self, read_timeout: Duration) -> &mut Self {
        self.read_timeout = Some(read_timeout);
        self
    }

    /// Sets the total timeout.
    #[inline]
    pub fn total_timeout(&mut self, total_timeout: Duration) -> &mut Self {
        self.total_timeout = Some(total_timeout);
        self
    }
}

impl_request_config_value!(Timeouts);

/// [`Layer`] that applies a [`Timeout`] middleware to a service.
// This layer allows you to set a total timeout and a read timeout for requests.
#[derive(Clone)]
pub struct TimeoutLayer {
    runtime: DynRuntime,
    timeouts: RequestConfig<Timeouts>,
}

impl TimeoutLayer {
    /// Create a new [`TimeoutLayer`].
    pub fn new(runtime: DynRuntime, timeouts: Timeouts) -> Self {
        TimeoutLayer {
            runtime,
            timeouts: RequestConfig::new(timeouts),
        }
    }
}

impl<S> Layer<S> for TimeoutLayer {
    type Service = Timeout<S>;

    #[inline(always)]
    fn layer(&self, service: S) -> Self::Service {
        Timeout {
            inner: service,
            runtime: self.runtime.clone(),
            timeouts: self.timeouts,
        }
    }
}

/// Middleware that applies request and response-body timeouts to a [`Service`].
#[derive(Clone)]
pub struct Timeout<T> {
    inner: T,
    runtime: DynRuntime,
    timeouts: RequestConfig<Timeouts>,
}

impl<ReqBody, ResBody, S> Service<Request<ReqBody>> for Timeout<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>, Error = BoxError>,
    ResBody: http_body::Body + Send + Sync + 'static,
    ResBody::Data: Into<Bytes>,
    ResBody::Error: Into<BoxError>,
{
    type Response = Response<Body>;
    type Error = BoxError;
    type Future = ResponseFuture<S::Future>;

    #[inline(always)]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    #[inline(always)]
    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let (total_timeout, read_timeout) = fetch_timeouts(&self.timeouts, req.extensions());
        ResponseFuture {
            fut: self.inner.call(req),
            runtime: self.runtime.clone(),
            read_timeout,
            read_timeout_fut: read_timeout.map(|timeout| self.runtime.sleep(timeout)),
            total_timeout_fut: total_timeout.map(|timeout| self.runtime.sleep(timeout)),
        }
    }
}

fn fetch_timeouts(
    opts: &RequestConfig<Timeouts>,
    extensions: &http::Extensions,
) -> (Option<Duration>, Option<Duration>) {
    match (opts.as_ref(), opts.fetch(extensions)) {
        (Some(opts), Some(request_opts)) => (
            request_opts.total_timeout.or(opts.total_timeout),
            request_opts.read_timeout.or(opts.read_timeout),
        ),
        (Some(opts), None) => (opts.total_timeout, opts.read_timeout),
        (None, Some(opts)) => (opts.total_timeout, opts.read_timeout),
        (None, None) => (None, None),
    }
}

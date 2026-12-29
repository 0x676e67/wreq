//! Middleware for `Expect: 100-continue` requests.

mod body;

use std::{
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use http::{HeaderMap, Request, Response, StatusCode, header::EXPECT};
use http_body::Body as _;
use pin_project_lite::pin_project;
use tower::{Layer, Service};

pub use self::body::ResponseBody;
use self::body::{Gate, GatedBody};
use crate::{Body, config::RequestConfig, rt::Timer};

/// Config key for how long to hold the request body.
#[derive(Clone, Copy)]
pub(crate) struct ExpectContinueTimeout;

impl_request_config_value!(ExpectContinueTimeout, Duration);

/// [`Layer`] that applies an [`ExpectContinue`] middleware to a service.
#[derive(Clone)]
pub struct ExpectContinueLayer {
    timer: Timer,
    timeout: RequestConfig<ExpectContinueTimeout>,
}

impl ExpectContinueLayer {
    /// Create a new [`ExpectContinueLayer`].
    pub fn new(timer: Timer, timeout: Option<Duration>) -> Self {
        ExpectContinueLayer {
            timer,
            timeout: RequestConfig::new(timeout),
        }
    }
}

impl<S> Layer<S> for ExpectContinueLayer {
    type Service = ExpectContinue<S>;

    #[inline(always)]
    fn layer(&self, inner: S) -> Self::Service {
        ExpectContinue {
            inner,
            timer: self.timer.clone(),
            timeout: self.timeout,
        }
    }
}

/// Middleware that holds the request body until the server asks for it.
#[derive(Clone)]
pub struct ExpectContinue<S> {
    inner: S,
    timer: Timer,
    timeout: RequestConfig<ExpectContinueTimeout>,
}

impl<S, ResBody> Service<Request<Body>> for ExpectContinue<S>
where
    S: Service<Request<Body>, Response = Response<ResBody>>,
{
    type Response = Response<ResponseBody<ResBody>>;
    type Error = S::Error;
    type Future = ResponseFuture<S::Future>;

    #[inline(always)]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        let timeout = self
            .timeout
            .fetch(req.extensions())
            .copied()
            .filter(|_| expects_continue(req.headers()) && !req.body().is_end_stream());

        let gate = timeout.map(|timeout| {
            let gate = Gate::new();

            let on_continue = gate.clone();
            netty::ext::on_informational(&mut req, move |res| {
                if res.status() == StatusCode::CONTINUE {
                    on_continue.open();
                }
            });

            let body = std::mem::take(req.body_mut());
            *req.body_mut() = Body::wrap(GatedBody::new(
                body,
                gate.clone(),
                self.timer.clone(),
                timeout,
            ));
            gate
        });

        ResponseFuture {
            fut: self.inner.call(req),
            gate,
        }
    }
}

fn expects_continue(headers: &HeaderMap) -> bool {
    headers
        .get(EXPECT)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"100-continue"))
}

pin_project! {
    /// Response future for [`ExpectContinue`].
    pub struct ResponseFuture<Fut> {
        #[pin]
        fut: Fut,
        gate: Option<Gate>,
    }
}

impl<Fut, ResBody, E> Future for ResponseFuture<Fut>
where
    Fut: Future<Output = Result<Response<ResBody>, E>>,
{
    type Output = Result<Response<ResponseBody<ResBody>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let res = ready!(this.fut.poll(cx))?;
        let refused = this.gate.take().and_then(Gate::refuse);
        Poll::Ready(Ok(res.map(|body| ResponseBody::new(body, refused))))
    }
}

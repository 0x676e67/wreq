use std::{
    sync::Arc,
    task::{Context, Poll},
};

use futures_util::future::{self, Either, Ready};
use http::{HeaderMap, Request, Response, Uri};
use tower::{Layer, Service};

use crate::{
    Error,
    config::{RequestConfig, impl_request_config_value},
    ext::UriExt,
    header::OrigHeaderMap,
};

/// Marker key for the per-request toggle controlling whether client default headers apply.
///
/// Stored in [`http::Extensions`] via [`RequestConfig<DefaultHeaders>`] with value type `bool`.
#[derive(Clone, Copy)]
pub(crate) struct DefaultHeaders;

/// Shared configuration applied by [`ConfigService`] to every outgoing request.
///
/// Holds the `https_only` flag, client default headers, and [`RequestConfig`] defaults for
/// original header preservation and default-header injection.
struct Config {
    https_only: bool,
    headers: HeaderMap,
    orig_headers: RequestConfig<OrigHeaderMap>,
    default_headers: RequestConfig<DefaultHeaders>,
}

/// Tower [`Layer`] that wraps an HTTP service in [`ConfigService`].
///
/// Shares the immutable [`Config`] across every wrapped service instance.
pub struct ConfigServiceLayer {
    config: Arc<Config>,
}

/// Middleware service that validates URI schemes and applies client default headers.
///
/// Also forwards any configured [`OrigHeaderMap`] into request extensions for wire-level
/// header casing and ordering preservation.
#[derive(Clone)]
pub struct ConfigService<S> {
    inner: S,
    config: Arc<Config>,
}

// ===== impl DefaultHeaders =====

impl_request_config_value!(DefaultHeaders, bool);

// ===== impl ConfigServiceLayer =====

impl ConfigServiceLayer {
    /// Creates a new [`ConfigServiceLayer`].
    #[must_use]
    pub fn new(https_only: bool, headers: HeaderMap, orig_headers: OrigHeaderMap) -> Self {
        let orig_headers = (!orig_headers.is_empty()).then_some(orig_headers);
        ConfigServiceLayer {
            config: Arc::new(Config {
                https_only,
                headers,
                orig_headers: RequestConfig::new(orig_headers),
                default_headers: RequestConfig::new(true),
            }),
        }
    }
}

impl<S> Layer<S> for ConfigServiceLayer {
    type Service = ConfigService<S>;

    #[inline(always)]
    fn layer(&self, inner: S) -> Self::Service {
        ConfigService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// Checks the URI against the client's scheme policy.
pub(in crate::client) fn validate_scheme(uri: &Uri, https_only: bool) -> crate::Result<()> {
    if uri.is_https() || (!https_only && uri.is_http()) {
        Ok(())
    } else {
        Err(Error::uri_bad_scheme(uri.clone()))
    }
}

// ===== impl ConfigService =====

impl<ReqBody, ResBody, S> Service<Request<ReqBody>> for ConfigService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone,
    S::Error: From<Error>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Either<S::Future, Ready<Result<Self::Response, Self::Error>>>;

    #[inline(always)]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        if let Err(err) = validate_scheme(req.uri(), self.config.https_only) {
            std::hint::cold_path();
            // Drop the ready service to release any permit reserved by poll_ready.
            self.inner = self.inner.clone();
            return Either::Right(future::err(err.into()));
        }

        if !self.config.headers.is_empty()
            && self
                .config
                .default_headers
                .fetch(req.extensions())
                .copied()
                .unwrap_or_default()
        {
            // Request headers take precedence, including repeated values.
            let headers = req.headers_mut();
            let request_headers = std::mem::replace(headers, self.config.headers.clone());
            crate::util::replace_headers(headers, request_headers);
        }

        // store the original headers in request extensions
        if let Some(orig_headers) = self.config.orig_headers.take(req.extensions_mut()) {
            netty::ext::on_preserve_header(&mut req, orig_headers);
        }

        Either::Left(self.inner.call(req))
    }
}

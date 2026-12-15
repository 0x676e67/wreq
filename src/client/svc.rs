//! Low-level Tower service for request preparation, pool checkout, and unsent retries.
//!
//! [`Client`] prepares the connection config and pool key once, then checks out a sender
//! and applies the negotiated protocol and cookies. Unsent retries reuse the prepared
//! request without cloning its body.

mod dispatch;
mod retry;
#[cfg(test)]
mod tests;

#[cfg(feature = "cookies")]
use std::sync::Arc;
use std::{
    future::Future,
    mem,
    pin::Pin,
    task::{Context, Poll},
};

use http::{Method, Response, Uri, uri::Scheme};
use netty::body::Incoming;
use tower::{BoxError, Service};

use self::{
    dispatch::Dispatch,
    retry::{Attempt, Retry},
};
use super::{
    error::{self, ErrorKind},
    layer::config::validate_scheme,
    pool, proto, upgrade,
};
#[cfg(feature = "cookies")]
use crate::cookie::CookieStore;
use crate::{
    Body, Version,
    config::{ConnectConfig, RequestConfig},
    conn::{self, Conn, Mode, Unnameable},
    ext::{RequestUri, UriExt},
    reuse,
    rt::{DynRuntime, Executor, Timer},
};

/// Client-wide settings assembled by [`ClientBuilder`](crate::ClientBuilder) to construct
/// the low-level [`Client`] service.
#[derive(Default)]
pub(super) struct Config {
    pub(super) https_only: bool,
    pub(super) response_uri: bool,
    pub(super) version: Option<Version>,
    pub(super) config: ConnectConfig,
    pub(super) conn_config: conn::Config,
    pub(super) pool_config: pool::Config,
    #[cfg(feature = "cookies")]
    pub(super) cookie_store: Option<Arc<dyn CookieStore>>,
}

/// Internal HTTP service beneath [`crate::Client`].
///
/// Prepares requests once, checks out pooled senders, applies cookies and protocol
/// reconciliation, and retries unsent failures without cloning bodies.
pub(super) struct Client<C = conn::ConnectService, R = DynRuntime> {
    pool: pool::Pool<reuse::Key, C, R>,
    https_only: bool,
    response_uri: bool,
    version: RequestConfig<Version>,
    config: RequestConfig<ConnectConfig>,
    #[cfg(feature = "cookies")]
    cookie_store: RequestConfig<Arc<dyn CookieStore>>,
}

/// Keeps dispatch inline in the outer `Pending` box and defers preparation errors to first poll.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(super) enum ResponseFuture<F> {
    Pending { retry: F, response_uri: bool },
    Error(Option<BoxError>),
}

/// Resolves the effective version after request overrides and client defaults.
fn connection_mode(version: Option<Version>) -> Result<Mode, error::Error> {
    match version {
        None => Ok(Mode::Auto),
        Some(Version::HTTP_10 | Version::HTTP_11) => Ok(Mode::Http1),
        #[cfg(feature = "http2")]
        Some(Version::HTTP_2) => Ok(Mode::Http2),
        #[cfg(feature = "http3")]
        Some(Version::HTTP_3) => Ok(Mode::Http3),
        Some(_unsupported) => {
            warn!("Request has unsupported version: {:?}", _unsupported);
            Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion))
        }
    }
}

// ===== impl Client =====

impl Client {
    /// Builds the default connector, connection pool, and HTTP request service.
    pub(super) fn new(
        runtime: DynRuntime,
        Config {
            https_only,
            response_uri,
            version,
            config,
            conn_config,
            pool_config,
            #[cfg(feature = "cookies")]
            cookie_store,
        }: Config,
    ) -> crate::Result<Self> {
        let connector = conn::Connect::new(runtime.clone(), conn_config, &config)?;
        let proto = proto::Builder::new(runtime.clone(), &config);
        let pool = pool::Pool::new(connector, runtime, pool_config, proto);
        Ok(Self {
            pool,
            https_only,
            response_uri,
            version: RequestConfig::new(version),
            config: RequestConfig::new(config),
            #[cfg(feature = "cookies")]
            cookie_store: RequestConfig::new(cookie_store),
        })
    }
}

impl<C, R> Client<C, R> {
    /// Validates `request` and freezes its pool key and connection config before dispatch.
    ///
    /// Redirect hops and user-level retries pass through here again.
    fn prepare(&self, request: &mut http::Request<Body>) -> Result<Dispatch<C, R>, BoxError> {
        // Reject unsupported wire versions and HTTP/1.0 CONNECT (RFC 9110 §9.3.6):
        // https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6
        if request.version() == Version::HTTP_10 && request.method() == Method::CONNECT {
            warn!("CONNECT is not allowed for HTTP/1.0");
            return Err(error::Error::from_kind(ErrorKind::UserUnsupportedRequestMethod).into());
        }
        connection_mode(Some(request.version()))?;

        // Content and exchange layers can forward an authority-form CONNECT target.
        if request.method() == Method::CONNECT
            && request.uri().scheme().is_none()
            && let Some(authority) = request.uri().authority()
        {
            let scheme = if authority.port_u16() == Some(443) {
                Scheme::HTTPS
            } else {
                Scheme::HTTP
            };
            *request.uri_mut() = Uri::builder()
                .scheme(scheme)
                .authority(authority.clone())
                .path_and_query("/")
                .build()
                .map_err(|source| error::Error::new(ErrorKind::UserAbsoluteUriRequired, source))?;
        }

        // Strip URI userinfo before taking the origin (RFC 9110 §4.2.4):
        // https://www.rfc-editor.org/rfc/rfc9110#section-4.2.4
        if request
            .uri()
            .authority()
            .is_some_and(|authority| authority.as_str().contains('@'))
        {
            request.uri_mut().set_userinfo("", None);
        }

        // Extract per-request upgrade and version overrides before building the connection request.
        let extensions = request.extensions_mut();
        let upgrade = RequestConfig::<upgrade::Upgrade>::default().remove(extensions);
        let requested = self.version.remove(extensions);

        let adaptive = match upgrade {
            Some(ref upgrade) => {
                upgrade.validate_request(request.method(), request.version(), requested)?
            }
            None => false,
        };

        // Resolve the request override or client default for adaptive probing and dispatch.
        let is_https = request.uri().is_https();
        let selected = requested.or(self.version.as_ref().copied());
        let probe = match requested {
            // A request-level HTTPS preference negotiates unless the client requires HTTP/2.
            #[cfg(feature = "http2")]
            Some(Version::HTTP_2)
                if is_https && self.version.as_ref() != Some(&Version::HTTP_2) =>
            {
                Mode::Auto
            }
            _ => connection_mode(selected)?,
        };

        // Adaptive handshakes probe the original pool but only dial HTTP/1.1.
        let mode = if adaptive { Mode::Http1 } else { probe };

        // Re-check HTTP/1.0 CONNECT after applying `Version::HTTP_10` config overrides.
        let http10 = !adaptive && selected == Some(Version::HTTP_10);
        if http10 && request.method() == Method::CONNECT {
            warn!("CONNECT is not allowed for HTTP/1.0");
            return Err(error::Error::from_kind(ErrorKind::UserUnsupportedRequestMethod).into());
        }

        // Normalize the request target to its scheme://authority origin for dialing and pooling.
        let uri = request.uri();
        let origin = uri.origin().map_err(|source| {
            debug!("Client requires absolute-form URIs, received: {uri:?}");
            error::Error::new(ErrorKind::UserAbsoluteUriRequired, source)
        })?;
        validate_scheme(uri, self.https_only)?;

        // HTTP/3 has no cleartext form; an https-to-http redirect also ends here (RFC 9114 §3.1):
        // https://www.rfc-editor.org/rfc/rfc9114#section-3.1
        #[cfg(feature = "http3")]
        if mode == Mode::Http3 && !is_https {
            warn!("HTTP/3 requires an https URI");
            return Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion)
                .with_context("HTTP/3 requires an https URI")
                .into());
        }

        // Keep the HTTP/1 wire version for ALPN fallback. Multiplexed senders replace it.
        if http10 {
            *request.version_mut() = Version::HTTP_10;
        } else if requested.is_some() && matches!(mode, Mode::Auto | Mode::Http1) {
            *request.version_mut() = Version::HTTP_11;
        }

        // Merge per-request connection options over client defaults and freeze the pool key.
        let config = self
            .config
            .remove(request.extensions_mut())
            .unwrap_or_default()
            .with_base(self.config.as_ref());
        let target = conn::Request::new(origin, mode, config);
        let plan = upgrade::Plan::new(
            upgrade,
            &target,
            self.pool.is_enabled().then_some(probe),
            is_https,
            request.body(),
        )?;
        Ok(Dispatch {
            #[cfg(feature = "cookies")]
            cookie_store: self.cookie_store.fetch(request.extensions()).cloned(),
            pool: self.pool.clone(),
            target,
            plan,
        })
    }
}

impl<C, R> Clone for Client<C, R> {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
            https_only: self.https_only,
            response_uri: self.response_uri,
            version: self.version,
            config: self.config.clone(),
            #[cfg(feature = "cookies")]
            cookie_store: self.cookie_store.clone(),
        }
    }
}

impl<C, R> Service<http::Request<Body>> for Client<C, R>
where
    C: Service<Unnameable, Response = Conn, Error = BoxError, Future: Send + 'static>
        + Clone
        + Send
        + Sync
        + 'static,
    R: Executor + Timer + Clone + 'static,
{
    type Response = Response<Incoming>;
    type Error = BoxError;
    type Future = ResponseFuture<Retry<Dispatch<C, R>>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut request: http::Request<Body>) -> Self::Future {
        match self.prepare(&mut request) {
            Ok(dispatch) => ResponseFuture::Pending {
                retry: Retry::new(request, dispatch),
                response_uri: self.response_uri,
            },
            Err(error) => ResponseFuture::Error(Some(error)),
        }
    }
}

// ===== impl ResponseFuture =====

impl<A> Future for ResponseFuture<Retry<A>>
where
    A: Attempt<Output = Response<Incoming>> + Unpin,
    A::State: Unpin,
{
    type Output = Result<Response<Incoming>, BoxError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            Self::Pending {
                retry,
                response_uri,
            } => Pin::new(&mut *retry).poll(cx).map_ok(|mut res| {
                if *response_uri {
                    res.extensions_mut()
                        .insert(RequestUri(mem::take(&mut retry.uri)));
                }
                res
            }),
            Self::Error(error) => match error.take() {
                Some(error) => Poll::Ready(Err(error)),
                None => Poll::Pending,
            },
        }
    }
}

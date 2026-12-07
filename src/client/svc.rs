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
    pin::Pin,
    task::{Context, Poll},
};

use http::{Method, Response};
use netty::body::Incoming;
use tower::{BoxError, Service};

use self::{dispatch::Dispatch, retry::Retry};
use super::{
    error::{self, ErrorKind},
    pool, proto, upgrade,
};
#[cfg(feature = "cookies")]
use crate::cookie::CookieStore;
use crate::{
    Body, Version,
    config::{ConnectConfig, RequestConfig},
    conn::{self, Conn, Unnameable},
    ext::UriExt,
    reuse,
    rt::{DynRuntime, Executor, Timer},
};

/// Client-wide settings assembled by [`ClientBuilder`](crate::ClientBuilder) to construct
/// the low-level [`Client`] service.
#[derive(Default)]
pub(super) struct Config {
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
    version: RequestConfig<Version>,
    config: RequestConfig<ConnectConfig>,
    #[cfg(feature = "cookies")]
    cookie_store: RequestConfig<Arc<dyn CookieStore>>,
}

/// Keeps dispatch inline in the outer `Pending` box and defers preparation errors to first poll.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(super) enum ResponseFuture<F> {
    Pending(F),
    Error(Option<error::Error>),
}

// ===== impl Client =====

impl Client {
    /// Builds the default connector, connection pool, and HTTP request service.
    pub(super) fn new(
        runtime: DynRuntime,
        Config {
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
    fn prepare(&self, request: &mut http::Request<Body>) -> Result<Dispatch<C, R>, error::Error> {
        // Reject unsupported wire versions and HTTP/1.0 CONNECT (RFC 9110 §9.3.6):
        // https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6
        match request.version() {
            http::Version::HTTP_10 if request.method() == Method::CONNECT => {
                warn!("CONNECT is not allowed for HTTP/1.0");
                return Err(error::Error::from_kind(
                    ErrorKind::UserUnsupportedRequestMethod,
                ));
            }
            http::Version::HTTP_10 | http::Version::HTTP_11 => {}
            #[cfg(feature = "http2")]
            http::Version::HTTP_2 => {}
            #[cfg(feature = "http3")]
            http::Version::HTTP_3 => {}
            _unsupported => {
                warn!("Request has unsupported version: {:?}", _unsupported);
                return Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion));
            }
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

        // HTTP/1 and adaptive upgrades bypass the pool with a dedicated HTTP/1 connection.
        let dedicated = match upgrade {
            Some(ref upgrade) => {
                upgrade.validate_request(request.method(), request.version(), requested)?
            }
            None => false,
        };

        // Resolve the request override or client default for adaptive probing and dispatch.
        let is_https = request.uri().is_https();
        #[cfg(feature = "http2")]
        let requested = match requested {
            // A request-level HTTPS preference negotiates unless the client requires HTTP/2.
            Some(Version::HTTP_2)
                if is_https && self.version.as_ref() != Some(&Version::HTTP_2) =>
            {
                Some(Version::AUTO)
            }
            other => other,
        };
        let probe = requested
            .or_else(|| self.version.as_ref().copied())
            .unwrap_or(Version::AUTO);

        // Dedicated upgrades dial HTTP/1.1 while keeping `probe` for adaptive pool lookup.
        let version = if dedicated { Version::HTTP_11 } else { probe };

        // Reject versions disabled at compile time or unsupported on the wire (e.g. HTTP/0.9).
        if !version.is_supported() {
            warn!("Request has unsupported version: {:?}", version);
            return Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion));
        }

        // Re-check HTTP/1.0 CONNECT after applying `Version::HTTP_10` config overrides.
        if (version == Version::HTTP_10 || requested == Some(Version::HTTP_10))
            && request.method() == Method::CONNECT
        {
            warn!("CONNECT is not allowed for HTTP/1.0");
            return Err(error::Error::from_kind(
                ErrorKind::UserUnsupportedRequestMethod,
            ));
        }

        // Normalize the request target to its scheme://authority origin for dialing and pooling.
        let uri = request.uri();
        let origin = uri.origin().map_err(|source| {
            debug!("Client requires absolute-form URIs, received: {uri:?}");
            error::Error::new(ErrorKind::UserAbsoluteUriRequired, source)
        })?;

        // HTTP/3 has no cleartext form; an https-to-http redirect also ends here (RFC 9114 §3.1):
        // https://www.rfc-editor.org/rfc/rfc9114#section-3.1
        #[cfg(feature = "http3")]
        if version == Version::HTTP_3 && !is_https {
            warn!("HTTP/3 requires an https URI");
            return Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion)
                .with_context("HTTP/3 requires an https URI"));
        }

        // Sync the wire version for explicit HTTP/1 or Auto overrides before dispatch;
        // multiplexed connections overwrite it in `dispatch::reconcile`.
        match requested {
            Some(Version::AUTO | Version::HTTP_11) => {
                *request.version_mut() = http::Version::HTTP_11;
            }
            Some(Version::HTTP_10) => *request.version_mut() = http::Version::HTTP_10,
            None if version == Version::HTTP_10 => {
                *request.version_mut() = http::Version::HTTP_10;
            }
            _ => {}
        }

        // Merge per-request connection options over client defaults and freeze the pool key.
        let config = self
            .config
            .remove(request.extensions_mut())
            .unwrap_or_default()
            .with_base(self.config.as_ref());
        let target = conn::Request::new(origin, version, config);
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
            Ok(dispatch) => ResponseFuture::Pending(Retry::new(request, dispatch)),
            Err(error) => ResponseFuture::Error(Some(error)),
        }
    }
}

// ===== impl ResponseFuture =====

impl<F, T> Future for ResponseFuture<F>
where
    F: Future<Output = Result<T, BoxError>> + Unpin,
{
    type Output = Result<T, BoxError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            Self::Pending(future) => Pin::new(future).poll(cx),
            Self::Error(error) => match error.take() {
                Some(error) => Poll::Ready(Err(error.into())),
                None => Poll::Pending,
            },
        }
    }
}

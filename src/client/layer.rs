//! Middleware for the client.

pub mod client;
pub mod config;
#[cfg(any(
    feature = "gzip",
    feature = "zstd",
    feature = "brotli",
    feature = "deflate",
))]
pub mod decoder;
pub mod redirect;
pub mod retry;
pub mod timeout;

use bytes::Bytes;
use tower::{
    BoxError, Service, ServiceBuilder, ServiceExt,
    retry::{Retry, RetryLayer},
    util::{BoxCloneSyncService, BoxCloneSyncServiceLayer, Either},
};

use self::{
    client::HttpClient,
    config::{ConfigService, ConfigServiceLayer},
    redirect::{FollowRedirect, FollowRedirectLayer},
    retry::RetryPolicy,
    timeout::{Timeout, TimeoutLayer},
};
use crate::{Body, conn::connector::Connector, error};

cfg_select! {
    any(
        feature = "gzip",
        feature = "zstd",
        feature = "brotli",
        feature = "deflate",
    ) => {
        type MaybeDecompression<T> = self::decoder::Decompression<T>;
        pub(super) type MaybeDecompressionLayer = self::decoder::DecompressionLayer;
    }
    _ => {
        type MaybeDecompression<T> = T;
        pub(super) type MaybeDecompressionLayer = tower::layer::util::Identity;
    }
}

pub(super) type ClientService = Timeout<
    ConfigService<
        MaybeDecompression<Retry<RetryPolicy, FollowRedirect<HttpClient<Connector, Body>>>>,
    >,
>;

pub(super) type BoxedClientService =
    BoxCloneSyncService<http::Request<Body>, http::Response<Body>, BoxError>;

pub(super) type BoxedClientLayer = BoxCloneSyncServiceLayer<
    BoxedClientService,
    http::Request<Body>,
    http::Response<Body>,
    BoxError,
>;

/// Selects the stage at which a Tower middleware wraps the client service stack.
///
/// Stages are ordered from outer logical calls down to individual protocol exchanges:
/// [`Layer::Client`], [`Layer::Content`], and [`Layer::Exchange`]. Each variant defines only the
/// observable contract of that boundary; the exact composition and ordering of built-in client
/// middlewares around or between stages are internal details and may change across releases.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Layer<L> {
    /// Wraps a logical client request inside the outermost client timeout and outside default
    /// header injection, content decompression, retries, and redirects.
    ///
    /// Runs once per client call and observes the final response body (decoded when automatic
    /// decompression applies).
    Client(L),
    /// Wraps the final response representation inside content decompression
    /// ([RFC 9110 §8.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.4)) and outside
    /// retries and redirects.
    ///
    /// Runs once per client call and observes the encoded payload prior to decompression (or the
    /// raw payload when decompression is disabled).
    Content(L),
    /// Wraps a single HTTP request-response exchange inside retries and redirects, directly above
    /// the protocol client.
    ///
    /// Runs on every redirect hop and retry attempt with the raw wire payload. Request extensions
    /// inserted outside retries and redirects are cloned onto each attempt, unconsumed `3xx` or
    /// retried response bodies only account for bytes actually pulled via `poll_frame`, and the
    /// returned [`Response`](crate::Response) carries extensions from the final exchange. Custom
    /// error wrappers here should preserve [`std::error::Error::source`] so protocol retry
    /// classification continues to recognize retryable errors.
    Exchange(L),
}

pub(super) struct Pipeline {
    pub(super) timeout: TimeoutLayer,
    pub(super) config: ConfigServiceLayer,
    pub(super) decompression: MaybeDecompressionLayer,
    pub(super) retry: RetryLayer<RetryPolicy>,
    pub(super) redirect: FollowRedirectLayer,
}

// ===== impl Layer =====

impl<L> Layer<L> {
    #[inline]
    pub(super) fn boxed<B>(self) -> Layer<BoxedClientLayer>
    where
        L: tower::Layer<BoxedClientService> + Send + Sync + 'static,
        L::Service: Service<http::Request<Body>, Response = http::Response<B>, Error = BoxError>
            + Clone
            + Send
            + Sync
            + 'static,
        <L::Service as Service<http::Request<Body>>>::Future: Send + 'static,
        B: http_body::Body + Send + Sync + 'static,
        B::Data: Into<Bytes>,
        B::Error: Into<BoxError>,
    {
        self.map(|layer| {
            BoxCloneSyncServiceLayer::new(
                ServiceBuilder::new()
                    .map_response(|res: http::Response<B>| res.map(Body::wrap_response))
                    .layer(layer),
            )
        })
    }

    #[inline]
    fn map<U>(self, f: impl FnOnce(L) -> U) -> Layer<U> {
        match self {
            Layer::Client(layer) => Layer::Client(f(layer)),
            Layer::Content(layer) => Layer::Content(f(layer)),
            Layer::Exchange(layer) => Layer::Exchange(f(layer)),
        }
    }
}

// ===== impl Pipeline =====

impl Pipeline {
    pub(super) fn build(
        self,
        service: HttpClient<Connector, Body>,
        layers: Vec<Layer<BoxedClientLayer>>,
    ) -> Either<ClientService, BoxedClientService> {
        if layers.is_empty() {
            return Either::Left(
                ServiceBuilder::new()
                    .layer(self.timeout)
                    .layer(self.config)
                    .layer(self.decompression)
                    .layer(self.retry)
                    .layer(self.redirect)
                    .service(service),
            );
        }

        let (mut client, mut content, mut exchange) = (Vec::new(), Vec::new(), Vec::new());
        for layer in layers {
            match layer {
                Layer::Client(layer) => client.push(layer),
                Layer::Content(layer) => content.push(layer),
                Layer::Exchange(layer) => exchange.push(layer),
            }
        }

        let service = if exchange.is_empty() {
            self.after_exchange(service, content, client)
        } else {
            self.after_exchange(apply(service, exchange), content, client)
        };
        Either::Right(service)
    }

    fn after_exchange<S, B>(
        self,
        service: S,
        content: Vec<BoxedClientLayer>,
        client: Vec<BoxedClientLayer>,
    ) -> BoxedClientService
    where
        S: Service<http::Request<Body>, Response = http::Response<B>, Error = BoxError>
            + Clone
            + Send
            + Sync
            + 'static,
        S::Future: Send + 'static,
        B: http_body::Body<Data = Bytes> + Send + Sync + 'static,
        B::Error: Into<BoxError> + Send + Sync + 'static,
    {
        let Self {
            timeout,
            config,
            decompression,
            retry,
            redirect,
        } = self;
        let service = ServiceBuilder::new()
            .layer(retry)
            .layer(redirect)
            .service(service);
        if content.is_empty() {
            after_content(service, decompression, config, timeout, client)
        } else {
            after_content(
                apply(service, content),
                decompression,
                config,
                timeout,
                client,
            )
        }
    }
}

fn after_content<S, B>(
    service: S,
    decompression: MaybeDecompressionLayer,
    config: ConfigServiceLayer,
    timeout: TimeoutLayer,
    client: Vec<BoxedClientLayer>,
) -> BoxedClientService
where
    S: Service<http::Request<Body>, Response = http::Response<B>, Error = BoxError>
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
    B: http_body::Body<Data = Bytes> + Send + Sync + 'static,
    B::Error: Into<BoxError> + Send + Sync + 'static,
{
    let service = ServiceBuilder::new()
        .layer(config)
        .layer(decompression)
        .service(service);
    if client.is_empty() {
        with_timeout(service, timeout)
    } else {
        with_timeout(apply(service, client), timeout)
    }
}

fn with_timeout<S, B>(service: S, timeout: TimeoutLayer) -> BoxedClientService
where
    S: Service<http::Request<Body>, Response = http::Response<B>, Error = BoxError>
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
    B: http_body::Body + Send + Sync + 'static,
    B::Data: Into<Bytes>,
    B::Error: Into<BoxError>,
{
    BoxCloneSyncService::new(
        ServiceBuilder::new()
            .layer(timeout)
            .service(service)
            .map_err(error::map_timeout_to_request_error),
    )
}

fn apply<S, B>(service: S, layers: Vec<BoxedClientLayer>) -> BoxedClientService
where
    S: Service<http::Request<Body>, Response = http::Response<B>, Error = BoxError>
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
    B: http_body::Body + Send + Sync + 'static,
    B::Data: Into<Bytes>,
    B::Error: Into<BoxError>,
{
    layers.into_iter().fold(
        BoxCloneSyncService::new(
            service.map_response(|res: http::Response<B>| res.map(Body::wrap_response)),
        ),
        |service, layer| tower::Layer::layer(&layer, service),
    )
}

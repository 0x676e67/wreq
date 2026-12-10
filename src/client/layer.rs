//! Client middleware stages and service-stack assembly.
//!
//! [`Layer`] places user middleware around logical calls, encoded content, or protocol
//! exchanges. Built-in middleware applies configuration, decompression, retries,
//! redirects, and timeouts around those boundaries.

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
    layer::util::{Identity, Stack},
    retry::Retry,
    util::{BoxCloneSyncService, BoxCloneSyncServiceLayer, Either},
};

use self::{
    client::HttpClient, config::ConfigService, redirect::FollowRedirect, retry::RetryPolicy,
    timeout::Timeout,
};
use crate::{Body, conn::connector::Connector, error};

cfg_select! {
    any(
        feature = "gzip",
        feature = "zstd",
        feature = "brotli",
        feature = "deflate",
    ) => {
        /// Response decompression around an inner service.
        type MaybeDecompression<T> = self::decoder::Decompression<T>;
    }
    _ => {
        /// The inner service when response decompression is disabled.
        type MaybeDecompression<T> = T;
    }
}

/// Concrete service stack used when no custom middleware is configured.
pub(super) type ClientService = Timeout<
    ConfigService<
        MaybeDecompression<Retry<RetryPolicy, FollowRedirect<HttpClient<Connector, Body>>>>,
    >,
>;

/// Erased service with a uniform response body at custom middleware boundaries.
pub(super) type BoxedClientService =
    BoxCloneSyncService<http::Request<Body>, http::Response<Body>, BoxError>;

/// Erased user layer accepting and returning the shared boundary service type.
pub(super) type BoxedClientLayer = BoxCloneSyncServiceLayer<
    BoxedClientService,
    http::Request<Body>,
    http::Response<Body>,
    BoxError,
>;

/// Starts a concrete or custom middleware stack according to the registered stages.
pub(super) fn builder<S>(service: S, layers: Layers) -> Builder<S, Identity, Identity> {
    let stack =
        if layers.client.is_empty() && layers.content.is_empty() && layers.exchange.is_empty() {
            Either::Left(Identity::new())
        } else {
            Either::Right((Identity::new(), layers))
        };
    Builder { service, stack }
}

/// Selects where Tower middleware runs during a client request.
///
/// Requests pass through [`Client`](Self::Client), [`Content`](Self::Content), then
/// [`Exchange`](Self::Exchange). Responses pass back through them in reverse order.
/// A layer can skip the inner stages by returning a response directly.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Layer<L> {
    /// Wraps the client call inside its timeout, before the client adds default headers.
    ///
    /// Sees the final response after redirects, retries, and any automatic decompression.
    Client(L),
    /// Wraps retries and redirects and sees the final response before automatic decompression.
    ///
    /// Use this stage to inspect or count bytes with their original
    /// [content encoding](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.4).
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

/// User middleware in registration order within each stage.
#[derive(Default)]
pub(super) struct Layers {
    client: Vec<BoxedClientLayer>,
    content: Vec<BoxedClientLayer>,
    exchange: Vec<BoxedClientLayer>,
}

/// Records layers in request order. Only the selected stack is constructed.
pub(super) struct Builder<S, P, C> {
    service: S,
    stack: Either<P, (C, Layers)>,
}

/// Selects a stage's concrete or boxed input during construction.
///
/// Both branches finish assembling the remaining outer layers into [`BoxedClientService`].
/// No stage value remains in the returned service, response future, or body.
pub(super) struct Stage<L> {
    layers: Vec<BoxedClientLayer>,
    outer: L,
}

// ===== impl Layer =====

impl<L> Layer<L> {
    /// Erases the wrapped layer's type and normalizes its response body, preserving its stage.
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
                    .map_response(|res: http::Response<B>| res.map(Body::wrap_incoming))
                    .layer(layer),
            )
        })
    }

    /// Transforms the wrapped layer while preserving its stage.
    #[inline]
    fn map<U>(self, f: impl FnOnce(L) -> U) -> Layer<U> {
        match self {
            Layer::Client(layer) => Layer::Client(f(layer)),
            Layer::Content(layer) => Layer::Content(f(layer)),
            Layer::Exchange(layer) => Layer::Exchange(f(layer)),
        }
    }
}

// ===== impl Layers =====

impl Layers {
    /// Registers a layer at its selected boundary.
    pub(super) fn push(&mut self, layer: Layer<BoxedClientLayer>) {
        match layer {
            Layer::Client(layer) => self.client.push(layer),
            Layer::Content(layer) => self.content.push(layer),
            Layer::Exchange(layer) => self.exchange.push(layer),
        }
    }
}

// ===== impl Builder =====

impl<S, P, C> Builder<S, P, C> {
    /// Adds an inner layer. Earlier layers receive requests first.
    pub(super) fn layer<T>(self, layer: T) -> Builder<S, Stack<T, P>, Stack<T, C>> {
        let stack = match self.stack {
            Either::Left(outer) => Either::Left(Stack::new(layer, outer)),
            Either::Right((outer, layers)) => Either::Right((Stack::new(layer, outer), layers)),
        };
        Builder {
            service: self.service,
            stack,
        }
    }

    /// Inserts middleware that wraps a logical client call.
    pub(super) fn with_client_layers(self) -> Builder<S, P, Stage<C>> {
        self.stage(|layers| &mut layers.client)
    }

    /// Inserts middleware that observes the encoded response body.
    pub(super) fn with_content_layers(self) -> Builder<S, P, Stage<C>> {
        self.stage(|layers| &mut layers.content)
    }

    /// Inserts middleware that wraps each transport attempt.
    pub(super) fn with_exchange_layers(self) -> Builder<S, P, Stage<C>> {
        self.stage(|layers| &mut layers.exchange)
    }

    /// Moves the registered layers into the custom stack at this boundary.
    fn stage(
        self,
        select: impl FnOnce(&mut Layers) -> &mut Vec<BoxedClientLayer>,
    ) -> Builder<S, P, Stage<C>> {
        let stack = match self.stack {
            Either::Left(outer) => Either::Left(outer),
            Either::Right((outer, mut layers)) => {
                let stage = Stage {
                    layers: std::mem::take(select(&mut layers)),
                    outer,
                };
                Either::Right((stage, layers))
            }
        };
        Builder {
            service: self.service,
            stack,
        }
    }

    /// Applies the recorded layers to the service and consumes the construction state.
    /// Stage choices are resolved before the returned service handles requests.
    pub(super) fn build(self) -> Either<P::Service, C::Service>
    where
        P: tower::Layer<S>,
        C: tower::Layer<S>,
    {
        match self.stack {
            Either::Left(layers) => Either::Left(layers.layer(self.service)),
            Either::Right((layers, _)) => Either::Right(layers.layer(self.service)),
        }
    }
}

// ===== impl Stage =====

impl<S, B, L> tower::Layer<S> for Stage<L>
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
    L: tower::Layer<S, Service: Into<BoxedClientService>>
        + tower::Layer<BoxedClientService, Service: Into<BoxedClientService>>,
{
    type Service = BoxedClientService;

    fn layer(&self, service: S) -> Self::Service {
        if self.layers.is_empty() {
            return self.outer.layer(service).into();
        }

        let service = self.layers.iter().fold(
            BoxedClientService::new(
                service.map_response(|res: http::Response<B>| res.map(Body::wrap_incoming)),
            ),
            |service, layer| layer.layer(service),
        );
        self.outer.layer(service).into()
    }
}

// ===== impl BoxedClientService =====

/// Boxes the completed custom stack and maps Tower timeouts to request errors.
/// Inner stages receive this boxed service and use the identity conversion.
impl<S> From<Timeout<S>> for BoxedClientService
where
    Timeout<S>: Service<
            http::Request<Body>,
            Response = http::Response<Body>,
            Error = BoxError,
            Future: Send + 'static,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    fn from(service: Timeout<S>) -> Self {
        Self::new(service.map_err(error::map_timeout_to_request_error))
    }
}

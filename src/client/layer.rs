//! Client middleware stages and service-stack assembly.
//!
//! [`Layer`] places user middleware around logical calls, encoded content, or protocol
//! exchanges. Built-in middleware applies configuration, decompression, retries,
//! redirects, and timeouts around those boundaries.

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

use std::{
    mem,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use http::{Request, Response, Uri};
use pin_project_lite::pin_project;
use tower::{
    BoxError, Service, ServiceExt,
    layer::{
        layer_fn,
        util::{Identity, Stack},
    },
    retry::Retry,
    util::{BoxCloneSyncService, BoxCloneSyncServiceLayer, Either},
};

use self::{config::ConfigService, redirect::FollowRedirect, retry::RetryPolicy, timeout::Timeout};
use super::svc;
use crate::{Body, ext::RequestUri};

cfg_select! {
    any(
        feature = "gzip",
        feature = "brotli",
        feature = "zstd",
        feature = "deflate"
    ) => {
        type MaybeDecompression<S> = decoder::Decompression<S>;
    }
    _ => {
        type MaybeDecompression<S> = S;
    }
}

/// Concrete service stack when no custom middleware is registered.
pub(super) type ClientService =
    Timeout<ConfigService<MaybeDecompression<FollowRedirect<Retry<RetryPolicy, svc::Client>>>>>;

/// Erased service with a uniform response body at custom middleware boundaries.
pub(super) type BoxedClientService =
    BoxCloneSyncService<http::Request<Body>, http::Response<Body>, BoxError>;

/// Builds a user service at its registered stage.
/// The right input preserves the forwarded URI for an outer sibling in the same stage.
pub(super) type BoxedClientLayer = BoxCloneSyncServiceLayer<
    Either<BoxedClientService, BoxedClientService>,
    Request<Body>,
    Response<Body>,
    BoxError,
>;

/// Converts a Tower middleware layer or staged [`Layer`] for [`ClientBuilder::layer`].
///
/// Bare Tower layers default to [`Layer::Client`]. Wrap a layer in [`Layer::Content`] or
/// [`Layer::Exchange`] to insert it at an inner stage.
///
/// This trait is sealed and cannot be implemented outside `wreq`.
///
/// [`ClientBuilder::layer`]: crate::ClientBuilder::layer
pub trait IntoLayer: sealed::IntoLayerSealed {}

/// Starts building a service stack from the registered middleware.
/// With no user layers, the transport and built-in layers keep their concrete types.
pub(super) fn builder<L>(layers: Layers<L>) -> Builder<L, Identity, Identity> {
    let stack = if layers.is_empty() {
        Either::Left(Identity::new())
    } else {
        Either::Right((Identity::new(), layers))
    };
    Builder { stack }
}

/// Selects where Tower middleware runs during a client request.
///
/// Requests pass through [`Client`](Self::Client), [`Content`](Self::Content), then
/// [`Exchange`](Self::Exchange). Within a stage, each layer added with
/// [`ClientBuilder::layer`](crate::ClientBuilder::layer) wraps the earlier ones.
/// Responses pass back through the layers in reverse request order.
///
/// With automatic decompression enabled, the client checks for `Range` before
/// [`Content`](Self::Content) and [`Exchange`](Self::Exchange) run. If you add `Range`
/// in either stage, set `Accept-Encoding: identity` to avoid a partial compressed stream.
///
/// A layer that returns a response directly can set its URI with
/// [`ResponseBuilderExt::uri`](crate::ResponseBuilderExt::uri). Otherwise the response
/// uses the URI passed to that layer.
///
/// Forward an absolute HTTP or HTTPS URI with a host, including for `CONNECT` in
/// [`Client`](Self::Client). For `CONNECT`, [`Content`](Self::Content) and
/// [`Exchange`](Self::Exchange) may also forward an authority-form URI such as `example.com:443`.
/// In that form the transport infers HTTPS for port 443 and HTTP otherwise.
/// With [`https_only`](crate::ClientBuilder::https_only) enabled, the destination must use HTTPS.
/// To follow redirects, a [`Content`](Self::Content) layer must forward `CONNECT` with an
/// absolute HTTP or HTTPS URI, such as `https://example.com/`.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[must_use = "register this middleware with ClientBuilder::layer"]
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
    /// Wraps the initial request and each redirect hop before transport retries.
    ///
    /// Each call to the inner service retries its own request and returns the encoded response
    /// body. The retry policy only sees responses and errors from the transport. The final
    /// [`Response`](crate::Response) carries extensions from the final hop.
    ///
    /// When following redirects, preserve the URI of the hop you forward. Relative `Location`
    /// values resolve against the URI that entered this stage. Make one-time URI, method,
    /// or body changes in [`Client`](Self::Client) or [`Content`](Self::Content) so redirects
    /// see them. A 307 or 308 can only replay the body available before `Exchange`.
    /// Each followed hop runs the exchange layers again.
    Exchange(L),
}

/// Holds the registered middleware until the builder reaches each stage.
/// Within each stage, the last registered layer receives the request first.
#[must_use = "pass the registered layers to the client middleware builder"]
pub(super) struct Layers<L> {
    client: Vec<L>,
    content: Vec<L>,
    exchange: Vec<L>,
}

/// Records built-in layers and user stages in the order a request visits them.
/// Only the custom stack carries the user layers still waiting to be inserted.
#[must_use = "call build to assemble the client service"]
pub(super) struct Builder<L, Plain, Custom> {
    stack: Either<Plain, (Custom, Layers<L>)>,
}

/// Wraps an inner service with one stage's user layers in registration order.
/// Each layer wraps the previous one, leaving the last registration on the outside.
#[must_use = "apply the stage to an inner service to install its middleware"]
struct Stage<L> {
    layers: Vec<L>,
    /// Keep the forwarded URI as a fallback when a deeper stage can return its own response.
    uri_fallback: bool,
}

/// Applies the enclosing layers to either the original service or the wrapped stage.
/// An empty stage passes its service through without adding a box at that boundary.
#[must_use = "apply this layer to connect the stage to its enclosing layers"]
pub(super) struct AtStage<L, Outer> {
    stage: Stage<L>,
    outer: Outer,
}

/// Saves the URI forwarded to an inner service that can return a response directly.
/// An explicit URI on the response takes precedence over the saved URI.
#[derive(Clone)]
#[must_use = "use this service to supply the forwarded URI when a response omits it"]
struct WithRequestUri<S>(S);

pin_project! {
    /// Keeps the forwarded URI with the future for that particular call.
    /// Concurrent calls through the same service can complete with different response URIs.
    #[must_use = "futures do nothing unless polled"]
    struct ResponseUriFuture<F> {
        #[pin]
        inner: F,
        uri: Uri,
    }
}

// ===== impl Layer =====

impl<L> Layer<L> {
    /// Erases a user layer's type while keeping it in its registered stage.
    /// Outer layers receive each response body wrapped as a [`Body`].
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
            BoxedClientLayer::new(layer_fn(move |input| {
                let wrap = |inner| {
                    layer
                        .layer(inner)
                        .map_response(|res| res.map(Body::wrap_incoming))
                };
                match input {
                    Either::Left(inner) => Either::Left(wrap(inner)),
                    Either::Right(inner) => Either::Right(WithRequestUri(wrap(inner))),
                }
            }))
        })
    }

    /// Passes ownership of the registered layer to the transformation.
    /// The result keeps the same client, content, or exchange stage.
    fn map<U>(self, f: impl FnOnce(L) -> U) -> Layer<U> {
        match self {
            Layer::Client(layer) => Layer::Client(f(layer)),
            Layer::Content(layer) => Layer::Content(f(layer)),
            Layer::Exchange(layer) => Layer::Exchange(f(layer)),
        }
    }
}

// ===== impl Layers =====

impl<L> Layers<L> {
    /// Creates an empty list for each middleware stage.
    /// A client with no registered layers allocates no storage for these lists.
    #[inline]
    pub(super) const fn new() -> Self {
        Self {
            client: Vec::new(),
            content: Vec::new(),
            exchange: Vec::new(),
        }
    }

    /// Returns whether all three stages are empty.
    /// During assembly this checks the registrations the builder has yet to take.
    #[must_use]
    pub(super) fn is_empty(&self) -> bool {
        self.client.is_empty() && self.content.is_empty() && self.exchange.is_empty()
    }

    /// Appends a layer to its selected stage.
    /// At build time it wraps the layers previously registered at that stage.
    #[inline]
    pub(super) fn push(&mut self, layer: Layer<L>) {
        match layer {
            Layer::Client(layer) => self.client.push(layer),
            Layer::Content(layer) => self.content.push(layer),
            Layer::Exchange(layer) => self.exchange.push(layer),
        }
    }
}

// ===== impl Builder =====

impl<L, Plain, Custom> Builder<L, Plain, Custom> {
    /// Adds a built-in layer inside the layers already recorded.
    /// Requests reach earlier layers first, and responses pass through them in reverse order.
    #[inline]
    pub(super) fn layer<T>(self, layer: T) -> Builder<L, Stack<T, Plain>, Stack<T, Custom>> {
        let stack = match self.stack {
            Either::Left(outer) => Either::Left(Stack::new(layer, outer)),
            Either::Right((outer, layers)) => Either::Right((Stack::new(layer, outer), layers)),
        };
        Builder { stack }
    }

    /// Inserts the client layers inside the request timeout and outside request configuration.
    /// They see the final response after redirect handling and any automatic decompression.
    #[inline]
    pub(super) fn with_client_layers(self) -> Builder<L, Plain, AtStage<L, Custom>> {
        self.stage(|layers| &mut layers.client)
    }

    /// Inserts the content layers around redirect handling.
    /// They see the final response body before any automatic decompression.
    #[inline]
    pub(super) fn with_content_layers(self) -> Builder<L, Plain, AtStage<L, Custom>> {
        self.stage(|layers| &mut layers.content)
    }

    /// Inserts the exchange layers inside redirect handling and outside transport retries.
    /// They run again for each followed hop and can forward a request that is retried internally.
    #[inline]
    pub(super) fn with_exchange_layers(self) -> Builder<L, Plain, AtStage<L, Custom>> {
        self.stage(|layers| &mut layers.exchange)
    }

    /// Takes the registrations for this stage. Stages are visited from the outside in,
    /// so any registrations left over belong to inner stages that may short-circuit.
    fn stage(
        self,
        select: impl FnOnce(&mut Layers<L>) -> &mut Vec<L>,
    ) -> Builder<L, Plain, AtStage<L, Custom>> {
        let stack = match self.stack {
            Either::Left(outer) => Either::Left(outer),
            Either::Right((outer, mut layers)) => {
                let stage = Stage {
                    layers: mem::take(select(&mut layers)),
                    uri_fallback: !layers.is_empty(),
                };
                Either::Right((AtStage { stage, outer }, layers))
            }
        };
        Builder { stack }
    }

    /// Applies the recorded layers to the transport.
    /// Returns the concrete built-in stack or the boxed stack containing user middleware.
    #[must_use]
    pub(super) fn build<S>(self, service: S) -> Either<Plain::Service, Custom::Service>
    where
        Plain: tower::Layer<S>,
        Custom: tower::Layer<S>,
    {
        match self.stack {
            Either::Left(outer) => Either::Left(outer.layer(service)),
            Either::Right((outer, _)) => Either::Right(outer.layer(service)),
        }
    }
}

// ===== impl BoxedClientService =====

/// Boxes the completed custom stack at its outermost timeout.
/// Maps Tower's `Elapsed` from readiness or a call into the timeout recognized by wreq.
impl<S> From<Timeout<S>> for BoxedClientService
where
    Timeout<S>: Service<Request<Body>, Response = Response<Body>, Error = BoxError, Future: Send + 'static>
        + Clone
        + Send
        + Sync
        + 'static,
{
    #[inline]
    fn from(service: Timeout<S>) -> Self {
        BoxedClientService::new(service.map_err(crate::error::map_tower_timeout))
    }
}

// ===== impl AtStage =====

impl<S, L, Outer, Direct, Layered> tower::Layer<S> for AtStage<L, Outer>
where
    Stage<L>: tower::Layer<S, Service = BoxedClientService>,
    Outer: tower::Layer<S, Service = Direct>,
    Outer: tower::Layer<BoxedClientService, Service = Layered>,
    BoxedClientService: From<Direct> + From<Layered>,
{
    type Service = BoxedClientService;

    fn layer(&self, service: S) -> Self::Service {
        if self.stage.layers.is_empty() {
            Self::Service::from(self.outer.layer(service))
        } else {
            Self::Service::from(self.outer.layer(self.stage.layer(service)))
        }
    }
}

// ===== impl Stage =====

impl<S, B, L> tower::Layer<S> for Stage<L>
where
    L: tower::Layer<Either<BoxedClientService, BoxedClientService>, Service = BoxedClientService>,
    S: Service<Request<Body>, Response = Response<B>, Error = BoxError>
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
    B: http_body::Body + Send + Sync + 'static,
    B::Data: Into<Bytes>,
    B::Error: Into<BoxError>,
{
    type Service = BoxedClientService;

    fn layer(&self, service: S) -> Self::Service {
        let service = service.map_response(|res: Response<B>| res.map(Body::wrap_incoming));
        let service = if self.uri_fallback {
            BoxedClientService::new(WithRequestUri(service))
        } else {
            BoxedClientService::new(service)
        };
        let Some((outermost, inner_layers)) = self.layers.split_last() else {
            return service;
        };
        let service = inner_layers
            .iter()
            .fold(service, |inner, layer| layer.layer(Either::Right(inner)));
        outermost.layer(Either::Left(service))
    }
}

// ===== impl WithRequestUri =====

impl<S> Service<Request<Body>> for WithRequestUri<S>
where
    S: Service<Request<Body>, Response = Response<Body>>,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = ResponseUriFuture<S::Future>;

    #[inline]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    #[inline]
    fn call(&mut self, req: Request<Body>) -> Self::Future {
        ResponseUriFuture {
            uri: req.uri().clone(),
            inner: self.0.call(req),
        }
    }
}

// ===== impl ResponseUriFuture =====

impl<F, E> Future for ResponseUriFuture<F>
where
    F: Future<Output = Result<Response<Body>, E>>,
{
    type Output = Result<Response<Body>, E>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        this.inner.poll(cx).map_ok(|mut res| {
            res.extensions_mut()
                .get_or_insert_with(|| RequestUri(mem::take(this.uri)));
            res
        })
    }
}

/// Sealing boundary and conversions backing [`IntoLayer`].
mod sealed {
    use super::{BoxedClientService, IntoLayer, Layer};

    /// Internal conversion trait behind the public sealed [`IntoLayer`] interface.
    ///
    /// Sealing prevents external implementations from assigning per-type default stages,
    /// which would overlap with the blanket implementation for bare `tower::Layer` values.
    /// [`Layer`] must remain without a `tower::Layer<BoxedClientService>` implementation so
    /// the explicit-stage and bare-layer implementations stay disjoint.
    pub trait IntoLayerSealed {
        /// Concrete Tower layer type forwarded to `Layer::boxed`.
        type Layer;

        /// Preserves an explicit [`Layer`] stage, or wraps a bare layer in [`Layer::Client`].
        fn into_layer(self) -> Layer<Self::Layer>;
    }

    impl<L> IntoLayer for Layer<L> {}

    impl<L> IntoLayerSealed for Layer<L> {
        type Layer = L;

        #[inline]
        fn into_layer(self) -> Layer<L> {
            self
        }
    }

    impl<L> IntoLayer for L where L: tower::Layer<BoxedClientService> {}

    impl<L> IntoLayerSealed for L
    where
        L: tower::Layer<BoxedClientService>,
    {
        type Layer = L;

        #[inline]
        fn into_layer(self) -> Layer<L> {
            Layer::Client(self)
        }
    }
}

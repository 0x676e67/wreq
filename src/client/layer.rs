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

use self::{
    client::HttpClient, config::ConfigService, redirect::FollowRedirect, retry::RetryPolicy,
    timeout::Timeout,
};
use crate::{Body, conn::connector::Connector, ext::RequestUri};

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
pub(super) type ClientService = Timeout<
    ConfigService<
        MaybeDecompression<FollowRedirect<Retry<RetryPolicy, HttpClient<Connector, Body>>>>,
    >,
>;

/// Erased service with a uniform response body at custom middleware boundaries.
pub(super) type BoxedClientService =
    BoxCloneSyncService<http::Request<Body>, http::Response<Body>, BoxError>;

/// Builds a user service. Inner siblings (right) preserve the URI forwarded by their caller.
pub(super) type BoxedClientLayer = BoxCloneSyncServiceLayer<
    Either<BoxedClientService, BoxedClientService>,
    Request<Body>,
    Response<Body>,
    BoxError,
>;

/// Takes the registered middleware and assembles it around the transport at build time.
pub(super) fn builder<L>(layers: Layers<L>) -> Builder<L, Identity, DispatchLayer> {
    let stack = if layers.is_empty() {
        Either::Left(Identity::new())
    } else {
        Either::Right((DispatchLayer, layers))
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
/// A layer that returns a response directly can set its URI with
/// [`ResponseBuilderExt::uri`](crate::ResponseBuilderExt::uri). Otherwise the response
/// uses the URI passed to that layer.
///
/// Forward an absolute HTTP or HTTPS URI with a host, including for `CONNECT` in
/// [`Client`](Self::Client). For `CONNECT`, [`Content`](Self::Content) and
/// [`Exchange`](Self::Exchange) may also forward an authority-form URI such as `example.com:443`.
/// In that form the transport infers HTTPS for port 443 and HTTP otherwise.
/// With [`https_only`](crate::ClientBuilder::https_only) enabled, the destination must use HTTPS.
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

/// Groups registered middleware by stage, preserving insertion order within each stage.
pub(super) struct Layers<L> {
    client: Vec<L>,
    content: Vec<L>,
    exchange: Vec<L>,
}

/// Records layers in request order. Only the selected stack is constructed.
#[must_use = "call build to assemble the client service"]
pub(super) struct Builder<L, Plain, Custom> {
    stack: Either<Plain, (Custom, Layers<L>)>,
}

/// Boxes the completed custom stack and maps external timeout errors.
pub(super) struct DispatchLayer;

/// User middleware at one boundary, from the innermost layer out.
struct Stage<L> {
    layers: Vec<L>,
    /// A deeper user stage can short-circuit before the transport supplies a response URI.
    has_inner_layers: bool,
}

/// Passes the input service directly to the enclosing layers when this stage is empty.
pub(super) struct AtStage<L, Outer> {
    stage: Stage<L>,
    outer: Outer,
}

/// Supplies the forwarded URI when an inner service returns a response without one.
#[derive(Clone)]
struct WithRequestUri<S>(S);

pin_project! {
    /// Carries the URI forwarded by this stage until its inner service returns a response.
    struct ResponseUriFuture<F> {
        #[pin]
        inner: F,
        uri: Uri,
    }
}

// ===== impl Layer =====

impl<L> Layer<L> {
    /// Erases the wrapped layer's type and normalizes its response body, preserving its stage.
    #[inline]
    #[must_use]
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

    /// Transforms the wrapped layer while preserving its stage.
    #[inline]
    #[must_use]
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
    #[inline]
    #[must_use]
    pub(super) const fn new() -> Self {
        Self {
            client: Vec::new(),
            content: Vec::new(),
            exchange: Vec::new(),
        }
    }

    /// Returns whether all three stages are empty.
    #[must_use]
    pub(super) fn is_empty(&self) -> bool {
        self.client.is_empty() && self.content.is_empty() && self.exchange.is_empty()
    }

    /// Registers a layer at its selected boundary.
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
    /// Adds an inner layer. Earlier layers receive requests first.
    #[inline]
    pub(super) fn layer<T>(self, layer: T) -> Builder<L, Stack<T, Plain>, Stack<T, Custom>> {
        let stack = match self.stack {
            Either::Left(outer) => Either::Left(Stack::new(layer, outer)),
            Either::Right((outer, layers)) => Either::Right((Stack::new(layer, outer), layers)),
        };
        Builder { stack }
    }

    /// Inserts middleware that wraps a logical client call.
    #[inline]
    pub(super) fn with_client_layers(self) -> Builder<L, Plain, AtStage<L, Custom>> {
        self.stage(|layers| &mut layers.client)
    }

    /// Inserts middleware that observes the encoded response body.
    #[inline]
    pub(super) fn with_content_layers(self) -> Builder<L, Plain, AtStage<L, Custom>> {
        self.stage(|layers| &mut layers.content)
    }

    /// Inserts middleware that wraps each redirect hop and its transport retries.
    #[inline]
    pub(super) fn with_exchange_layers(self) -> Builder<L, Plain, AtStage<L, Custom>> {
        self.stage(|layers| &mut layers.exchange)
    }

    fn stage(
        self,
        select: impl FnOnce(&mut Layers<L>) -> &mut Vec<L>,
    ) -> Builder<L, Plain, AtStage<L, Custom>> {
        let stack = match self.stack {
            Either::Left(outer) => Either::Left(outer),
            Either::Right((outer, mut layers)) => {
                let stage = Stage {
                    layers: mem::take(select(&mut layers)),
                    has_inner_layers: !layers.is_empty(),
                };
                Either::Right((AtStage { stage, outer }, layers))
            }
        };
        Builder { stack }
    }

    /// Applies the recorded layers to the transport.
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

// ===== impl DispatchLayer =====

impl<S> tower::Layer<S> for DispatchLayer
where
    S: Service<Request<Body>, Response = Response<Body>, Error = BoxError, Future: Send + 'static>
        + Clone
        + Send
        + Sync
        + 'static,
{
    type Service = BoxedClientService;

    fn layer(&self, service: S) -> Self::Service {
        BoxedClientService::new(service.map_err(crate::error::map_timeout_to_request_error))
    }
}

// ===== impl AtStage =====

impl<S, L, Outer, T> tower::Layer<S> for AtStage<L, Outer>
where
    Stage<L>: tower::Layer<S, Service = BoxedClientService>,
    Outer: tower::Layer<S, Service = T> + tower::Layer<BoxedClientService, Service = T>,
{
    type Service = T;

    fn layer(&self, service: S) -> T {
        if self.stage.layers.is_empty() {
            self.outer.layer(service)
        } else {
            self.outer.layer(self.stage.layer(service))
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
        let service = if self.has_inner_layers {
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

    #[inline(always)]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    #[inline(always)]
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

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        this.inner.poll(cx).map_ok(|mut res| {
            res.extensions_mut()
                .get_or_insert_with(|| RequestUri(mem::take(this.uri)));
            res
        })
    }
}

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
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::TryFutureExt;
use http::{Request, Response, Uri};
use pin_project_lite::pin_project;
use tower::{BoxError, Service, ServiceExt, layer::util::Stack, util::BoxCloneSyncService};

use super::Client;
use crate::{Body, ext::RequestUri};

/// Erased service with a uniform response body at custom middleware boundaries.
pub(super) type BoxedClientService =
    BoxCloneSyncService<http::Request<Body>, http::Response<Body>, BoxError>;

/// Builds a user service, optionally supplying the response URI to an outer sibling.
pub(super) type BoxedClientLayer =
    Box<dyn Fn(BoxedClientService, bool) -> BoxedClientService + Send + Sync>;

/// Borrows the registered middleware for assembly. The finished client owns its service.
pub(super) fn builder<L>(layers: &Layers<L>) -> Builder<'_, L, DispatchLayer> {
    Builder {
        outer: DispatchLayer {
            has_layers: !layers.is_empty(),
        },
        layers,
    }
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
/// When [`https_only`](crate::ClientBuilder::https_only) is enabled, the destination must use HTTPS.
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
pub(super) struct Builder<'a, L, Outer> {
    outer: Outer,
    layers: &'a Layers<L>,
}

/// Converts the assembled service into the client's per-request dispatcher.
pub(super) struct DispatchLayer {
    has_layers: bool,
}

/// User middleware at one boundary, from the innermost layer out.
struct Stage<'a, L> {
    layers: &'a [L],
    /// A deeper user stage can short-circuit before the transport supplies a response URI.
    has_inner_layers: bool,
}

/// Passes the input service directly to the enclosing layers when this stage is empty.
pub(super) struct AtStage<'a, L, Outer> {
    stage: Stage<'a, L>,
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
        self.map(|layer| -> BoxedClientLayer {
            Box::new(move |inner, has_outer_sibling| {
                let service = layer
                    .layer(inner)
                    .map_response(|res| res.map(Body::wrap_incoming));
                if has_outer_sibling {
                    BoxedClientService::new(WithRequestUri(service))
                } else {
                    BoxedClientService::new(service)
                }
            })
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

impl<L> Default for Layers<L> {
    fn default() -> Self {
        Self {
            client: Vec::new(),
            content: Vec::new(),
            exchange: Vec::new(),
        }
    }
}

impl<L> Layers<L> {
    /// Returns whether all three stages are empty.
    pub(super) fn is_empty(&self) -> bool {
        self.client.is_empty() && self.content.is_empty() && self.exchange.is_empty()
    }

    /// Registers a layer at its selected boundary.
    pub(super) fn push(&mut self, layer: Layer<L>) {
        match layer {
            Layer::Client(layer) => self.client.push(layer),
            Layer::Content(layer) => self.content.push(layer),
            Layer::Exchange(layer) => self.exchange.push(layer),
        }
    }
}

// ===== impl Builder =====

impl<'a, L, Outer> Builder<'a, L, Outer> {
    /// Adds an inner layer. Earlier layers receive requests first.
    pub(super) fn layer<T>(self, layer: T) -> Builder<'a, L, Stack<T, Outer>> {
        Builder {
            outer: Stack::new(layer, self.outer),
            layers: self.layers,
        }
    }

    /// Inserts middleware that wraps a logical client call.
    pub(super) fn with_client_layers(self) -> Builder<'a, L, AtStage<'a, L, Outer>> {
        let layers = self.layers;
        self.stage(
            &layers.client,
            !layers.content.is_empty() || !layers.exchange.is_empty(),
        )
    }

    /// Inserts middleware that observes the encoded response body.
    pub(super) fn with_content_layers(self) -> Builder<'a, L, AtStage<'a, L, Outer>> {
        let layers = self.layers;
        self.stage(&layers.content, !layers.exchange.is_empty())
    }

    /// Inserts middleware that wraps each redirect hop and its transport retries.
    pub(super) fn with_exchange_layers(self) -> Builder<'a, L, AtStage<'a, L, Outer>> {
        let layers = self.layers;
        self.stage(&layers.exchange, false)
    }

    fn stage(
        self,
        layers: &'a [L],
        has_inner_layers: bool,
    ) -> Builder<'a, L, AtStage<'a, L, Outer>> {
        Builder {
            outer: AtStage {
                stage: Stage {
                    layers,
                    has_inner_layers,
                },
                outer: self.outer,
            },
            layers: self.layers,
        }
    }

    /// Applies the recorded layers to the transport.
    pub(super) fn build<S>(self, service: S) -> Outer::Service
    where
        Outer: tower::Layer<S>,
    {
        self.outer.layer(service)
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
    type Service = Client;

    fn layer(&self, service: S) -> Client {
        let send = move |req| service.clone().oneshot(req);
        if self.has_layers {
            Client(Arc::new(move |req| {
                Box::pin(send(req).map_err(crate::error::map_timeout_to_request_error))
            }))
        } else {
            Client(Arc::new(move |req| Box::pin(send(req))))
        }
    }
}

// ===== impl AtStage =====

impl<'a, S, L, Outer, T> tower::Layer<S> for AtStage<'a, L, Outer>
where
    Stage<'a, L>: tower::Layer<S, Service = BoxedClientService>,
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

impl<S, B, L> tower::Layer<S> for Stage<'_, L>
where
    L: Fn(BoxedClientService, bool) -> BoxedClientService,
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
        let mut service = if self.has_inner_layers {
            BoxedClientService::new(WithRequestUri(service))
        } else {
            BoxedClientService::new(service)
        };
        let mut remaining = self.layers;
        while let Some((layer, outer)) = remaining.split_first() {
            service = layer(service, !outer.is_empty());
            remaining = outer;
        }
        service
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

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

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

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
    layer::util::{Identity, Stack},
    retry::Retry,
    util::{BoxCloneSyncService, Either},
};

use self::{
    client::HttpClient, config::ConfigService, redirect::FollowRedirect, retry::RetryPolicy,
    timeout::Timeout,
};
use crate::{Body, conn::connector::Connector, error, ext::RequestUri};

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
        MaybeDecompression<FollowRedirect<Retry<RetryPolicy, HttpClient<Connector, Body>>>>,
    >,
>;

/// Erased service with a uniform response body at custom middleware boundaries.
pub(super) type BoxedClientService =
    BoxCloneSyncService<http::Request<Body>, http::Response<Body>, BoxError>;

/// Builds a user service, optionally supplying the response URI to an outer sibling.
pub(super) type BoxedClientLayer =
    Box<dyn Fn(BoxedClientService, bool) -> BoxedClientService + Send + Sync>;

/// Starts a concrete or custom middleware stack according to the registered stages.
pub(super) fn builder<S>(service: S, layers: Layers) -> Builder<S, Identity, Identity> {
    let stack = if layers.is_empty() {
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
/// A layer that returns a response directly can set its URI with
/// [`ResponseBuilderExt::uri`](crate::ResponseBuilderExt::uri). Otherwise the response
/// uses the URI passed to that layer.
///
/// For non-`CONNECT` requests, forward an absolute HTTP or HTTPS URI with a host,
/// such as `https://example.com/health`. When [`https_only`](crate::ClientBuilder::https_only)
/// is enabled, the destination must use HTTPS.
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
    has_inner_layers: bool,
    outer: L,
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

impl Layers {
    fn is_empty(&self) -> bool {
        self.client.is_empty() && self.content.is_empty() && self.exchange.is_empty()
    }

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

    /// Inserts middleware that wraps each redirect hop and its transport retries.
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
                    has_inner_layers: !layers.is_empty(),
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
        let Some((outermost, inner_layers)) = self.layers.split_last() else {
            return self.outer.layer(service).into();
        };

        let service = service.map_response(|res: Response<B>| res.map(Body::wrap_incoming));
        // The transport supplies its own URI. Only deeper user layers can short-circuit.
        let service = if self.has_inner_layers {
            BoxedClientService::new(WithRequestUri(service))
        } else {
            BoxedClientService::new(service)
        };
        let service = inner_layers
            .iter()
            .fold(service, |inner, layer| layer(inner, true));
        self.outer.layer(outermost(service, false)).into()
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

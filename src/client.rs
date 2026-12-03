mod proto;
mod svc;

pub(super) mod body;
pub(super) mod emulate;
pub(super) mod error;
pub(super) mod layer;
pub(super) mod pool;
pub(super) mod request;
pub(super) mod response;
pub(super) mod upgrade;

#[cfg(feature = "multipart")]
pub mod multipart;
#[cfg(feature = "ws")]
pub mod ws;

use std::{
    borrow::Cow,
    collections::HashMap,
    convert::TryInto,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use http::{
    Request as HttpRequest, Uri,
    header::{HeaderMap, HeaderValue, USER_AGENT},
};
use netty::body::Incoming;
use pin_project_lite::pin_project;
use tower::{
    BoxError, Layer, Service, ServiceBuilder, ServiceExt,
    retry::{Retry, RetryLayer},
    util::{BoxCloneSyncService, BoxCloneSyncServiceLayer, Either, Oneshot},
};

#[cfg(any(
    feature = "gzip",
    feature = "zstd",
    feature = "brotli",
    feature = "deflate",
))]
use self::layer::decoder::{AcceptEncoding, DecompressionLayer};
#[cfg(feature = "ws")]
use self::ws::WebSocketRequestBuilder;
use self::{
    body::Body,
    emulate::IntoEmulation,
    layer::{
        config::{ConfigService, ConfigServiceLayer},
        redirect::{FollowRedirect, FollowRedirectLayer},
        retry::RetryPolicy,
        timeout::{Timeout, TimeoutLayer, TimeoutOptions, body::TimeoutBody},
    },
    pool::PoolStrategy,
    request::{Request, RequestBuilder},
    response::Response,
};
#[cfg(feature = "cookies")]
use crate::cookie;
#[cfg(feature = "http2")]
use crate::http2::Http2Options;
use crate::{
    IntoUri, Method, Proxy,
    conn::{BoxedConnectService, Conn, Unnameable},
    dns::{DynResolver, IntoResolve, OverrideResolver, Resolve},
    error::Error,
    header::OrigHeaderMap,
    http1::Http1Options,
    protocol::Protocol,
    proxy::Matcher as ProxyMatcher,
    redirect::{self, FollowRedirectPolicy},
    retry,
    rt::{DynRuntime, IntoRuntime},
    tls::{
        TlsOptions, TlsVersion,
        keylog::KeyLog,
        session::{IntoTlsSessionStore, Tickets},
        trust::{CertStore, Identity},
    },
};

cfg_select! {
    any(
        feature = "gzip",
        feature = "zstd",
        feature = "brotli",
        feature = "deflate"
    ) => {
        type Decompression<T> = self::layer::decoder::Decompression<T>;
        type DecompressionBody<T> = tower_http::decompression::DecompressionBody<T>;
    }
    _ => {
        type Decompression<T> = T;
        type DecompressionBody<T> = T;
    }
}

type ClientService =
    Timeout<ConfigService<Decompression<FollowRedirect<Retry<RetryPolicy, svc::Client>>>>>;

type BoxedClientService = BoxCloneSyncService<
    http::Request<Body>,
    http::Response<TimeoutBody<DecompressionBody<Incoming>>>,
    BoxError,
>;

type BoxedClientServiceLayer = BoxCloneSyncServiceLayer<
    BoxCloneSyncService<http::Request<Body>, http::Response<DecompressionBody<Incoming>>, BoxError>,
    http::Request<Body>,
    http::Response<DecompressionBody<Incoming>>,
    BoxError,
>;

/// An [`Client`] to make Requests with.
///
/// The Client has various configuration values to tweak, but the defaults
/// are set to what is usually the most commonly desired value. To configure a
/// [`Client`], use [`Client::builder`] with your chosen runtime.
///
/// The [`Client`] holds a connection pool internally, so it is advised that
/// you create one and **reuse** it.
///
/// You do **not** have to wrap the [`Client`] in an [`Rc`] or [`Arc`] to **reuse** it,
/// because it already uses an [`Arc`] internally.
///
/// [`Rc`]: std::rc::Rc
#[derive(Clone)]
pub struct Client(Arc<Either<ClientService, BoxedClientService>>);

/// A [`ClientBuilder`] can be used to create a [`Client`] with custom configuration.
#[must_use]
pub struct ClientBuilder {
    config: Config,
    runtime: DynRuntime,
}

pin_project! {
    /// The future returned by [`Client::execute`].
    #[project = PendingProj]
    pub enum Pending {
        Request {
            uri: Option<Uri>,
            // Keep the composed Tower state machine out of the public future.
            // An outer box bounds its size, not every inner poll frame:
            // https://github.com/seanmonstar/reqwest/issues/2718
            fut: Pin<Box<Oneshot<Either<ClientService, BoxedClientService>, HttpRequest<Body>>>>,
        },
        Error {
            error: Option<Error>,
        },
    }
}

struct Config {
    error: Option<Error>,
    headers: HeaderMap,
    orig_headers: OrigHeaderMap,
    #[cfg(any(
        feature = "gzip",
        feature = "zstd",
        feature = "brotli",
        feature = "deflate",
    ))]
    accept_encoding: AcceptEncoding,
    auto_sys_proxy: bool,
    retry_policy: retry::Policy,
    redirect_policy: redirect::Policy,
    referer: bool,
    timeout_options: TimeoutOptions,
    dns_overrides: HashMap<Cow<'static, str>, Vec<SocketAddr>>,
    dns_resolver: Option<Arc<dyn Resolve>>,
    https_only: bool,
    layers: Vec<BoxedClientServiceLayer>,
    svc: svc::Config,
}

// ===== impl Client =====

impl Client {
    /// Constructs a new [`Client`] using the selected runtime.
    ///
    /// # Panics
    ///
    /// This method panics if a TLS backend cannot be initialized.
    ///
    /// Use [`Client::builder`] if you wish to handle the failure as a [`crate::Error`]
    /// instead of panicking.
    #[inline]
    pub fn new<R>(runtime: R) -> Client
    where
        R: IntoRuntime,
    {
        Client::builder(runtime).build().expect("Client::new")
    }

    /// Creates a client builder with the selected runtime.
    /// Accepts a runtime value or an existing `Arc`; its DNS resolver is used
    /// unless explicitly overridden.
    pub fn builder<R>(runtime: R) -> ClientBuilder
    where
        R: IntoRuntime,
    {
        ClientBuilder {
            config: Config {
                error: None,
                headers: HeaderMap::new(),
                orig_headers: OrigHeaderMap::new(),
                #[cfg(any(
                    feature = "gzip",
                    feature = "zstd",
                    feature = "brotli",
                    feature = "deflate",
                ))]
                accept_encoding: AcceptEncoding::default(),
                auto_sys_proxy: true,
                retry_policy: retry::Policy::default(),
                redirect_policy: redirect::Policy::none(),
                referer: true,
                timeout_options: TimeoutOptions::default(),
                dns_overrides: HashMap::new(),
                dns_resolver: None,
                https_only: false,
                layers: Vec::new(),
                svc: svc::Config::default(),
            },
            runtime: DynRuntime::new(runtime),
        }
    }

    /// Creates a client builder using Tokio for tasks, timers and DNS.
    #[cfg(feature = "tokio-rt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "tokio-rt")))]
    pub fn builder_tokio() -> ClientBuilder {
        Self::builder(crate::rt::tokio::TokioRuntime)
    }

    /// Creates a client builder using Compio for tasks, timers and DNS.
    ///
    /// Use the client and its clones from a single Compio runtime thread; calling them from
    /// another thread panics. See [`CompioRuntime`](crate::rt::compio::CompioRuntime).
    #[cfg(feature = "compio-rt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "compio-rt")))]
    pub fn builder_compio() -> ClientBuilder {
        Self::builder(crate::rt::compio::CompioRuntime)
    }

    /// Convenience method to make a `GET` request to a URI.
    ///
    /// # Errors
    ///
    /// This method fails whenever the supplied `Uri` cannot be parsed.
    #[inline]
    pub fn get<U: IntoUri>(&self, uri: U) -> RequestBuilder {
        self.request(Method::GET, uri)
    }

    /// Convenience method to make a `POST` request to a URI.
    ///
    /// # Errors
    ///
    /// This method fails whenever the supplied `Uri` cannot be parsed.
    #[inline]
    pub fn post<U: IntoUri>(&self, uri: U) -> RequestBuilder {
        self.request(Method::POST, uri)
    }

    /// Convenience method to make a `PUT` request to a URI.
    ///
    /// # Errors
    ///
    /// This method fails whenever the supplied `Uri` cannot be parsed.
    #[inline]
    pub fn put<U: IntoUri>(&self, uri: U) -> RequestBuilder {
        self.request(Method::PUT, uri)
    }

    /// Convenience method to make a `PATCH` request to a URI.
    ///
    /// # Errors
    ///
    /// This method fails whenever the supplied `Uri` cannot be parsed.
    #[inline]
    pub fn patch<U: IntoUri>(&self, uri: U) -> RequestBuilder {
        self.request(Method::PATCH, uri)
    }

    /// Convenience method to make a `DELETE` request to a URI.
    ///
    /// # Errors
    ///
    /// This method fails whenever the supplied `Uri` cannot be parsed.
    #[inline]
    pub fn delete<U: IntoUri>(&self, uri: U) -> RequestBuilder {
        self.request(Method::DELETE, uri)
    }

    /// Convenience method to make a `HEAD` request to a URI.
    ///
    /// # Errors
    ///
    /// This method fails whenever the supplied `Uri` cannot be parsed.
    #[inline]
    pub fn head<U: IntoUri>(&self, uri: U) -> RequestBuilder {
        self.request(Method::HEAD, uri)
    }

    /// Convenience method to make a `OPTIONS` request to a URI.
    ///
    /// # Errors
    ///
    /// This method fails whenever the supplied `Uri` cannot be parsed.
    #[inline]
    pub fn options<U: IntoUri>(&self, uri: U) -> RequestBuilder {
        self.request(Method::OPTIONS, uri)
    }

    /// Start building a `Request` with the `Method` and `Uri`.
    ///
    /// Returns a `RequestBuilder`, which will allow setting headers and
    /// the request body before sending.
    ///
    /// # Errors
    ///
    /// This method fails whenever the supplied `Uri` cannot be parsed.
    pub fn request<U: IntoUri>(&self, method: Method, uri: U) -> RequestBuilder {
        let req = uri.into_uri().map(move |uri| Request::new(method, uri));
        RequestBuilder::new(self.clone(), req)
    }

    /// Upgrades the [`RequestBuilder`] to perform a
    /// websocket handshake. This returns a wrapped type, so you must do
    /// this after you set up your request, and just before you send the
    /// request.
    #[inline]
    #[cfg(feature = "ws")]
    #[cfg_attr(docsrs, doc(cfg(feature = "ws")))]
    pub fn websocket<U: IntoUri>(&self, uri: U) -> WebSocketRequestBuilder {
        WebSocketRequestBuilder::new(self.request(Method::GET, uri))
    }

    /// Executes a `Request`.
    ///
    /// A `Request` can be built manually with `Request::new()` or obtained
    /// from a RequestBuilder with `RequestBuilder::build()`.
    ///
    /// You should prefer to use the `RequestBuilder` and
    /// `RequestBuilder::send()`.
    ///
    /// # Errors
    ///
    /// This method fails if there was an error while sending request,
    /// redirect loop was detected or redirect limit was exhausted.
    pub fn execute(&self, request: Request) -> Pending {
        let req: HttpRequest<Body> = request.into();
        Pending::Request {
            uri: Some(req.uri().clone()),
            fut: Box::pin(Oneshot::new(self.0.as_ref().clone(), req)),
        }
    }
}

impl tower::Service<Request> for Client {
    type Response = Response;
    type Error = Error;
    type Future = Pending;

    #[inline(always)]
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    #[inline(always)]
    fn call(&mut self, req: Request) -> Self::Future {
        self.execute(req)
    }
}

impl tower::Service<Request> for &'_ Client {
    type Response = Response;
    type Error = Error;
    type Future = Pending;

    #[inline(always)]
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    #[inline(always)]
    fn call(&mut self, req: Request) -> Self::Future {
        self.execute(req)
    }
}

// ===== impl Pending =====

impl Future for Pending {
    type Output = Result<Response, Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (uri, res) = match self.project() {
            PendingProj::Request { uri, fut } => (uri, fut.as_mut().poll(cx)),
            PendingProj::Error { error } => {
                let err = error
                    .take()
                    .expect("Pending::Error polled after completion");
                return Poll::Ready(Err(err));
            }
        };

        let res = ready!(res);
        let uri = uri
            .take()
            .expect("Pending::Request polled after completion");
        let res = match res {
            Ok(res) => Ok(Response::new(res, uri)),
            Err(err) => {
                let mut err = err
                    .downcast::<Error>()
                    .map_or_else(Error::request, |err| *err);
                if err.uri().is_none() {
                    err = err.with_uri(uri);
                }
                Err(err)
            }
        };

        Poll::Ready(res)
    }
}

// ===== impl ClientBuilder =====

impl ClientBuilder {
    /// Returns a [`Client`] that uses this [`ClientBuilder`] configuration.
    ///
    /// # Errors
    ///
    /// This method fails if a TLS backend cannot be initialized.
    pub fn build(mut self) -> crate::Result<Client> {
        if let Some(err) = self.config.error {
            return Err(err);
        }

        // Prepare proxies
        if self.config.auto_sys_proxy {
            self.config
                .svc
                .conn_config
                .proxies
                .push(ProxyMatcher::system());
        }

        // Create base client service
        let service = {
            let resolver = {
                let mut resolver: Arc<dyn Resolve> = match self.config.dns_resolver {
                    Some(dns_resolver) => dns_resolver,
                    None => self.runtime.resolver(),
                };
                if !self.config.dns_overrides.is_empty() {
                    resolver = Arc::new(OverrideResolver::new(resolver, self.config.dns_overrides));
                }
                DynResolver::new(resolver)
            };
            svc::Client::new(self.runtime.clone(), resolver, self.config.svc)?
        };

        // Configured client service with layers
        let client = {
            let service = ServiceBuilder::new()
                .layer({
                    let policy = FollowRedirectPolicy::new(self.config.redirect_policy)
                        .with_referer(self.config.referer)
                        .with_https_only(self.config.https_only);
                    FollowRedirectLayer::with_policy(policy)
                })
                .layer(RetryLayer::new(RetryPolicy::new(self.config.retry_policy)))
                .service(service);

            #[cfg(any(
                feature = "gzip",
                feature = "zstd",
                feature = "brotli",
                feature = "deflate",
            ))]
            let service = ServiceBuilder::new()
                .layer(DecompressionLayer::new(self.config.accept_encoding))
                .service(service);

            let service = ServiceBuilder::new()
                .layer(ConfigServiceLayer::new(
                    self.config.https_only,
                    self.config.headers,
                    self.config.orig_headers,
                ))
                .service(service);

            if self.config.layers.is_empty() {
                let service = ServiceBuilder::new()
                    .layer(TimeoutLayer::new(self.runtime, self.config.timeout_options))
                    .service(service);

                Either::Left(service)
            } else {
                let service = self
                    .config
                    .layers
                    .into_iter()
                    .fold(BoxCloneSyncService::new(service), |service, layer| {
                        ServiceBuilder::new().layer(layer).service(service)
                    });

                let service = ServiceBuilder::new()
                    .layer(TimeoutLayer::new(self.runtime, self.config.timeout_options))
                    .service(service)
                    .map_err(crate::error::map_timeout_to_request_error);

                Either::Right(BoxCloneSyncService::new(service))
            }
        };

        Ok(Client(Arc::new(client)))
    }

    // Higher-level options

    /// Sets the `User-Agent` header to be used by this client.
    ///
    /// # Example
    ///
    /// ```rust
    /// # #[cfg(feature = "tokio-rt")] {
    /// use wreq::Client;
    ///
    /// # async fn doc() -> wreq::Result<()> {
    /// // Name your user agent after your app?
    /// static APP_USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"),);
    ///
    /// let client = Client::builder_tokio().user_agent(APP_USER_AGENT).build()?;
    /// let res = client.get("https://www.rust-lang.org").send().await?;
    /// # Ok(())
    /// # }
    /// # }
    /// ```
    pub fn user_agent<V>(mut self, value: V) -> ClientBuilder
    where
        V: TryInto<HeaderValue>,
        V::Error: Into<http::Error>,
    {
        match value.try_into() {
            Ok(value) => {
                self.config.headers.insert(USER_AGENT, value);
            }
            Err(err) => {
                self.config.error = Some(Error::builder(err.into()));
            }
        };
        self
    }

    /// Sets the default headers for every request.
    ///
    /// # Example
    ///
    /// ```rust
    /// # #[cfg(feature = "tokio-rt")] {
    /// use wreq::{Client, header};
    ///
    /// # async fn doc() -> wreq::Result<()> {
    /// let mut headers = header::HeaderMap::new();
    /// headers.insert("X-MY-HEADER", header::HeaderValue::from_static("value"));
    ///
    /// // Consider marking security-sensitive headers with `set_sensitive`.
    /// let mut auth_value = header::HeaderValue::from_static("secret");
    /// auth_value.set_sensitive(true);
    /// headers.insert(header::AUTHORIZATION, auth_value);
    ///
    /// // get a client builder
    /// let client = Client::builder_tokio().default_headers(headers).build()?;
    /// let res = client.get("https://www.rust-lang.org").send().await?;
    /// # Ok(())
    /// # }
    /// # }
    /// ```
    ///
    /// Override the default headers:
    ///
    /// ```rust
    /// # #[cfg(feature = "tokio-rt")] {
    /// use wreq::{Client, header};
    ///
    /// # async fn doc() -> wreq::Result<()> {
    /// let mut headers = header::HeaderMap::new();
    /// headers.insert("X-MY-HEADER", header::HeaderValue::from_static("value"));
    ///
    /// // get a client builder
    /// let client = Client::builder_tokio().default_headers(headers).build()?;
    /// let res = client
    ///     .get("https://www.rust-lang.org")
    ///     .header("X-MY-HEADER", "new_value")
    ///     .send()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// # }
    /// ```
    #[inline]
    pub fn default_headers(mut self, headers: HeaderMap) -> ClientBuilder {
        crate::util::replace_headers(&mut self.config.headers, headers);
        self
    }

    /// Sets the original headers for every request.
    #[inline]
    pub fn orig_headers(mut self, orig_headers: OrigHeaderMap) -> ClientBuilder {
        self.config.orig_headers.extend(orig_headers);
        self
    }

    /// Enable a persistent cookie store for the client.
    ///
    /// Cookies received in responses will be preserved and included in
    /// additional requests.
    ///
    /// By default, no cookie store is used.
    ///
    /// # Optional
    ///
    /// This requires the optional `cookies` feature to be enabled.
    #[inline]
    #[cfg(feature = "cookies")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cookies")))]
    pub fn cookie_store(mut self, enable: bool) -> ClientBuilder {
        if enable {
            self.cookie_provider(Arc::new(cookie::Jar::default()))
        } else {
            self.config.svc.cookie_store = None;
            self
        }
    }

    /// Set the persistent cookie store for the client.
    ///
    /// Cookies received in responses will be passed to this store, and
    /// additional requests will query this store for cookies.
    ///
    /// By default, no cookie store is used.
    ///
    /// # Optional
    ///
    /// This requires the optional `cookies` feature to be enabled.
    #[inline]
    #[cfg(feature = "cookies")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cookies")))]
    pub fn cookie_provider<C: cookie::IntoCookieStore>(mut self, cookie_store: C) -> ClientBuilder {
        self.config.svc.cookie_store = Some(cookie_store.into_shared());
        self
    }

    /// Enable auto gzip decompression by checking the `Content-Encoding` response header.
    ///
    /// If auto gzip decompression is turned on:
    ///
    /// - Requests without `Accept-Encoding` advertise `gzip`. Range requests use `Accept-Encoding:
    ///   identity` instead. The request body is **not** automatically compressed.
    /// - When receiving a response, if its headers contain a `Content-Encoding` value of `gzip`,
    ///   both `Content-Encoding` and `Content-Length` are removed from the headers' set. The
    ///   response body is automatically decompressed.
    ///
    /// If the `gzip` feature is turned on, the default option is enabled.
    ///
    /// # Optional
    ///
    /// This requires the optional `gzip` feature to be enabled
    #[inline]
    #[cfg(feature = "gzip")]
    #[cfg_attr(docsrs, doc(cfg(feature = "gzip")))]
    pub fn gzip(mut self, enable: bool) -> ClientBuilder {
        self.config.accept_encoding.gzip = enable;
        self
    }

    /// Enable auto brotli decompression by checking the `Content-Encoding` response header.
    ///
    /// If auto brotli decompression is turned on:
    ///
    /// - Requests without `Accept-Encoding` advertise `br`. Range requests use `Accept-Encoding:
    ///   identity` instead. The request body is **not** automatically compressed.
    /// - When receiving a response, if its headers contain a `Content-Encoding` value of `br`, both
    ///   `Content-Encoding` and `Content-Length` are removed from the headers' set. The response
    ///   body is automatically decompressed.
    ///
    /// If the `brotli` feature is turned on, the default option is enabled.
    ///
    /// # Optional
    ///
    /// This requires the optional `brotli` feature to be enabled
    #[inline]
    #[cfg(feature = "brotli")]
    #[cfg_attr(docsrs, doc(cfg(feature = "brotli")))]
    pub fn brotli(mut self, enable: bool) -> ClientBuilder {
        self.config.accept_encoding.brotli = enable;
        self
    }

    /// Enable auto zstd decompression by checking the `Content-Encoding` response header.
    ///
    /// If auto zstd decompression is turned on:
    ///
    /// - Requests without `Accept-Encoding` advertise `zstd`. Range requests use `Accept-Encoding:
    ///   identity` instead. The request body is **not** automatically compressed.
    /// - When receiving a response, if its headers contain a `Content-Encoding` value of `zstd`,
    ///   both `Content-Encoding` and `Content-Length` are removed from the headers' set. The
    ///   response body is automatically decompressed.
    ///
    /// If the `zstd` feature is turned on, the default option is enabled.
    ///
    /// # Optional
    ///
    /// This requires the optional `zstd` feature to be enabled
    #[inline]
    #[cfg(feature = "zstd")]
    #[cfg_attr(docsrs, doc(cfg(feature = "zstd")))]
    pub fn zstd(mut self, enable: bool) -> ClientBuilder {
        self.config.accept_encoding.zstd = enable;
        self
    }

    /// Enable auto deflate decompression by checking the `Content-Encoding` response header.
    ///
    /// If auto deflate decompression is turned on:
    ///
    /// - Requests without `Accept-Encoding` advertise `deflate`. Range requests use
    ///   `Accept-Encoding: identity` instead. The request body is **not** automatically compressed.
    /// - When receiving a response, if it's headers contain a `Content-Encoding` value that equals
    ///   to `deflate`, both values `Content-Encoding` and `Content-Length` are removed from the
    ///   headers' set. The response body is automatically decompressed.
    ///
    /// If the `deflate` feature is turned on, the default option is enabled.
    ///
    /// # Optional
    ///
    /// This requires the optional `deflate` feature to be enabled
    #[inline]
    #[cfg(feature = "deflate")]
    #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
    pub fn deflate(mut self, enable: bool) -> ClientBuilder {
        self.config.accept_encoding.deflate = enable;
        self
    }

    /// Disable auto response body zstd decompression.
    ///
    /// This method exists even if the optional `zstd` feature is not enabled.
    /// This can be used to ensure a `Client` doesn't use zstd decompression
    /// even if another dependency were to enable the optional `zstd` feature.
    #[inline]
    pub fn no_zstd(self) -> ClientBuilder {
        cfg_select! {
            feature = "zstd" => self.zstd(false),
            _ => self,
        }
    }

    /// Disable auto response body gzip decompression.
    ///
    /// This method exists even if the optional `gzip` feature is not enabled.
    /// This can be used to ensure a `Client` doesn't use gzip decompression
    /// even if another dependency were to enable the optional `gzip` feature.
    #[inline]
    pub fn no_gzip(self) -> ClientBuilder {
        cfg_select! {
            feature = "gzip" => self.gzip(false),
            _ => self,
        }
    }

    /// Disable auto response body brotli decompression.
    ///
    /// This method exists even if the optional `brotli` feature is not enabled.
    /// This can be used to ensure a `Client` doesn't use brotli decompression
    /// even if another dependency were to enable the optional `brotli` feature.
    #[inline]
    pub fn no_brotli(self) -> ClientBuilder {
        cfg_select! {
            feature = "brotli" => self.brotli(false),
            _ => self,
        }
    }

    /// Disable auto response body deflate decompression.
    ///
    /// This method exists even if the optional `deflate` feature is not enabled.
    /// This can be used to ensure a `Client` doesn't use deflate decompression
    /// even if another dependency were to enable the optional `deflate` feature.
    #[inline]
    pub fn no_deflate(self) -> ClientBuilder {
        cfg_select! {
            feature = "deflate" => self.deflate(false),
            _ => self,
        }
    }

    // Redirect options

    /// Set a `RedirectPolicy` for this client.
    ///
    /// Default is [`Policy::none()`](redirect::Policy::none), which returns redirect responses
    /// as-is. Use [`Policy::default()`](redirect::Policy::default) to follow up to 10 redirects.
    #[inline]
    pub fn redirect(mut self, policy: redirect::Policy) -> ClientBuilder {
        self.config.redirect_policy = policy;
        self
    }

    /// Enable or disable automatic `Referer` management during redirects.
    ///
    /// When enabled, redirect responses can control how an existing `Referer`
    /// is forwarded through `Referrer-Policy`. No header is added when the
    /// request has none.
    ///
    /// Default is `true`.
    #[inline]
    pub fn referer(mut self, enable: bool) -> ClientBuilder {
        self.config.referer = enable;
        self
    }

    // Retry options

    /// Set a request retry policy.
    pub fn retry(mut self, policy: retry::Policy) -> ClientBuilder {
        self.config.retry_policy = policy;
        self
    }

    // Proxy options

    /// Add a `Proxy` to the list of proxies the `Client` will use.
    ///
    /// # Note
    ///
    /// Adding a proxy will disable the automatic usage of the "system" proxy.
    ///
    /// # Example
    /// ```
    /// # #[cfg(feature = "tokio-rt")] {
    /// use wreq::{Client, Proxy};
    ///
    /// let proxy = Proxy::http("http://proxy:8080").unwrap();
    /// let client = Client::builder_tokio().proxy(proxy).build().unwrap();
    /// # }
    /// ```
    #[inline]
    pub fn proxy(mut self, proxy: Proxy) -> ClientBuilder {
        self.config
            .svc
            .conn_config
            .proxies
            .push(proxy.into_matcher());
        self.config.auto_sys_proxy = false;
        self
    }

    /// Clear all `Proxies`, so `Client` will use no proxy anymore.
    ///
    /// # Note
    /// To add a proxy exclusion list, use [crate::proxy::Proxy::no_proxy()]
    /// on all desired proxies instead.
    ///
    /// This also disables the automatic usage of the "system" proxy.
    #[inline]
    pub fn no_proxy(mut self) -> ClientBuilder {
        self.config.svc.conn_config.proxies.clear();
        self.config.auto_sys_proxy = false;
        self
    }

    // Timeout options

    /// Enables a request timeout.
    ///
    /// The timeout is applied from when the request starts connecting until the
    /// response body has finished.
    ///
    /// Default is no timeout.
    #[inline]
    pub fn timeout(mut self, timeout: Duration) -> ClientBuilder {
        self.config.timeout_options.total_timeout(timeout);
        self
    }

    /// Sets a timeout for waiting for response headers and reading each body frame.
    ///
    /// Time spent by the caller between body reads is not counted.
    ///
    /// Default is `None`.
    #[inline]
    pub fn read_timeout(mut self, timeout: Duration) -> ClientBuilder {
        self.config.timeout_options.read_timeout(timeout);
        self
    }

    /// Sets a time limit for establishing a connection.
    ///
    /// The timer starts after connector readiness and covers connector layers, DNS resolution,
    /// proxy setup, TCP and Unix dialing, TLS, and QUIC handshakes.
    /// After DNS resolution, the TCP address race also uses this limit, including when opening a
    /// SOCKS UDP control connection. QUIC handshakes use only the outer timer.
    /// If the outer timer expires first, the result is a [connect error](Error::is_connect),
    /// even when connecting through a proxy. Errors returned by a proxy dial or tunnel
    /// retain their [proxy connect classification](Error::is_proxy_connect).
    ///
    /// By default there is no connection timeout.
    #[inline]
    pub fn connect_timeout(mut self, timeout: Duration) -> ClientBuilder {
        self.config.svc.conn_config.connect_timeout = Some(timeout);
        self
    }

    /// Set whether connections should emit verbose logs.
    ///
    /// Enabling this option will emit [log][] messages at the `TRACE` level
    /// for read and write operations on TCP and Unix connections. HTTP/3
    /// connections are not traced.
    ///
    /// [log]: https://crates.io/crates/log
    #[inline]
    pub fn connection_verbose(mut self, verbose: bool) -> ClientBuilder {
        self.config.svc.conn_config.verbose = verbose;
        self
    }

    // HTTP options

    /// Sets how long an idle sender remains eligible for reuse.
    ///
    /// HTTP/1 idle time starts when the sender returns to the pool. For HTTP/2
    /// and HTTP/3, it starts when the last checkout ends, even if a stream is open.
    /// The default is 90 seconds. `None` disables time-based eviction.
    /// [`Duration::ZERO`] checks expiry on checkout without a periodic sweep.
    #[inline]
    pub fn pool_idle_timeout<D>(mut self, val: D) -> ClientBuilder
    where
        D: Into<Option<Duration>>,
    {
        self.config.svc.pool_config.idle_timeout = val.into();
        self
    }

    /// Limits idle HTTP/1 connections per connection group.
    ///
    /// The default is unlimited. Set `0` to disable pooling for all protocols.
    #[inline]
    pub fn pool_max_idle_per_host(mut self, max: usize) -> ClientBuilder {
        self.config.svc.pool_config.max_idle_per_host = max;
        self
    }

    /// Sets how many connection groups the pool tracks for least-recently-used eviction.
    ///
    /// A group shares an origin, a protocol selection, and connection settings, including
    /// any [`Group`](crate::Group). When a new group needs room, the pool evicts
    /// the least recently used idle group. A group skipped because its HTTP/2 or
    /// HTTP/3 sender is checked out counts again when its last checkout ends.
    /// Open streams can finish after eviction. The default and `0` are unlimited.
    #[inline]
    pub fn pool_max_size(mut self, max: usize) -> ClientBuilder {
        self.config.svc.pool_config.max_size = NonZeroUsize::new(max);
        self
    }

    /// Sets when the pool dials on a reuse miss. Defaults to [`PoolStrategy::Race`].
    #[inline]
    pub fn pool_strategy(mut self, strategy: PoolStrategy) -> ClientBuilder {
        self.config.svc.pool_config.strategy = strategy;
        self
    }

    /// Restrict the Client to be used with HTTPS only requests.
    ///
    /// Defaults to false.
    #[inline]
    pub fn https_only(mut self, enabled: bool) -> ClientBuilder {
        self.config.https_only = enabled;
        self
    }

    /// Uses HTTP/1 for both cleartext and TLS connections, without upgrading to H2.
    /// Only `http/1.1` is offered through TLS ALPN. A request-level
    /// [`version`](RequestBuilder::version) overrides this client setting.
    #[inline]
    pub fn http1_only(mut self) -> ClientBuilder {
        self.config.svc.protocol = Protocol::Http1;
        self
    }

    /// Uses HTTP/2 without falling back to HTTP/1.
    ///
    /// Cleartext connections use prior knowledge, without an HTTP/1 Upgrade.
    /// TLS connections offer only `h2` through ALPN; if the peer omits ALPN,
    /// the client still attempts H2 and fails if the peer cannot speak it.
    /// An explicit HTTP/1 [`version`](RequestBuilder::version) on a request
    /// overrides this setting, as does HTTP/3 with the `http3` feature, which
    /// connects over QUIC. A WebSocket handshake without an explicit version
    /// may still use a dedicated HTTP/1.1 connection.
    #[inline]
    #[cfg(feature = "http2")]
    #[cfg_attr(docsrs, doc(cfg(feature = "http2")))]
    pub fn http2_only(mut self) -> ClientBuilder {
        self.config.svc.protocol = Protocol::Http2;
        self
    }

    /// Uses HTTP/3 over QUIC without falling back to TCP.
    ///
    /// Enabling the `http3` feature alone does not select HTTP/3. HTTP/3 needs `https` URIs
    /// ([RFC 9114 Section 3.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.1)), and a
    /// request routed to an `http://` or `https://` proxy, including one from the environment,
    /// fails; use a `quic://` proxy, a SOCKS5 proxy with the `socks` feature, or
    /// [`no_proxy`](Self::no_proxy). An explicit HTTP/1 or HTTP/2 request
    /// [`version`](RequestBuilder::version) overrides this setting. A WebSocket handshake without
    /// an explicit version uses an established HTTP/3 connection whose peer enabled extended
    /// CONNECT, otherwise a dedicated HTTP/1.1 connection.
    #[cfg(feature = "http3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "http3")))]
    pub fn http3_only(mut self) -> ClientBuilder {
        self.config.svc.protocol = Protocol::Http3;
        self
    }

    /// Sets the HTTP/1 options for the client.
    #[inline]
    pub fn http1_options<T>(mut self, options: T) -> ClientBuilder
    where
        T: Into<Option<Http1Options>>,
    {
        self.config.svc.config.set(options.into());
        self
    }

    /// Sets the HTTP/2 options for the client.
    #[inline]
    #[cfg(feature = "http2")]
    #[cfg_attr(docsrs, doc(cfg(feature = "http2")))]
    pub fn http2_options<T>(mut self, options: T) -> ClientBuilder
    where
        T: Into<Option<Http2Options>>,
    {
        self.config.svc.config.set(options.into());
        self
    }

    /// Sets the HTTP/3 options for the client.
    #[cfg(feature = "http3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "http3")))]
    pub fn http3_options<T>(mut self, options: T) -> ClientBuilder
    where
        T: Into<Option<netty::http3::Http3Options>>,
    {
        self.config.svc.config.set(options.into());
        self
    }

    /// Sets the QUIC transport and TLS options for HTTP/3 connections, including `quic://`
    /// proxy hops.
    ///
    /// For TCP and Unix connections, use [`tls_options`](Self::tls_options) instead.
    #[cfg(feature = "http3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "http3")))]
    pub fn quic_options<T>(mut self, options: T) -> ClientBuilder
    where
        T: Into<Option<crate::quic::QuicOptions>>,
    {
        self.config.svc.config.set(options.into());
        self
    }

    // TCP options

    /// Set whether sockets have `TCP_NODELAY` enabled.
    ///
    /// Default is `true`.
    #[inline]
    pub fn tcp_nodelay(mut self, enabled: bool) -> ClientBuilder {
        self.config.svc.conn_config.tcp_config.nodelay = enabled;
        self
    }

    /// Set that all sockets have `SO_KEEPALIVE` set with the supplied duration.
    ///
    /// If `None`, the option will not be set.
    ///
    /// Default is 15 seconds.
    #[inline]
    pub fn tcp_keepalive<D>(mut self, val: D) -> ClientBuilder
    where
        D: Into<Option<Duration>>,
    {
        self.config.svc.conn_config.tcp_config.keepalive = val.into();
        self
    }

    /// Set that all sockets have `SO_KEEPALIVE` set with the supplied interval.
    ///
    /// If `None`, the option will not be set.
    ///
    /// Default is 15 seconds.
    #[inline]
    pub fn tcp_keepalive_interval<D>(mut self, val: D) -> ClientBuilder
    where
        D: Into<Option<Duration>>,
    {
        self.config.svc.conn_config.tcp_config.keepalive_interval = val.into();
        self
    }

    /// Set that all sockets have `SO_KEEPALIVE` set with the supplied retry count.
    ///
    /// If `None`, the option will not be set.
    ///
    /// Default is 3 retries.
    #[inline]
    pub fn tcp_keepalive_retries<C>(mut self, retries: C) -> ClientBuilder
    where
        C: Into<Option<u32>>,
    {
        self.config.svc.conn_config.tcp_config.keepalive_retries = retries.into();
        self
    }

    /// Set that all sockets have `TCP_USER_TIMEOUT` set with the supplied duration.
    ///
    /// This option controls how long transmitted data may remain unacknowledged before
    /// the connection is force-closed.
    ///
    /// If `None`, the option will not be set.
    ///
    /// Default is 30 seconds.
    #[inline]
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
    )]
    pub fn tcp_user_timeout<D>(mut self, val: D) -> ClientBuilder
    where
        D: Into<Option<Duration>>,
    {
        self.config.svc.conn_config.tcp_config.tcp_user_timeout = val.into();
        self
    }

    /// Set whether sockets have `SO_REUSEADDR` enabled.
    #[inline]
    pub fn tcp_reuse_address(mut self, enabled: bool) -> ClientBuilder {
        self.config.svc.conn_config.tcp_config.reuse_address = enabled;
        self
    }

    /// Set that all sockets have `SO_LINGER` set with the supplied duration.
    ///
    /// This option controls how long the socket lingers on close while data
    /// remains unsent. A duration of zero aborts the connection on close: unsent
    /// data is discarded, the connection is reset (`RST`) rather than going
    /// through the normal `FIN` termination sequence, and the socket does not
    /// enter `TIME_WAIT`.
    ///
    /// If `None`, the option will not be set and the operating system default
    /// applies.
    ///
    /// Default is `None`.
    #[inline]
    pub fn tcp_linger<D>(mut self, val: D) -> ClientBuilder
    where
        D: Into<Option<Duration>>,
    {
        self.config.svc.conn_config.tcp_config.linger = val.into();
        self
    }

    /// Sets the size of the TCP send buffer on this client socket.
    ///
    /// On most operating systems, this sets the `SO_SNDBUF` socket option.
    #[inline]
    pub fn tcp_send_buffer_size<S>(mut self, size: S) -> ClientBuilder
    where
        S: Into<Option<usize>>,
    {
        self.config.svc.conn_config.tcp_config.send_buffer_size = size.into();
        self
    }

    /// Sets the size of the TCP receive buffer on this client socket.
    ///
    /// On most operating systems, this sets the `SO_RCVBUF` socket option.
    #[inline]
    pub fn tcp_recv_buffer_size<S>(mut self, size: S) -> ClientBuilder
    where
        S: Into<Option<usize>>,
    {
        self.config.svc.conn_config.tcp_config.recv_buffer_size = size.into();
        self
    }

    /// Set the delay between connection attempts for
    /// [RFC 8305 (Happy Eyeballs v2)][RFC 8305].
    ///
    /// The first address is attempted immediately. Later addresses are started
    /// after this delay without waiting for the previous attempt to finish.
    ///
    /// If `None`, parallel connection attempts are disabled.
    ///
    /// HTTP/3 QUIC dials and SOCKS5 UDP target races use the same delay.
    ///
    /// Default is 300 milliseconds.
    ///
    /// [RFC 8305]: https://www.rfc-editor.org/rfc/rfc8305.html#section-5
    #[inline]
    pub fn tcp_happy_eyeballs_timeout<D>(mut self, val: D) -> ClientBuilder
    where
        D: Into<Option<Duration>>,
    {
        self.config.svc.conn_config.happy_eyeballs_timeout = val.into();
        self
    }

    /// Sets the local IP address for one address family.
    /// The other family keeps its setting. Passing `None` leaves both unchanged.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(feature = "tokio-rt")] {
    /// use std::net::IpAddr;
    /// use wreq::Client;
    ///
    /// let local_addr = IpAddr::from([12, 4, 1, 8]);
    /// let client = Client::builder_tokio()
    ///     .local_address(local_addr)
    ///     .build()
    ///     .unwrap();
    /// # }
    /// ```
    #[inline]
    pub fn local_address<T>(self, addr: T) -> ClientBuilder
    where
        T: Into<Option<IpAddr>>,
    {
        match addr.into() {
            Some(IpAddr::V4(addr)) => self.local_addresses(addr, None),
            Some(IpAddr::V6(addr)) => self.local_addresses(None, addr),
            None => self,
        }
    }

    /// Sets the local IPv4 and IPv6 addresses for new IP sockets.
    /// Passing `None` for either family keeps its current setting.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(feature = "tokio-rt")] {
    /// use std::net::{Ipv4Addr, Ipv6Addr};
    /// use wreq::Client;
    ///
    /// let ipv4 = Ipv4Addr::new(127, 0, 0, 1);
    /// let ipv6 = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1);
    /// let client = Client::builder_tokio()
    ///     .local_addresses(ipv4, ipv6)
    ///     .build()
    ///     .unwrap();
    /// # }
    /// ```
    #[inline]
    pub fn local_addresses<V4, V6>(mut self, ipv4: V4, ipv6: V6) -> ClientBuilder
    where
        V4: Into<Option<Ipv4Addr>>,
        V6: Into<Option<Ipv6Addr>>,
    {
        let (ipv4, ipv6) = (ipv4.into(), ipv6.into());
        self.config
            .svc
            .config
            .insert_if_some(ipv4)
            .insert_if_some(ipv6);
        self
    }

    /// Bind connections only on the specified network interface.
    ///
    /// This option is only available on the following operating systems:
    ///
    /// - Android
    /// - Fuchsia
    /// - Linux,
    /// - macOS and macOS-like systems (iOS, tvOS, watchOS and visionOS)
    /// - Solaris and illumos
    ///
    /// On Android, Linux, and Fuchsia, this uses the
    /// [`SO_BINDTODEVICE`][man-7-socket] socket option. On macOS and macOS-like
    /// systems, Solaris, and illumos, this instead uses the [`IP_BOUND_IF` and
    /// `IPV6_BOUND_IF`][man-7p-ip] socket options (as appropriate).
    ///
    /// Note that connections will fail if the provided interface name is not a
    /// network interface that currently exists when a connection is established.
    ///
    /// Direct HTTP/3 connections whose bindings match the client's share one UDP socket per
    /// address family. If the interface is removed and re-created, rebuild the client to bind
    /// those sockets to the new interface.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(feature = "tokio-rt")] {
    /// use wreq::Client;
    ///
    /// # fn doc() -> Result<(), wreq::Error> {
    /// let interface = "lo";
    /// let client = Client::builder_tokio()
    ///     .interface(interface)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// # }
    /// ```
    ///
    /// [man-7-socket]: https://man7.org/linux/man-pages/man7/socket.7.html
    /// [man-7p-ip]: https://docs.oracle.com/cd/E86824_01/html/E54777/ip-7p.html
    #[inline]
    #[cfg(any(
        target_os = "android",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "solaris",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "watchos",
    ))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(
            target_os = "android",
            target_os = "fuchsia",
            target_os = "illumos",
            target_os = "ios",
            target_os = "linux",
            target_os = "macos",
            target_os = "solaris",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "watchos",
        )))
    )]
    pub fn interface<T>(mut self, interface: T) -> ClientBuilder
    where
        T: Into<std::borrow::Cow<'static, str>>,
    {
        self.config
            .svc
            .config
            .insert(Arc::<str>::from(interface.into()));
        self
    }

    // TLS options

    /// Sets the identity to be used for client certificate authentication.
    ///
    /// The identity is also offered to `https://` and `quic://` proxies that request one.
    #[inline]
    pub fn tls_identity(mut self, identity: Identity) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.identity = Some(identity);
        self
    }

    /// Sets a custom certificate store for TLS server verification.
    ///
    /// This replaces bundled roots and BoringSSL's default verification paths, and also verifies
    /// `https://` and `quic://` proxies.
    #[inline]
    pub fn tls_cert_store(mut self, store: CertStore) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.cert_store = Some(store);
        self
    }

    /// Requires the TLS peer's certificate to pass verification. Defaults to `true`.
    ///
    /// Applies to targets and to `https://` and `quic://` proxies. Setting this to `false`
    /// lets the handshake continue after certificate verification failures, including a name
    /// mismatch even when [`tls_verify_hostname`](Self::tls_verify_hostname) is enabled.
    /// TLS still checks handshake signatures and integrity.
    ///
    /// # Warning
    ///
    /// Disabling certificate verification lets an attacker impersonate the peer.
    #[inline]
    pub fn tls_verify(mut self, verify: bool) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.verify = verify;
        self
    }

    /// Checks the connection's DNS name or IP address against the peer certificate.
    /// Defaults to `true`.
    ///
    /// Each hop uses its own host. An `https://` or `quic://` proxy uses the proxy host,
    /// and the target uses the request host. This check can reject a connection only when
    /// [`tls_verify`](Self::tls_verify) is enabled. Disabling it leaves certificate trust checks
    /// and any expected name set by
    /// [`CertStoreBuilder::verify_host`](crate::tls::trust::CertStoreBuilder::verify_host) in
    /// effect while `tls_verify` is enabled.
    ///
    /// # Warning
    ///
    /// If you disable this check without configuring an expected name, a trusted certificate
    /// issued for a different host can pass verification.
    #[inline]
    pub fn tls_verify_hostname(mut self, verify_hostname: bool) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.verify_hostname = verify_hostname;
        self
    }

    /// Configures the use of Server Name Indication (SNI) when connecting.
    ///
    /// Also applies to `https://` and `quic://` proxies, which receive the proxy host; IP literals
    /// are never sent. Defaults to `true`.
    #[inline]
    pub fn tls_sni(mut self, tls_sni: bool) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.sni = tls_sni;
        self
    }

    /// Configures TLS key logging for the client.
    #[inline]
    pub fn tls_keylog(mut self, keylog: KeyLog) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.keylog = Some(keylog);
        self
    }

    /// Set the minimum required TLS version for connections.
    ///
    /// By default the TLS backend's own default is used. HTTP/3 always uses
    /// TLS 1.3 and ignores this setting.
    #[inline]
    pub fn tls_min_version(mut self, version: TlsVersion) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.min_version = Some(version);
        self
    }

    /// Set the maximum allowed TLS version for connections.
    ///
    /// By default there's no maximum. HTTP/3 requires TLS 1.3, so a lower
    /// maximum makes every HTTP/3 connection fail.
    #[inline]
    pub fn tls_max_version(mut self, version: TlsVersion) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.max_version = Some(version);
        self
    }

    /// Add TLS information as `TlsInfo` extension to responses.
    ///
    /// # Optional
    ///
    /// feature to be enabled.
    #[inline]
    pub fn tls_info(mut self, tls_info: bool) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.tls_info = tls_info;
        self
    }

    /// Replaces the built-in TLS session store (1024 keys, up to two tickets per key).
    ///
    /// TCP/Unix TLS and QUIC share the store with separate keys scoped to this client and its
    /// session settings. Setting a store does not enable session resumption on its own.
    #[inline]
    pub fn tls_session_store<S: IntoTlsSessionStore>(mut self, store: S) -> ClientBuilder {
        self.config.svc.conn_config.tls_config.tickets =
            Arc::new(Tickets::new(Some(store.into_shared())));
        self
    }

    /// Sets the TLS options for TCP and Unix streams, including `https://` proxy hops.
    ///
    /// ALPN is not offered on proxy hops. For HTTP/3 connections, use `quic_options` instead.
    #[inline]
    pub fn tls_options<T>(mut self, options: T) -> ClientBuilder
    where
        T: Into<Option<TlsOptions>>,
    {
        self.config.svc.config.set(options.into());
        self
    }

    // DNS options

    /// Override DNS resolution for specific domains to a particular IP address.
    ///
    /// Warning
    ///
    /// Since the DNS protocol has no notion of ports, if you wish to send
    /// traffic to a particular port you must include this port in the URI
    /// itself, any port in the overridden addr will be ignored and traffic sent
    /// to the conventional port for the given scheme (e.g. 80 for http).
    #[inline]
    pub fn resolve<D>(self, domain: D, addr: SocketAddr) -> ClientBuilder
    where
        D: Into<Cow<'static, str>>,
    {
        self.resolve_to_addrs(domain, std::iter::once(addr))
    }

    /// Override DNS resolution for specific domains to particular IP addresses.
    ///
    /// Warning
    ///
    /// Since the DNS protocol has no notion of ports, if you wish to send
    /// traffic to a particular port you must include this port in the URI
    /// itself, any port in the overridden addresses will be ignored and traffic sent
    /// to the conventional port for the given scheme (e.g. 80 for http).
    #[inline]
    pub fn resolve_to_addrs<D, A>(mut self, domain: D, addrs: A) -> ClientBuilder
    where
        D: Into<Cow<'static, str>>,
        A: IntoIterator<Item = SocketAddr>,
    {
        self.config
            .dns_overrides
            .insert(domain.into(), addrs.into_iter().collect());
        self
    }

    /// Override the DNS resolver implementation.
    ///
    /// Pass any type implementing `IntoResolve`.
    /// Overrides for specific names passed to `resolve` and `resolve_to_addrs` will
    /// still be applied on top of this resolver.
    #[inline]
    pub fn dns_resolver<R: IntoResolve>(mut self, resolver: R) -> ClientBuilder {
        self.config.dns_resolver = Some(resolver.into_shared());
        self
    }

    // Tower middleware options

    /// Adds a new Tower [`Layer`](https://docs.rs/tower/latest/tower/trait.Layer.html) to the
    /// request [`Service`](https://docs.rs/tower/latest/tower/trait.Service.html) which is responsible
    /// for request processing.
    ///
    /// Each subsequent invocation of this function will wrap previous layers.
    ///
    /// If configured, the `timeout` will be the outermost layer.
    ///
    /// Example usage:
    /// ```
    /// # #[cfg(feature = "tokio-rt")] {
    /// use std::time::Duration;
    /// use tower::timeout::TimeoutLayer;
    /// use wreq::Client;
    ///
    /// let client = Client::builder_tokio()
    ///     .timeout(Duration::from_millis(200))
    ///     .layer(TimeoutLayer::new(Duration::from_millis(50)))
    ///     .build()
    ///     .unwrap();
    /// # }
    /// ```
    #[inline]
    pub fn layer<L>(mut self, layer: L) -> ClientBuilder
    where
        L: Layer<
                BoxCloneSyncService<
                    http::Request<Body>,
                    http::Response<DecompressionBody<Incoming>>,
                    BoxError,
                >,
            > + Send
            + Sync
            + 'static,
        L::Service: Service<
                http::Request<Body>,
                Response = http::Response<DecompressionBody<Incoming>>,
                Error = BoxError,
                Future: Send + 'static,
            > + Clone
            + Send
            + Sync
            + 'static,
    {
        let layer = BoxCloneSyncServiceLayer::new(layer);
        self.config.layers.push(layer);
        self
    }

    /// Adds a Tower [`Layer`](https://docs.rs/tower/latest/tower/trait.Layer.html) around
    /// connection establishment, including TCP, proxies, TLS and QUIC.
    /// Both transport paths share the same layer stack.
    ///
    /// Each subsequent invocation of this function will wrap previous layers.
    ///
    /// Connector errors pass through these layers. If the outer
    /// [`connection timeout`](Self::connect_timeout) cancels a pending call, that timeout is
    /// returned outside the layer stack.
    ///
    /// Example usage:
    /// ```
    /// # #[cfg(feature = "tokio-rt")] {
    /// use std::time::Duration;
    /// use tower::limit::ConcurrencyLimitLayer;
    /// use tower::timeout::TimeoutLayer;
    /// use wreq::Client;
    ///
    /// let client = Client::builder_tokio()
    ///     // The outer connection timeout starts after concurrency admission.
    ///     .connect_timeout(Duration::from_millis(200))
    ///     // underneath the concurrency check, so only after concurrency limit lets us through
    ///     .connector_layer(TimeoutLayer::new(Duration::from_millis(50)))
    ///     .connector_layer(ConcurrencyLimitLayer::new(2))
    ///     .build()
    ///     .unwrap();
    /// # }
    /// ```
    #[inline]
    pub fn connector_layer<L>(mut self, layer: L) -> ClientBuilder
    where
        L: Layer<BoxedConnectService> + Send + Sync + 'static,
        L::Service: Service<Unnameable, Response = Conn, Error = BoxError, Future: Send + 'static>
            + Clone
            + Send
            + Sync
            + 'static,
    {
        let layer = BoxCloneSyncServiceLayer::new(layer);
        self.config.svc.conn_config.layers.push(layer);
        self
    }

    // Emulation options

    /// Applies the emulation's headers and protocol options.
    /// Supplied options and headers replace matching entries; absent ones stay and original
    /// header names append. Does not create a connection group.
    #[inline]
    pub fn emulation<T: IntoEmulation>(mut self, emulation: T) -> ClientBuilder {
        let emulate::Emulation(headers, orig_headers, connect_config) = emulation.into_emulation();
        self.config.svc.config.extend(connect_config);
        self.default_headers(headers).orig_headers(orig_headers)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_future_size() {
        let s = std::mem::size_of::<super::Pending>();
        assert!(s <= 360, "size_of::<Pending>() == {s}, too big");
    }

    #[tokio::test]
    async fn error_has_url() {
        let u = "http://does.not.exist.local/ever";
        let err = crate::Client::new(crate::rt::tokio::TokioRuntime)
            .get(u)
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.uri().unwrap(), u, "{err:?}");
    }
}

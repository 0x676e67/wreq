//! Low-level Tower service for request preparation, pool checkout, and unsent retries.
//!
//! [`Client`] prepares the connection config and pool key once, then checks out a sender
//! and applies the negotiated protocol and cookies. Unsent retries reuse the prepared
//! request without cloning its body.

mod dispatch;
mod prepare;
mod retry;

#[cfg(feature = "cookies")]
use std::sync::Arc;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use http::Response;
use netty::body::Incoming;
use tower::{BoxError, Service};

use self::{dispatch::Dispatch, prepare::Prepared, retry::Retry};
use super::{error, pool, proto};
#[cfg(feature = "cookies")]
use crate::cookie::CookieStore;
use crate::{
    Body, Version,
    config::{ConnectConfig, RequestConfig},
    conn::{self, Conn, Unnameable},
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
        let dispatch = match Prepared::prepare(
            &mut request,
            &self.version,
            &self.config,
            self.pool.is_enabled(),
        ) {
            Ok(prepared) => Dispatch {
                #[cfg(feature = "cookies")]
                cookie_store: self.cookie_store.fetch(request.extensions()).cloned(),
                prepared,
                pool: self.pool.clone(),
            },
            Err(error) => return ResponseFuture::Error(Some(error)),
        };

        ResponseFuture::Pending(Retry::new(request, dispatch))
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

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
    };

    use futures_util::future::{self, Ready};
    #[cfg(feature = "cookies")]
    use http::{HeaderValue, header::COOKIE};
    use http::{Method, Response, Uri};
    use tower::{BoxError, Service, ServiceExt};

    use super::{
        Client, Config,
        prepare::Prepared,
        retry::{Attempt, AttemptOutcome, Retry, Retryable, Step},
    };
    #[cfg(feature = "cookies")]
    use crate::cookie::{CookieStore, Cookies};
    use crate::{
        Body, Version,
        client::{
            error::{self, ErrorKind},
            pool, proto,
            upgrade::{self, Plan},
        },
        config::{ConnectConfig, RequestConfig},
        conn::{Conn, Unnameable},
        rt::{DynRuntime, tokio::TokioRuntime},
    };

    impl<F, T> Attempt for F
    where
        F: FnMut(http::Request<Body>) -> AttemptOutcome<T>,
    {
        type Output = T;
        type State = std::convert::Infallible;

        fn start(
            &mut self,
            request: http::Request<Body>,
            _uri: &Uri,
            _cx: &mut Context<'_>,
        ) -> Step<Self::State, Self::Output> {
            Step::Ready(self(request))
        }

        fn poll(
            &mut self,
            state: &mut Self::State,
            _uri: &Uri,
            _cx: &mut Context<'_>,
        ) -> Poll<AttemptOutcome<Self::Output>> {
            match *state {}
        }
    }

    fn client<F>(config: Config, connect: F) -> Client<tower::util::ServiceFn<F>, TokioRuntime>
    where
        F: Fn(Unnameable) -> Ready<Result<Conn, BoxError>> + Clone + Send + Sync + 'static,
    {
        let proto = proto::Builder::new(DynRuntime::new(TokioRuntime), &config.config);
        Client {
            pool: pool::Pool::new(
                tower::service_fn(connect),
                TokioRuntime,
                config.pool_config,
                proto,
            ),
            version: RequestConfig::new(config.version),
            config: RequestConfig::new(config.config),
            #[cfg(feature = "cookies")]
            cookie_store: RequestConfig::new(config.cookie_store),
        }
    }

    #[test]
    fn preparation_errors_are_reported_once_in_validation_order() {
        let mut client = client(Config::default(), |_| {
            panic!("invalid request reached dial")
        });
        for (method, expected) in [
            (Method::GET, "client error (UserUnsupportedRequestMethod)"),
            (
                Method::CONNECT,
                "client error (SendRequest): extended CONNECT does not support a request body",
            ),
        ] {
            // Both the body and the selected HTTP version are invalid for Extended CONNECT.
            let request = http::Request::builder()
                .method(method)
                .uri("https://localhost/")
                .extension(RequestConfig::<Version>::new(Version::HTTP_11))
                .extension(RequestConfig::<upgrade::Upgrade>::new(Some(
                    upgrade::Upgrade::extended_connect("chat"),
                )))
                .body(Body::from("payload"))
                .unwrap();
            let mut task = tokio_test::task::spawn(client.call(request));
            let Poll::Ready(Err(error)) = task.poll() else {
                panic!("preparation must fail on the first poll");
            };
            assert_eq!(error.to_string(), expected);
            assert!(task.poll().is_pending());
        }
    }

    #[test]
    fn disabled_pool_skips_keys_without_losing_extended_connect() {
        let config = RequestConfig::new(ConnectConfig::default());
        let prepare = |method: Method, upgrade: Option<upgrade::Upgrade>, version: Version| {
            let mut request = http::Request::builder()
                .method(method)
                .uri("https://localhost/")
                .extension(RequestConfig::<upgrade::Upgrade>::new(upgrade))
                .body(Body::default())
                .unwrap();
            Prepared::prepare(&mut request, &RequestConfig::new(version), &config, false)
                .unwrap()
                .plan
        };
        assert!(matches!(
            prepare(Method::GET, None, Version::AUTO),
            Plan::Standard {
                key: None,
                protocol: None
            }
        ));
        assert!(matches!(
            prepare(
                Method::GET,
                Some(upgrade::Upgrade::adaptive("chat")),
                Version::AUTO
            ),
            Plan::Dedicated
        ));
        #[cfg(any(feature = "http2", feature = "http3"))]
        for version in [
            #[cfg(feature = "http2")]
            Version::HTTP_2,
            #[cfg(feature = "http3")]
            Version::HTTP_3,
        ] {
            let upgrade = upgrade::Upgrade::extended_connect(upgrade::Protocol::WEBSOCKET);
            assert!(matches!(
                prepare(Method::CONNECT, Some(upgrade), version),
                Plan::Standard { key: None, protocol: Some(protocol) } if protocol == upgrade::Protocol::WEBSOCKET
            ));
        }
    }

    #[test]
    fn entry_checks_reject_requests_and_strip_userinfo_before_keying() {
        let connect_config = RequestConfig::new(ConnectConfig::default());
        let auto = RequestConfig::default();
        let prepare = |mut request: http::Request<Body>| {
            Prepared::prepare(&mut request, &auto, &connect_config, true)
                .map(|prepared| (request, prepared))
        };
        for (method, version, uri, kind) in [
            (
                Method::CONNECT,
                http::Version::HTTP_10,
                "http://localhost/",
                "UserUnsupportedRequestMethod",
            ),
            (
                Method::GET,
                http::Version::HTTP_09,
                "http://localhost/",
                "UserUnsupportedVersion",
            ),
            (
                Method::GET,
                http::Version::HTTP_11,
                "/relative",
                "UserAbsoluteUriRequired",
            ),
        ] {
            let request = http::Request::builder()
                .method(method)
                .version(version)
                .uri(uri)
                .body(Body::default())
                .unwrap();
            let Err(error) = prepare(request) else {
                panic!("{kind} must reject the request");
            };
            assert_eq!(error.to_string(), format!("client error ({kind})"));
        }

        let prepare_uri =
            |uri| prepare(http::Request::get(uri).body(Body::default()).unwrap()).unwrap();
        let (_, plain) = prepare_uri("http://localhost/");
        let (userinfo_req, userinfo) = prepare_uri("http://user:pw@localhost/");
        let Plan::Standard {
            key: Some(key),
            protocol: None,
        } = plain.plan
        else {
            panic!("ordinary requests must use the pool");
        };
        assert_eq!(userinfo_req.uri(), "http://localhost/");
        assert!(
            matches!(userinfo.plan, Plan::Standard { key: Some(other), protocol: None } if other == key)
        );

        let prepare_upgrade = |method: Method,
                               request_version: Option<Version>,
                               client_version: Version,
                               u: upgrade::Upgrade| {
            let mut builder = http::Request::builder()
                .method(method)
                .uri("https://localhost/");
            if let Some(request_version) = request_version {
                if let Some(wire) = request_version.into_inner() {
                    builder = builder.version(wire);
                }
                builder = builder.extension(RequestConfig::<Version>::new(request_version));
            }
            let mut request = builder
                .extension(RequestConfig::<upgrade::Upgrade>::new(Some(u)))
                .body(Body::default())
                .unwrap();
            let version = RequestConfig::new(client_version);
            Prepared::prepare(&mut request, &version, &connect_config, true)
        };

        #[cfg(feature = "http2")]
        let (_, plain_https) = prepare_uri("https://localhost/");
        let http1 =
            prepare_upgrade(Method::GET, None, Version::AUTO, upgrade::Upgrade::http1()).unwrap();
        assert!(matches!(http1.plan, Plan::Dedicated));

        let adaptive = prepare_upgrade(
            Method::GET,
            None,
            Version::AUTO,
            upgrade::Upgrade::adaptive(upgrade::Protocol::WEBSOCKET),
        )
        .unwrap();
        #[cfg(not(feature = "http2"))]
        assert!(matches!(adaptive.plan, Plan::Dedicated));
        #[cfg(feature = "http2")]
        {
            let Plan::Standard { key: Some(key), .. } = plain_https.plan else {
                panic!("ordinary HTTPS requests must use the pool");
            };
            assert!(matches!(adaptive.plan, Plan::Adaptive { key: probe, .. } if probe == key));

            // Explicit HTTP/1.1 suppresses H2 probing even on an HTTP/2-only client.
            let adaptive_h1 = prepare_upgrade(
                Method::GET,
                Some(Version::HTTP_11),
                Version::HTTP_2,
                upgrade::Upgrade::adaptive(upgrade::Protocol::WEBSOCKET),
            )
            .unwrap();
            assert!(matches!(adaptive_h1.plan, Plan::Dedicated));

            // Explicit Auto probes the Auto pool group even on an HTTP/1-only client.
            let adaptive_auto = prepare_upgrade(
                Method::GET,
                Some(Version::AUTO),
                Version::HTTP_11,
                upgrade::Upgrade::adaptive(upgrade::Protocol::WEBSOCKET),
            )
            .unwrap();
            assert!(
                matches!(adaptive_auto.plan, Plan::Adaptive { key: probe, .. } if probe == key)
            );
        }

        // A middleware can supply the HTTP/1.0 wire version or a separate version override.
        let adaptive = upgrade::Upgrade::adaptive("chat");
        for (method, wire, requested, upgrade, expected) in [
            (
                Method::GET,
                http::Version::HTTP_10,
                None,
                adaptive.clone(),
                "UserUnsupportedVersion",
            ),
            (
                Method::GET,
                http::Version::HTTP_11,
                Some(Version::HTTP_10),
                adaptive.clone(),
                "UserUnsupportedVersion",
            ),
            (
                Method::CONNECT,
                http::Version::HTTP_11,
                Some(Version::HTTP_10),
                adaptive,
                "UserUnsupportedRequestMethod",
            ),
            (
                Method::CONNECT,
                http::Version::HTTP_11,
                Some(Version::HTTP_10),
                upgrade::Upgrade::http1(),
                "UserUnsupportedRequestMethod",
            ),
        ] {
            let mut request = http::Request::builder()
                .method(method)
                .uri("https://localhost/")
                .version(wire)
                .extension(RequestConfig::<Version>::new(requested))
                .extension(RequestConfig::<upgrade::Upgrade>::new(Some(upgrade)))
                .body(Body::default())
                .unwrap();
            assert_eq!(
                Prepared::prepare(&mut request, &auto, &connect_config, true)
                    .err()
                    .unwrap()
                    .to_string(),
                format!("client error ({expected})")
            );
        }

        for (method, request_version, client_version, u, expected) in [
            (
                Method::GET,
                None,
                Version::AUTO,
                upgrade::Upgrade::extended_connect(upgrade::Protocol::WEBSOCKET),
                "client error (UserUnsupportedRequestMethod)",
            ),
            (
                Method::CONNECT,
                Some(Version::HTTP_11),
                Version::AUTO,
                upgrade::Upgrade::extended_connect(upgrade::Protocol::WEBSOCKET),
                "client error (UserUnsupportedVersion): extended CONNECT requires HTTP/2 or HTTP/3",
            ),
            #[cfg(feature = "http2")]
            (
                Method::GET,
                Some(Version::HTTP_2),
                Version::AUTO,
                upgrade::Upgrade::http1(),
                "client error (UserUnsupportedVersion)",
            ),
            #[cfg(feature = "http3")]
            (
                Method::CONNECT,
                None,
                Version::HTTP_3,
                upgrade::Upgrade::extended_connect(upgrade::Protocol::from_static("custom")),
                "client error (UserUnsupportedVersion): extended CONNECT protocol is not supported on HTTP/3",
            ),
        ] {
            assert_eq!(
                prepare_upgrade(method, request_version, client_version, u)
                    .err()
                    .unwrap()
                    .to_string(),
                expected
            );
        }

        // Adaptive upgrade skips HTTP/3 probing when the protocol is unsupported on HTTP/3.
        #[cfg(feature = "http3")]
        {
            let adaptive_h3 = prepare_upgrade(
                Method::GET,
                None,
                Version::HTTP_3,
                upgrade::Upgrade::adaptive(upgrade::Protocol::from_static("custom")),
            )
            .unwrap();
            assert!(matches!(adaptive_h3.plan, Plan::Dedicated));
        }
    }

    #[tokio::test]
    async fn unsent_retries_restore_request_state_and_respect_reused_flag() {
        use http_body_util::BodyExt;

        let connect_config = RequestConfig::new(ConnectConfig::default());
        let auto = RequestConfig::default();
        for reused in [true, false] {
            let mut calls = 0;
            let mut request = http::Request::builder()
                .version(http::Version::HTTP_10)
                .uri("http://localhost/upload?part=1")
                .body(Body::from("payload"))
                .unwrap();
            let prepared = Prepared::prepare(&mut request, &auto, &connect_config, true).unwrap();
            assert!(matches!(prepared.plan, Plan::Standard { key: Some(_), .. }));

            let mut retry = Retry::new(request, |mut request: http::Request<Body>| {
                calls += 1;
                if calls == 1 {
                    *request.uri_mut() = Uri::from_static("/upload?part=1");
                    *request.version_mut() = http::Version::HTTP_2;
                    #[cfg(feature = "cookies")]
                    request
                        .headers_mut()
                        .append(COOKIE, HeaderValue::from_static("h2=1"));
                    AttemptOutcome::Unsent {
                        retry: Box::new(Retryable {
                            error: error::Error::new(
                                ErrorKind::Canceled,
                                std::io::Error::other("unsent"),
                            ),
                            request,
                        }),
                        connection_reused: reused,
                    }
                } else {
                    assert_eq!(request.uri(), "http://localhost/upload?part=1");
                    assert_eq!(request.version(), http::Version::HTTP_10);
                    #[cfg(feature = "cookies")]
                    assert!(!request.headers().contains_key(COOKIE));
                    if calls == 2 {
                        AttemptOutcome::CheckoutCanceled(Box::new(Retryable {
                            error: error::Error::from_kind(ErrorKind::Connect),
                            request,
                        }))
                    } else {
                        AttemptOutcome::Done(Ok(request.into_body()))
                    }
                }
            });

            let result = if reused {
                let mut task = tokio_test::task::spawn(retry);
                assert!(task.poll().is_pending());
                assert!(task.is_woken());
                let Poll::Ready(result) = task.poll() else {
                    panic!("the third attempt must finish on the next poll");
                };
                result
            } else {
                Pin::new(&mut retry).await
            };

            if reused {
                assert_eq!(calls, 3);
                let body = result.unwrap().collect().await.unwrap().to_bytes();
                assert_eq!(body, "payload");
            } else {
                let error = result.unwrap_err();
                assert_eq!(calls, 1);
                assert!(error.is::<error::Error>());
                assert_eq!(error.source().unwrap().to_string(), "unsent");
            }
        }

        #[cfg(feature = "cookies")]
        {
            let mut calls = 0;
            let request = http::Request::builder()
                .uri("https://localhost/")
                .header(COOKIE, "user=1")
                .header(COOKIE, "other=2")
                .body(Body::default())
                .unwrap();
            Retry::new(request, |request: http::Request<Body>| {
                let values: Vec<_> = request.headers().get_all(COOKIE).iter().collect();
                assert_eq!(values, ["user=1", "other=2"]);
                calls += 1;
                if calls == 1 {
                    AttemptOutcome::Unsent {
                        retry: Box::new(Retryable {
                            error: error::Error::from_kind(ErrorKind::Canceled),
                            request,
                        }),
                        connection_reused: true,
                    }
                } else {
                    AttemptOutcome::Done(Ok(()))
                }
            })
            .await
            .unwrap();
            assert_eq!(calls, 2);
        }
    }

    #[tokio::test]
    async fn connect_config_reaches_the_connector_without_partitioning_the_pool() {
        use bytes::Bytes;
        use http_body_util::Empty;

        struct DialOption(u8);

        let attempts = Arc::new(crate::sync::Mutex::new(Vec::new()));
        let connect = {
            let attempts = attempts.clone();
            move |Unnameable(request)| {
                attempts.lock().push(
                    request
                        .body()
                        .get_ref::<DialOption>()
                        .map(|option| option.0),
                );
                let (client, server) = tokio::io::duplex(4096);
                let service = hyper::service::service_fn(|_| async {
                    Ok::<_, std::convert::Infallible>(Response::new(Empty::<Bytes>::new()))
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(server), service),
                );
                future::ready(Ok::<_, BoxError>(Conn::test(client)))
            }
        };
        let mut config = ConnectConfig::default();
        config.insert(DialOption(1));
        let mut client = client(
            Config {
                version: Some(Version::HTTP_11),
                config,
                ..Config::default()
            },
            connect,
        );
        for (uri, option) in [
            ("http://localhost/", None),
            ("http://localhost/", Some(DialOption(2))),
            ("http://localhost:8080/", Some(DialOption(3))),
        ] {
            let mut request = http::Request::get(uri).body(Body::default()).unwrap();
            if let Some(option) = option {
                RequestConfig::<ConnectConfig>::get_mut(request.extensions_mut())
                    .get_or_insert_default()
                    .insert(option);
            }
            let response = client.ready().await.unwrap().call(request).await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
        }
        assert_eq!(*attempts.lock(), [Some(1), Some(3)]);
    }

    #[cfg(feature = "cookies")]
    #[tokio::test]
    async fn cookies_keep_the_request_uri_of_a_connect_target() {
        use std::convert::Infallible;

        use http_body_util::BodyExt;

        #[derive(Default)]
        struct Recorder(crate::sync::Mutex<Vec<String>>);

        impl CookieStore for Recorder {
            fn set_cookies(&self, _: &mut dyn Iterator<Item = &HeaderValue>, uri: &Uri) {
                self.0.lock().push(format!("set {uri}"));
            }

            fn cookies(&self, uri: &Uri, _: Version) -> Cookies {
                self.0.lock().push(format!("get {uri}"));
                Cookies::Compressed(HeaderValue::from_static("a=1"))
            }
        }

        let connect = |_: Unnameable| {
            let (client, server) = tokio::io::duplex(16384);
            let service =
                hyper::service::service_fn(|request: http::Request<hyper::body::Incoming>| {
                    let target = format!("{} {:?}", request.uri(), request.headers()[COOKIE]);
                    let mut response = Response::builder().status(http::StatusCode::FORBIDDEN);
                    if request.method() == Method::CONNECT {
                        response = response.header(http::header::SET_COOKIE, "b=2");
                    }
                    future::ready(Ok::<_, Infallible>(response.body(target).unwrap()))
                });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(server), service),
            );
            future::ready(Ok::<_, BoxError>(crate::conn::Conn::test(client)))
        };
        let store = Arc::new(Recorder::default());
        let mut client = client(
            Config {
                cookie_store: Some(store.clone()),
                ..Config::default()
            },
            connect,
        );
        let response = client
            .ready()
            .await
            .unwrap()
            .call(
                http::Request::connect("http://localhost/")
                    .body(Body::default())
                    .unwrap(),
            )
            .await
            .unwrap();

        let target = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(target, "localhost:80 \"a=1\"");

        // Responses without `Set-Cookie` must not invoke `CookieStore::set_cookies`.
        let response = client
            .ready()
            .await
            .unwrap()
            .call(
                http::Request::get("http://localhost/")
                    .body(Body::default())
                    .unwrap(),
            )
            .await
            .unwrap();
        let _ = response.into_body().collect().await.unwrap();
        assert_eq!(
            *store.0.lock(),
            [
                "get http://localhost/",
                "set http://localhost/",
                "get http://localhost/",
            ]
        );
    }

    #[cfg(any(feature = "http2", feature = "http3"))]
    #[test]
    fn adaptive_upgrade_is_restored_after_extended_connect() {
        use http::header::{CONNECTION, SEC_WEBSOCKET_KEY, UPGRADE};

        let connect_config = RequestConfig::new(ConnectConfig::default());
        let auto = RequestConfig::default();
        for (method, client_version, target_version, protocol, expected_headers) in [
            #[cfg(feature = "http2")]
            (
                Method::GET,
                Version::AUTO,
                http::Version::HTTP_2,
                upgrade::Protocol::WEBSOCKET,
                ["origin", "x-keep"].as_slice(),
            ),
            #[cfg(feature = "http3")]
            (
                Method::GET,
                Version::HTTP_3,
                http::Version::HTTP_3,
                upgrade::Protocol::WEBSOCKET,
                ["origin", "x-keep"].as_slice(),
            ),
            #[cfg(feature = "http2")]
            (
                Method::POST,
                Version::HTTP_2,
                http::Version::HTTP_2,
                upgrade::Protocol::from_static("custom"),
                ["origin", "sec-websocket-key", "x-keep"].as_slice(),
            ),
        ] {
            let mut request = http::Request::builder()
                .method(method.clone())
                .uri("https://localhost/chat")
                .header(http::header::ORIGIN, "https://localhost")
                .header(UPGRADE, protocol.as_str())
                .header(CONNECTION, "Upgrade")
                .header(CONNECTION, " X-Hop, coOkie, ")
                .header("x-hop", "hop-value")
                .header(SEC_WEBSOCKET_KEY, "nonce")
                .header("x-keep", "1")
                .extension(RequestConfig::<upgrade::Upgrade>::new(Some(
                    upgrade::Upgrade::adaptive(protocol.clone()),
                )))
                .body(Body::default())
                .unwrap();
            for _ in 0..16 {
                request
                    .headers_mut()
                    .append("x-keep", http::HeaderValue::from_static("extra"));
            }
            let original = request.headers().clone();
            let version = RequestConfig::new(client_version);
            let prepared =
                Prepared::prepare(&mut request, &version, &connect_config, true).unwrap();
            let Plan::Adaptive {
                protocol: probe, ..
            } = &prepared.plan
            else {
                panic!("empty upgrade requests must probe the multiplexed pool");
            };
            let mut state = upgrade::State::adapt(&mut request, target_version, probe).unwrap();

            assert!(state.is_extended_connect());
            #[cfg(feature = "cookies")]
            assert!(state.strips_cookie());
            prepared
                .plan
                .reconcile(&mut request, &mut state, target_version, || {
                    panic!("adaptive checkout already verified the peer's SETTINGS")
                })
                .unwrap();
            assert_eq!(request.method(), Method::CONNECT);
            assert_eq!(request.version(), target_version);
            assert!(request.headers().capacity() <= original.capacity());
            assert!(
                request
                    .headers()
                    .get_all("x-keep")
                    .iter()
                    .eq(original.get_all("x-keep").iter())
            );
            #[cfg(feature = "http2")]
            assert_eq!(
                request
                    .extensions()
                    .get::<http2::ext::Protocol>()
                    .map(http2::ext::Protocol::as_str),
                (target_version == http::Version::HTTP_2).then_some(protocol.as_str())
            );
            #[cfg(feature = "http3")]
            assert_eq!(
                request.extensions().get::<netty::http3::Protocol>(),
                (target_version == http::Version::HTTP_3)
                    .then_some(&netty::http3::Protocol::WEBSOCKET)
            );
            assert!(
                request
                    .headers()
                    .keys()
                    .map(|name| name.as_str())
                    .eq(expected_headers.iter().copied())
            );

            state.restore_unsent(&mut request);
            assert_eq!(request.method(), method);
            assert_eq!(request.version(), http::Version::HTTP_11);
            #[cfg(feature = "http2")]
            assert!(request.extensions().get::<http2::ext::Protocol>().is_none());
            #[cfg(feature = "http3")]
            assert!(
                request
                    .extensions()
                    .get::<netty::http3::Protocol>()
                    .is_none()
            );
            assert!(request.headers().iter().eq(original.iter()));
        }

        // Non-empty and unknown-length bodies skip H2/H3 adaptive probing to preserve the body.
        for body in [
            Body::from("payload"),
            Body::wrap(http_body_util::StreamBody::new(futures_util::stream::once(
                future::ready(Ok::<_, std::convert::Infallible>(http_body::Frame::data(
                    bytes::Bytes::from_static(b"chunk"),
                ))),
            ))),
        ] {
            let mut request = http::Request::post("https://localhost/chat")
                .extension(RequestConfig::<upgrade::Upgrade>::new(Some(
                    upgrade::Upgrade::adaptive(upgrade::Protocol::WEBSOCKET),
                )))
                .body(body)
                .unwrap();
            let prepared = Prepared::prepare(&mut request, &auto, &connect_config, true).unwrap();
            assert!(matches!(prepared.plan, Plan::Dedicated));
        }

        // Explicit extended CONNECT rejects non-empty or unknown-length bodies before sending.
        for body in [
            Body::from("payload"),
            Body::wrap(http_body_util::StreamBody::new(futures_util::stream::once(
                future::ready(Ok::<_, std::convert::Infallible>(http_body::Frame::data(
                    bytes::Bytes::from_static(b"chunk"),
                ))),
            ))),
        ] {
            let mut request = http::Request::connect("https://localhost/chat")
                .extension(RequestConfig::<upgrade::Upgrade>::new(Some(
                    upgrade::Upgrade::extended_connect(upgrade::Protocol::WEBSOCKET),
                )))
                .body(body)
                .unwrap();
            assert_eq!(
                Prepared::prepare(&mut request, &auto, &connect_config, true)
                    .err()
                    .unwrap()
                    .to_string(),
                "client error (SendRequest): extended CONNECT does not support a request body"
            );
        }

        // Raw protocol extensions must still validate version, method, and body.
        #[cfg(feature = "http2")]
        {
            let mut get = http::Request::get("https://localhost/")
                .extension(http2::ext::Protocol::from_static("websocket"))
                .body(Body::default())
                .unwrap();
            let prepared = Prepared::prepare(&mut get, &auto, &connect_config, true).unwrap();
            let mut state = upgrade::State::none();
            assert_eq!(
                prepared
                    .plan
                    .reconcile(&mut get, &mut state, http::Version::HTTP_11, || Some(false))
                    .unwrap_err()
                    .to_string(),
                "client error (UserUnsupportedVersion): extended CONNECT protocol does not match the connection's HTTP version"
            );
            assert_eq!(
                prepared
                    .plan
                    .reconcile(&mut get, &mut state, http::Version::HTTP_2, || Some(false))
                    .unwrap_err()
                    .to_string(),
                "client error (UserUnsupportedRequestMethod)"
            );
            let mut connect_with_body = http::Request::connect("https://localhost/")
                .extension(http2::ext::Protocol::from_static("websocket"))
                .body(Body::from("payload"))
                .unwrap();
            assert_eq!(
                prepared
                    .plan
                    .reconcile(
                        &mut connect_with_body,
                        &mut state,
                        http::Version::HTTP_2,
                        || Some(false)
                    )
                    .unwrap_err()
                    .to_string(),
                "client error (SendRequest): extended CONNECT does not support a request body"
            );
        }
    }
}

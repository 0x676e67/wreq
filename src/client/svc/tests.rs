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
    retry::{Attempt, AttemptOutcome, Retry, Retryable, Step},
};
#[cfg(any(feature = "http2", feature = "http3"))]
use crate::client::upgrade;
#[cfg(feature = "cookies")]
use crate::cookie::{CookieStore, Cookies};
use crate::{
    Body, Version,
    client::{
        error::{self, ErrorKind},
        pool, proto,
        upgrade::{Plan, Protocol, Upgrade},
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
        https_only: config.https_only,
        response_uri: config.response_uri,
        version: RequestConfig::new(config.version),
        config: RequestConfig::new(config.config),
        #[cfg(feature = "cookies")]
        cookie_store: RequestConfig::new(config.cookie_store),
    }
}

fn no_connect(_: Unnameable) -> Ready<Result<Conn, BoxError>> {
    panic!("request preparation must not dial")
}

fn upgrade_request(method: Method, upgrade: Upgrade) -> http::request::Builder {
    http::Request::builder()
        .method(method)
        .extension(RequestConfig::<Upgrade>::new(Some(upgrade)))
}

#[test]
fn preparation_errors_are_reported_once_in_validation_order() {
    let mut client = client(Config::default(), no_connect);
    for (method, expected) in [
        (Method::GET, "client error (UserUnsupportedRequestMethod)"),
        (
            Method::CONNECT,
            "client error (SendRequest): extended CONNECT does not support a request body",
        ),
    ] {
        // Both the body and the selected HTTP version are invalid for Extended CONNECT.
        let request = upgrade_request(method, Upgrade::extended_connect("chat"))
            .uri("https://localhost/")
            .extension(RequestConfig::<Version>::new(Version::HTTP_11))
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
    let mut config = Config::default();
    config.pool_config.max_idle_per_host = 0;
    let mut svc = client(config, no_connect);
    let mut prepare = |method: Method, upgrade: Option<Upgrade>, version: Option<Version>| {
        let mut request = http::Request::builder()
            .method(method)
            .uri("https://localhost/")
            .extension(RequestConfig::<Upgrade>::new(upgrade))
            .body(Body::default())
            .unwrap();
        svc.version = RequestConfig::new(version);
        svc.prepare(&mut request).unwrap().plan
    };
    assert!(matches!(
        prepare(Method::GET, None, None),
        Plan::Standard {
            key: None,
            protocol: None
        }
    ));
    assert!(matches!(
        prepare(Method::GET, Some(Upgrade::adaptive("chat")), None),
        Plan::Dedicated
    ));
    #[cfg(any(feature = "http2", feature = "http3"))]
    {
        let mut assert_extended_connect = |version| {
            let upgrade = Upgrade::extended_connect(Protocol::WEBSOCKET);
            assert!(matches!(
                prepare(Method::CONNECT, Some(upgrade), Some(version)),
                Plan::Standard { key: None, protocol: Some(protocol) } if protocol == Protocol::WEBSOCKET
            ));
        };

        #[cfg(feature = "http2")]
        assert_extended_connect(Version::HTTP_2);
        #[cfg(feature = "http3")]
        assert_extended_connect(Version::HTTP_3);
    }
}

#[test]
fn entry_checks_reject_requests_and_strip_userinfo_before_keying() {
    let svc = client(Config::default(), no_connect);
    let prepare = |mut request: http::Request<Body>| {
        svc.prepare(&mut request)
            .map(|dispatch| (request, dispatch))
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

    #[cfg(feature = "http3")]
    {
        let mut h3 = svc.clone();
        h3.version = RequestConfig::new(Some(Version::HTTP_3));
        h3.https_only = true;
        let connect = |authority: &'static str| {
            http::Request::connect(authority)
                .body(Body::default())
                .unwrap()
        };
        let mut secure = connect("localhost:443");
        let dispatch = h3.prepare(&mut secure).unwrap();
        assert_eq!(secure.uri(), "https://localhost:443/");
        assert_eq!(dispatch.target.uri(), secure.uri());

        let mut clear = connect("localhost:80");
        let error = h3
            .prepare(&mut clear)
            .err()
            .unwrap()
            .downcast::<crate::Error>()
            .unwrap();
        assert!(error.is_builder());
        assert_eq!(clear.uri(), "http://localhost:80/");
        assert_eq!(error.uri(), Some(clear.uri()));

        h3.https_only = false;
        assert_eq!(
            h3.prepare(&mut clear).err().unwrap().to_string(),
            "client error (UserUnsupportedVersion): HTTP/3 requires an https URI"
        );
    }

    let prepare_upgrade = |method: Method,
                           request_version: Option<Version>,
                           client_version: Option<Version>,
                           upgrade: Upgrade| {
        let mut builder = upgrade_request(method, upgrade).uri("https://localhost/");
        if let Some(request_version) = request_version {
            builder = builder
                .version(request_version)
                .extension(RequestConfig::<Version>::new(request_version));
        }
        let mut request = builder.body(Body::default()).unwrap();
        let mut configured = svc.clone();
        configured.version = RequestConfig::new(client_version);
        configured.prepare(&mut request)
    };

    #[cfg(feature = "http2")]
    let (_, plain_https) = prepare_uri("https://localhost/");
    let adaptive_plan = |requested, version| {
        prepare_upgrade(
            Method::GET,
            requested,
            version,
            Upgrade::adaptive(Protocol::WEBSOCKET),
        )
        .unwrap()
        .plan
    };
    let adaptive = adaptive_plan(None, None);
    #[cfg(not(feature = "http2"))]
    assert!(matches!(adaptive, Plan::Dedicated));
    #[cfg(feature = "http2")]
    {
        let Plan::Standard { key: Some(key), .. } = plain_https.plan else {
            panic!("ordinary HTTPS requests must use the pool");
        };
        assert!(matches!(adaptive, Plan::Adaptive { key: probe, .. } if probe == key));

        // Explicit HTTP/1.1 suppresses H2 probing even on an HTTP/2-only client.
        let adaptive_h1 = adaptive_plan(Some(Version::HTTP_11), Some(Version::HTTP_2));
        assert!(matches!(adaptive_h1, Plan::Dedicated));

        // Without a request override, an HTTP/1-only client never probes a multiplexed pool.
        assert!(matches!(
            adaptive_plan(None, Some(Version::HTTP_11)),
            Plan::Dedicated
        ));
    }

    // A middleware can supply the HTTP/1.0 wire version or a separate version override.
    for (method, wire, requested, expected) in [
        (
            Method::GET,
            http::Version::HTTP_10,
            None,
            "UserUnsupportedVersion",
        ),
        (
            Method::GET,
            http::Version::HTTP_11,
            Some(Version::HTTP_10),
            "UserUnsupportedVersion",
        ),
        (
            Method::CONNECT,
            http::Version::HTTP_11,
            Some(Version::HTTP_10),
            "UserUnsupportedRequestMethod",
        ),
    ] {
        let mut request = upgrade_request(method, Upgrade::adaptive("chat"))
            .uri("https://localhost/")
            .version(wire)
            .extension(RequestConfig::<Version>::new(requested))
            .body(Body::default())
            .unwrap();
        assert_eq!(
            svc.prepare(&mut request).err().unwrap().to_string(),
            format!("client error ({expected})")
        );
    }

    for (method, request_version, upgrade, expected) in [
        (
            Method::GET,
            None,
            Upgrade::extended_connect(Protocol::WEBSOCKET),
            "client error (UserUnsupportedRequestMethod)",
        ),
        (
            Method::CONNECT,
            Some(Version::HTTP_11),
            Upgrade::extended_connect(Protocol::WEBSOCKET),
            "client error (UserUnsupportedVersion): extended CONNECT requires HTTP/2 or HTTP/3",
        ),
        #[cfg(feature = "http2")]
        (
            Method::GET,
            Some(Version::HTTP_2),
            Upgrade::adaptive("chat"),
            "client error (UserUnsupportedVersion)",
        ),
        #[cfg(feature = "http3")]
        (
            Method::GET,
            Some(Version::HTTP_3),
            Upgrade::adaptive("chat"),
            "client error (UserUnsupportedVersion)",
        ),
    ] {
        assert_eq!(
            prepare_upgrade(method, request_version, None, upgrade)
                .err()
                .unwrap()
                .to_string(),
            expected
        );
    }

    // Protocol names do not affect connection selection.
    #[cfg(feature = "http3")]
    {
        let explicit_h3 = prepare_upgrade(
            Method::CONNECT,
            None,
            Some(Version::HTTP_3),
            Upgrade::extended_connect("bad name"),
        )
        .unwrap();
        assert!(matches!(
            explicit_h3.plan,
            Plan::Standard {
                protocol: Some(_),
                ..
            }
        ));
        let adaptive_h3 = prepare_upgrade(
            Method::GET,
            None,
            Some(Version::HTTP_3),
            Upgrade::adaptive("bad name"),
        )
        .unwrap();
        assert!(matches!(adaptive_h3.plan, Plan::Adaptive { .. }));
    }
}

#[tokio::test]
async fn unsent_retries_restore_request_state_and_respect_reused_flag() {
    use http_body_util::BodyExt;

    let svc = client(Config::default(), no_connect);
    for reused in [true, false] {
        let mut calls = 0;
        let mut request = http::Request::builder()
            .version(http::Version::HTTP_10)
            .uri("http://localhost/upload?part=1")
            .body(Body::from("payload"))
            .unwrap();
        let dispatch = svc.prepare(&mut request).unwrap();
        assert!(matches!(dispatch.plan, Plan::Standard { key: Some(_), .. }));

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

    let svc = client(Config::default(), no_connect);
    for (method, client_version, target_version, protocol, expected_headers) in [
        #[cfg(feature = "http2")]
        (
            Method::GET,
            None,
            http::Version::HTTP_2,
            Protocol::WEBSOCKET,
            ["origin", "x-keep"].as_slice(),
        ),
        #[cfg(feature = "http3")]
        (
            Method::GET,
            Some(Version::HTTP_3),
            http::Version::HTTP_3,
            Protocol::WEBSOCKET,
            ["origin", "x-keep"].as_slice(),
        ),
        #[cfg(feature = "http2")]
        (
            Method::POST,
            Some(Version::HTTP_2),
            http::Version::HTTP_2,
            Protocol::from_static("custom"),
            ["origin", "sec-websocket-key", "x-keep"].as_slice(),
        ),
        #[cfg(feature = "http3")]
        (
            Method::POST,
            Some(Version::HTTP_3),
            http::Version::HTTP_3,
            Protocol::from(String::from("Chat.v2+test")),
            ["origin", "sec-websocket-key", "x-keep"].as_slice(),
        ),
    ] {
        let mut request = upgrade_request(method.clone(), Upgrade::adaptive(protocol.clone()))
            .uri("https://localhost/chat")
            .header(http::header::ORIGIN, "https://localhost")
            .header(UPGRADE, protocol.as_str())
            .header(CONNECTION, "Upgrade")
            .header(CONNECTION, " X-Hop, coOkie, ")
            .header("x-hop", "hop-value")
            .header(SEC_WEBSOCKET_KEY, "nonce")
            .header("x-keep", "1")
            .body(Body::default())
            .unwrap();
        for _ in 0..16 {
            request
                .headers_mut()
                .append("x-keep", http::HeaderValue::from_static("extra"));
        }
        let original = request.headers().clone();
        let mut configured = svc.clone();
        configured.version = RequestConfig::new(client_version);
        let dispatch = configured.prepare(&mut request).unwrap();
        let Plan::Adaptive {
            protocol: probe, ..
        } = &dispatch.plan
        else {
            panic!("empty upgrade requests must probe the multiplexed pool");
        };
        let mut state = upgrade::State::adapt(&mut request, target_version, probe).unwrap();

        assert!(state.is_extended_connect());
        #[cfg(feature = "cookies")]
        assert!(state.strips_cookie());
        dispatch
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
            request
                .extensions()
                .get::<netty::http3::Protocol>()
                .map(netty::http3::Protocol::as_str),
            (target_version == http::Version::HTTP_3).then_some(protocol.as_str())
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
}

#[cfg(any(feature = "http2", feature = "http3"))]
#[test]
fn upgrade_with_nonempty_or_streaming_body() {
    fn nonempty_bodies() -> [Body; 2] {
        [
            Body::from("payload"),
            Body::wrap(http_body_util::StreamBody::new(futures_util::stream::once(
                future::ready(Ok::<_, std::convert::Infallible>(http_body::Frame::data(
                    bytes::Bytes::from_static(b"chunk"),
                ))),
            ))),
        ]
    }

    let svc = client(Config::default(), no_connect);
    // Keep the HTTP/1 body unless the stream has already ended.
    for body in nonempty_bodies() {
        let mut request = upgrade_request(Method::POST, Upgrade::adaptive(Protocol::WEBSOCKET))
            .uri("https://localhost/chat")
            .body(body)
            .unwrap();
        let dispatch = svc.prepare(&mut request).unwrap();
        assert!(matches!(dispatch.plan, Plan::Dedicated));
    }

    // Explicit Extended CONNECT requires a body known to be empty before sending.
    for body in nonempty_bodies() {
        let mut request = upgrade_request(
            Method::CONNECT,
            Upgrade::extended_connect(Protocol::WEBSOCKET),
        )
        .uri("https://localhost/chat")
        .body(body)
        .unwrap();
        assert_eq!(
            svc.prepare(&mut request).err().unwrap().to_string(),
            "client error (SendRequest): extended CONNECT does not support a request body"
        );
    }
}

#[cfg(feature = "http2")]
#[test]
fn raw_protocol_validates_version_method_and_body_before_settings() {
    let svc = client(Config::default(), no_connect);
    let mut get = http::Request::get("https://localhost/")
        .extension(http2::ext::Protocol::from_static("websocket"))
        .body(Body::default())
        .unwrap();
    let dispatch = svc.prepare(&mut get).unwrap();
    let mut state = upgrade::State::none();
    assert_eq!(
        dispatch
            .plan
            .reconcile(&mut get, &mut state, http::Version::HTTP_11, || Some(false))
            .unwrap_err()
            .to_string(),
        "client error (UserUnsupportedVersion): extended CONNECT protocol does not match the connection's HTTP version"
    );
    assert_eq!(
        dispatch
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
        dispatch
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

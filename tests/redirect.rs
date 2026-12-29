mod support;
use std::{
    task::{Context, Poll},
    time::Duration,
};

use futures_util::future::BoxFuture;
use http::StatusCode;
use http_body_util::BodyExt;
use support::server;
use tower::{
    BoxError, Service, ServiceExt,
    layer::layer_fn,
    limit::{ConcurrencyLimitLayer, GlobalConcurrencyLimitLayer},
    util::BoxCloneSyncService,
};
use wreq::{
    Body, Client, Layer, header,
    redirect::{History, Policy},
};

#[tokio::test]
async fn test_redirect_301_and_302_and_303_changes_post_to_get() {
    let codes = [301u16, 302, 303];

    for &code in &codes {
        let redirect = server::http(move |req| async move {
            if req.method() == "POST" {
                assert_eq!(req.uri(), &*format!("/{code}"));
                http::Response::builder()
                    .status(code)
                    .header(header::LOCATION, "/dst")
                    .header(header::SERVER, "test-redirect")
                    .body(Body::default())
                    .unwrap()
            } else {
                assert_eq!(req.method(), "GET");

                http::Response::builder()
                    .header(header::SERVER, "test-dst")
                    .body(Body::default())
                    .unwrap()
            }
        });

        let url = format!("http://{}/{}", redirect.addr(), code);
        let dst = format!("http://{}/{}", redirect.addr(), "dst");
        let res = wreq::post(&url)
            .redirect(Policy::default())
            .send()
            .await
            .unwrap();
        assert_eq!(res.uri(), dst.as_str());
        assert_eq!(res.status(), wreq::StatusCode::OK);
        assert_eq!(res.headers().get(header::SERVER).unwrap(), &"test-dst");
    }
}

#[tokio::test]
async fn test_redirect_307_and_308_tries_to_get_again() {
    let codes = [307u16, 308];
    for &code in &codes {
        let redirect = server::http(move |req| async move {
            assert_eq!(req.method(), "GET");
            if req.uri() == &*format!("/{code}") {
                http::Response::builder()
                    .status(code)
                    .header(header::LOCATION, "/dst")
                    .header(header::SERVER, "test-redirect")
                    .body(Body::default())
                    .unwrap()
            } else {
                assert_eq!(req.uri(), "/dst");

                http::Response::builder()
                    .header(header::SERVER, "test-dst")
                    .body(Body::default())
                    .unwrap()
            }
        });

        let url = format!("http://{}/{}", redirect.addr(), code);
        let dst = format!("http://{}/{}", redirect.addr(), "dst");
        let res = wreq::get(&url)
            .redirect(Policy::default())
            .send()
            .await
            .unwrap();
        assert_eq!(res.uri(), dst.as_str());
        assert_eq!(res.status(), wreq::StatusCode::OK);
        assert_eq!(res.headers().get(header::SERVER).unwrap(), &"test-dst");
    }
}

#[tokio::test]
async fn test_redirect_307_and_308_tries_to_post_again() {
    let _ = pretty_env_logger::env_logger::try_init();

    let codes = [307u16, 308];
    for &code in &codes {
        let redirect = server::http(move |mut req| async move {
            assert_eq!(req.method(), "POST");
            assert_eq!(req.headers()[header::CONTENT_LENGTH], "5");

            let data = req
                .body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap();
            assert_eq!(&*data, b"Hello");

            if req.uri() == &*format!("/{code}") {
                http::Response::builder()
                    .status(code)
                    .header(header::LOCATION, "/dst")
                    .header(header::SERVER, "test-redirect")
                    .body(Body::default())
                    .unwrap()
            } else {
                assert_eq!(req.uri(), "/dst");

                http::Response::builder()
                    .header(header::SERVER, "test-dst")
                    .body(Body::default())
                    .unwrap()
            }
        });

        let url = format!("http://{}/{}", redirect.addr(), code);
        let dst = format!("http://{}/{}", redirect.addr(), "dst");
        let res = wreq::post(&url)
            .redirect(Policy::default())
            .body("Hello")
            .send()
            .await
            .unwrap();
        assert_eq!(res.uri(), dst.as_str());
        assert_eq!(res.status(), wreq::StatusCode::OK);
        assert_eq!(res.headers().get(header::SERVER).unwrap(), &"test-dst");
    }
}

#[tokio::test]
async fn test_redirect_replays_request_rewritten_by_content_layer() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = server::http(|mut req| async move {
        assert_eq!(req.method(), http::Method::PUT);
        let body = req.body_mut().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"replacement");

        let (status, location) = match req.uri().path() {
            "/start" => (StatusCode::TEMPORARY_REDIRECT, "/middle"),
            "/middle" => (StatusCode::PERMANENT_REDIRECT, "/end"),
            "/end" => return http::Response::default(),
            path => panic!("unexpected redirect path: {path}"),
        };
        http::Response::builder()
            .status(status)
            .header(header::LOCATION, location)
            .body(Body::default())
            .unwrap()
    });

    let called = std::sync::Arc::new(AtomicBool::new(false));
    let rewrite = tower::util::MapRequestLayer::new(move |mut req: http::Request<Body>| {
        assert!(
            !called.swap(true, Ordering::Relaxed),
            "content layer ran twice"
        );
        *req.method_mut() = http::Method::PUT;
        *req.body_mut() = Body::from("replacement");
        req
    });
    let original = http_body::Frame::data(bytes::Bytes::from_static(b"original"));
    let frames = futures_util::stream::iter([Ok::<_, std::io::Error>(original)]);
    let res = Client::builder()
        .no_proxy()
        .redirect(Policy::default())
        .layer(wreq::Layer::Content(rewrite))
        .build()
        .unwrap()
        .post(format!("http://{}/start", server.addr()))
        .body(Body::wrap(http_body_util::StreamBody::new(frames)))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.uri().path(), "/end");
}

#[tokio::test]
async fn test_redirect_removes_sensitive_headers() {
    let end_server = server::http(move |req| async move {
        match req.uri().path() {
            "/middle" => {
                assert_eq!(req.headers().get(header::COOKIE), None);
                http::Response::builder()
                    .status(302)
                    .header(header::LOCATION, "/end")
                    .body(Body::default())
                    .unwrap()
            }
            "/end" => {
                assert_eq!(req.headers().get(header::COOKIE), None);
                http::Response::default()
            }
            path => panic!("unexpected redirect path: {path}"),
        }
    });

    let end_addr = end_server.addr();

    let start_server = server::http(move |req| async move {
        assert_eq!(req.headers()[header::COOKIE], "foo=bar");
        http::Response::builder()
            .status(302)
            .header(header::LOCATION, format!("http://{end_addr}/middle"))
            .body(Body::default())
            .unwrap()
    });

    let response = Client::builder()
        .redirect(Policy::default())
        .build()
        .unwrap()
        .get(format!("http://{}/sensitive", start_server.addr()))
        .header(header::COOKIE, header::HeaderValue::from_static("foo=bar"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.uri().path(), "/end");
}

#[tokio::test]
async fn test_redirect_referrer_policy() {
    let server = server::http(move |req| async move {
        match req.uri().path() {
            "/direct-start" => http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/direct-end")
                .body(Body::default())
                .unwrap(),
            "/direct-end" => {
                assert_eq!(req.headers().get(header::REFERER), None);
                http::Response::default()
            }
            "/no-referrer-start" => http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/no-referrer-end")
                .header(header::REFERRER_POLICY, "no-referrer")
                .body(Body::default())
                .unwrap(),
            "/no-referrer-end" => {
                assert_eq!(req.headers().get(header::REFERER), None);
                http::Response::default()
            }
            "/origin-start" => http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/origin-end")
                .header(
                    header::REFERRER_POLICY,
                    "unknown-policy, origin-when-cross-origin",
                )
                .body(Body::default())
                .unwrap(),
            "/origin-end" => {
                assert_eq!(req.headers()[header::REFERER], "http://source.example/");
                http::Response::default()
            }
            "/clear-start" => http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/clear-middle")
                .header(header::REFERRER_POLICY, "no-referrer")
                .body(Body::default())
                .unwrap(),
            "/clear-middle" => {
                assert_eq!(req.headers().get(header::REFERER), None);
                http::Response::builder()
                    .status(302)
                    .header(header::LOCATION, "/clear-end")
                    .header(header::REFERRER_POLICY, "unsafe-url")
                    .body(Body::default())
                    .unwrap()
            }
            "/clear-end" => {
                assert_eq!(req.headers().get(header::REFERER), None);
                http::Response::default()
            }
            path => panic!("unexpected redirect path: {path}"),
        }
    });

    let client = Client::builder()
        .redirect(Policy::default())
        .build()
        .unwrap();
    let base = format!("http://{}", server.addr());

    let cases = [
        ("/direct-start", "/direct-end", None),
        (
            "/no-referrer-start",
            "/no-referrer-end",
            Some("https://source.example/private?q=1"),
        ),
        (
            "/origin-start",
            "/origin-end",
            Some("http://source.example/private?q=1"),
        ),
        (
            "/clear-start",
            "/clear-end",
            Some("http://source.example/private"),
        ),
    ];

    for (start, end, referer) in cases {
        let mut request = client.get(format!("{base}{start}"));
        if let Some(referer) = referer {
            request = request.header(header::REFERER, referer);
        }

        let response = request.send().await.unwrap();
        assert_eq!(response.uri().path(), end, "case: {start}");
    }
}

#[tokio::test]
async fn test_redirect_policy_can_return_errors() {
    let server = server::http(move |req| async move {
        assert_eq!(req.uri(), "/loop");
        http::Response::builder()
            .status(302)
            .header(header::LOCATION, "/loop")
            .body(Body::default())
            .unwrap()
    });

    let url = format!("http://{}/loop", server.addr());
    let err = wreq::get(&url)
        .redirect(Policy::default())
        .send()
        .await
        .unwrap_err();
    assert!(err.is_redirect());
}

#[tokio::test]
async fn test_redirect_policy_can_stop_redirects_without_an_error() {
    let server = server::http(move |req| async move {
        assert_eq!(req.uri(), "/no-redirect");
        http::Response::builder()
            .status(302)
            .header(header::LOCATION, "/dont")
            .body(Body::default())
            .unwrap()
    });

    let url = format!("http://{}/no-redirect", server.addr());

    let res = Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::FOUND);
}

#[tokio::test]
async fn test_referer_is_preserved_if_disabled() {
    let server = server::http(move |req| async move {
        if req.uri() == "/no-refer" {
            http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/dst")
                .body(Body::default())
                .unwrap()
        } else {
            assert_eq!(req.uri(), "/dst");
            assert_eq!(
                req.headers()[header::REFERER],
                "https://source.example/private?q=1"
            );

            http::Response::default()
        }
    });

    let response = Client::builder()
        .redirect(Policy::default())
        .referer(false)
        .build()
        .unwrap()
        .get(format!("http://{}/no-refer", server.addr()))
        .header(
            header::REFERER,
            header::HeaderValue::from_static("https://source.example/private?q=1"),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(response.uri().path(), "/dst");
}

#[tokio::test]
async fn test_invalid_location_stops_redirect_gh484() {
    let server = server::http(move |_req| async move {
        http::Response::builder()
            .status(302)
            .header(header::LOCATION, "http://www.yikes{KABOOM}")
            .body(Body::default())
            .unwrap()
    });

    let url = format!("http://{}/yikes", server.addr());

    let res = wreq::get(&url).send().await.unwrap();

    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::FOUND);
}

#[tokio::test]
async fn test_invalid_scheme_is_rejected() {
    let server = server::http(move |_req| async move {
        http::Response::builder()
            .status(302)
            .header(header::LOCATION, "htt://www.yikes.com/")
            .body(Body::default())
            .unwrap()
    });

    let url = format!("http://{}/yikes", server.addr());

    let err = wreq::get(&url)
        .redirect(Policy::default())
        .send()
        .await
        .unwrap_err();
    assert!(err.is_builder());
}

#[cfg(feature = "cookies")]
#[tokio::test]
async fn test_redirect_302_with_set_cookies() {
    let code = 302;
    let server = server::http(move |req| async move {
        if req.uri() == "/302" {
            http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/dst")
                .header(header::SET_COOKIE, "key=value")
                .body(Body::default())
                .unwrap()
        } else {
            assert_eq!(req.uri(), "/dst");
            assert_eq!(req.headers()[header::COOKIE], "key=value");
            http::Response::default()
        }
    });

    let url = format!("http://{}/{}", server.addr(), code);
    let dst = format!("http://{}/{}", server.addr(), "dst");

    let client = Client::builder()
        .cookie_store(true)
        .redirect(Policy::default())
        .build()
        .unwrap();
    let res = client.get(&url).send().await.unwrap();

    assert_eq!(res.uri(), dst.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn test_redirect_limit_to_1() {
    let server = server::http(move |req| async move {
        let i: i32 = req
            .uri()
            .path()
            .rsplit('/')
            .next()
            .unwrap()
            .parse::<i32>()
            .unwrap();
        assert!(req.uri().path().ends_with(&format!("/redirect/{i}")));
        http::Response::builder()
            .status(302)
            .header(header::LOCATION, format!("/redirect/{}", i + 1))
            .body(Body::default())
            .unwrap()
    });
    // The number at the end of the uri indicates the total number of redirections
    let url = format!("http://{}/redirect/0", server.addr());

    let client = Client::builder()
        .redirect(Policy::limited(1))
        .build()
        .unwrap();
    let res = client.get(&url).send().await.unwrap_err();
    // If the maximum limit is 1, then the final uri should be /redirect/1
    assert_eq!(
        res.uri().unwrap().to_string(),
        format!("http://{}/redirect/1", server.addr()).as_str()
    );
    assert!(res.is_redirect());
}

#[tokio::test]
async fn test_scheme_only_check_after_policy_return_follow() {
    let server = server::http(move |_| async move {
        http::Response::builder()
            .status(302)
            .header(header::LOCATION, "htt://www.yikes.com/")
            .body(Body::default())
            .unwrap()
    });

    let url = format!("http://{}/yikes", server.addr());
    let res = Client::builder()
        .redirect(Policy::custom(|attempt| attempt.stop()))
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await;

    assert!(res.is_ok());
    assert_eq!(res.unwrap().status(), wreq::StatusCode::FOUND);

    let res = Client::builder()
        .redirect(Policy::custom(|attempt| attempt.follow()))
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await;

    assert!(res.is_err());
    assert!(res.unwrap_err().is_builder());
}

#[tokio::test]
async fn test_redirect_301_302_303_empty_payload_headers() {
    let codes = [301u16, 302, 303];
    for &code in &codes {
        let redirect = server::http(move |mut req| async move {
            if req.method() == "POST" {
                let data = req
                    .body_mut()
                    .frame()
                    .await
                    .unwrap()
                    .unwrap()
                    .into_data()
                    .unwrap();

                assert_eq!(&*data, b"Hello");
                if req.headers().get(header::CONTENT_LENGTH).is_some() {
                    assert_eq!(req.headers()[header::CONTENT_LENGTH], "5");
                }
                assert_eq!(req.uri(), &*format!("/{code}"));

                http::Response::builder()
                    .header(header::LOCATION, "/dst")
                    .header(header::SERVER, "test-dst")
                    .status(code)
                    .body(Body::default())
                    .unwrap()
            } else {
                assert_eq!(req.method(), "GET");
                assert!(req.headers().get(header::CONTENT_TYPE).is_none());
                assert!(req.headers().get(header::CONTENT_LENGTH).is_none());
                assert!(req.headers().get(header::CONTENT_ENCODING).is_none());
                http::Response::builder()
                    .header(header::SERVER, "test-dst")
                    .body(Body::default())
                    .unwrap()
            }
        });

        let url = format!("http://{}/{}", redirect.addr(), code);
        let dst = format!("http://{}/{}", redirect.addr(), "dst");
        let res = wreq::post(&url)
            .redirect(Policy::default())
            .body("Hello")
            .header(header::CONTENT_TYPE, "text/plain")
            .header(header::CONTENT_LENGTH, "5")
            .header(header::CONTENT_ENCODING, "identity")
            .send()
            .await
            .unwrap();
        assert_eq!(res.uri(), dst.as_str());
        assert_eq!(res.status(), 200);
        assert_eq!(res.headers().get(header::SERVER).unwrap(), &"test-dst");
    }
}

#[tokio::test]
async fn test_redirect_history() {
    let redirect = server::http(move |req| async move {
        if req.uri() == "/first" {
            http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/second")
                .body(Body::default())
                .unwrap()
        } else if req.uri() == "/second" {
            http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/dst")
                .body(Body::default())
                .unwrap()
        } else {
            assert_eq!(req.uri(), "/dst");

            http::Response::builder()
                .header(header::SERVER, "test-dst")
                .body(Body::default())
                .unwrap()
        }
    });

    let url = format!("http://{}/first", redirect.addr());
    let dst = format!("http://{}/{}", redirect.addr(), "dst");

    let client = Client::builder()
        .redirect(Policy::default())
        .build()
        .unwrap();

    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.uri(), dst.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);
    assert_eq!(res.headers().get(header::SERVER).unwrap(), &"test-dst");

    let mut history = res.extensions().get::<History>().unwrap().into_iter();

    let next1 = history.next().unwrap();
    assert_eq!(next1.status, 302);
    assert_eq!(next1.previous.path(), "/first");
    assert_eq!(next1.uri.path(), "/second");
    assert_eq!(next1.headers[header::LOCATION], "/second");

    let next2 = history.next().unwrap();
    assert_eq!(next2.status, 302);
    assert_eq!(next2.previous.path(), "/second");
    assert_eq!(next2.uri.path(), "/dst");
    assert_eq!(next2.headers[header::LOCATION], "/dst");

    assert!(history.next().is_none());
}

#[cfg(feature = "cookies")]
#[tokio::test]
async fn test_redirect_applies_set_cookie_from_redirect() {
    let server = server::http(move |req| async move {
        match req.uri().path() {
            "/start" => http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/dst")
                .header(header::SET_COOKIE, "session=abc; Path=/")
                .body(Body::default())
                .unwrap(),
            "/dst" => {
                assert_eq!(req.headers()[header::COOKIE], "session=abc");
                http::Response::builder()
                    .status(200)
                    .body(Body::default())
                    .unwrap()
            }
            _ => http::Response::builder()
                .status(404)
                .body(Body::default())
                .unwrap(),
        }
    });

    let start = format!("http://{}/start", server.addr());
    let dst = format!("http://{}/dst", server.addr());

    let client = Client::builder()
        .cookie_store(true)
        .redirect(Policy::default())
        .build()
        .unwrap();

    let res = client.get(&start).send().await.unwrap();
    assert_eq!(res.uri(), dst.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[derive(Clone)]
struct CachedRedirect(BoxCloneSyncService<http::Request<Body>, http::Response<Body>, BoxError>);

impl Service<http::Request<Body>> for CachedRedirect {
    type Response = http::Response<Body>;
    type Error = BoxError;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        if req.uri().path() != "/cached" {
            return self.0.call(req);
        }
        // A cache hit skips call after the inner service has reserved a permit.
        let res = http::Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, "/dst")
            .body(Body::default())
            .unwrap();
        Box::pin(std::future::ready(Ok(res)))
    }
}

#[tokio::test]
async fn redirect_override_is_scoped_to_one_call_on_a_reused_service() {
    let server = server::http(|req| async move {
        assert_eq!(req.uri(), "/dst");
        http::Response::default()
    });

    for (client_policy, request_policy, first, second) in [
        (Policy::none(), Policy::default(), 200, 302),
        (Policy::default(), Policy::none(), 302, 200),
    ] {
        let content = layer_fn(move |inner: BoxCloneSyncService<_, _, _>| {
            tower::service_fn(move |req: http::Request<Body>| {
                let mut inner = inner.clone();
                async move {
                    // Only the first call carries a request-specific policy.
                    let next = http::Request::get(req.uri().clone()).body(Body::default())?;
                    let res: http::Response<_> = inner.ready().await?.call(req).await?;
                    assert_eq!(res.status(), first);
                    inner.ready().await?.call(next).await
                }
            })
        });

        let res = Client::builder()
            .no_proxy()
            .redirect(client_policy)
            .layer(Layer::Content(content))
            .layer(Layer::Exchange(layer_fn(CachedRedirect)))
            .build()
            .unwrap()
            .get(format!("http://{}/cached", server.addr()))
            .redirect(request_policy)
            .send()
            .await
            .unwrap();

        assert_eq!(res.status(), second);
    }
}

#[tokio::test]
async fn cached_redirect_releases_the_exchange_readiness_permit() {
    let server = server::http(|req| async move {
        assert_eq!(req.uri(), "/dst");
        http::Response::default()
    });
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::default())
        .layer(Layer::Exchange(ConcurrencyLimitLayer::new(1)))
        .layer(Layer::Exchange(layer_fn(CachedRedirect)))
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    let res = client
        .get(format!("http://{}/cached", server.addr()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.uri().path(), "/dst");
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_redirect_async_pending_follow() {
    let server = server::http(move |req| async move {
        if req.uri() == "/async-redirect" {
            http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/dst")
                .body(Body::default())
                .unwrap()
        } else {
            assert_eq!(req.uri(), "/dst");
            http::Response::builder()
                .header(header::SERVER, "test-dst")
                .body(Body::default())
                .unwrap()
        }
    });

    let dst = format!("http://{}/dst", server.addr());

    let limit = GlobalConcurrencyLimitLayer::new(1);
    let probe = Client::builder()
        .no_proxy()
        .layer(Layer::Exchange(limit.clone()))
        .build()
        .unwrap();
    // Keep the inner service alive while the redirect policy runs.
    let content = layer_fn(|inner: BoxCloneSyncService<_, _, _>| {
        tower::service_fn(move |req| {
            let mut inner = inner.clone();
            async move { inner.ready().await?.call(req).await }
        })
    });
    let client = Client::builder()
        .no_proxy()
        .layer(Layer::Content(content))
        .layer(Layer::Exchange(limit))
        .layer(Layer::Exchange(layer_fn(CachedRedirect)))
        .timeout(Duration::from_secs(3))
        .redirect(Policy::custom(move |attempt| {
            let probe = probe.clone();
            attempt.pending(move |attempt| async move {
                // The first hop must release the shared permit before this request.
                let res = probe.head(attempt.uri.as_ref()).send().await.unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                attempt.follow()
            })
        }))
        .build()
        .unwrap();

    for path in ["/async-redirect", "/cached"] {
        let url = format!("http://{}{path}", server.addr());
        let res = client.get(url).send().await.unwrap();
        assert_eq!(res.uri(), dst.as_str());
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()[header::SERVER], "test-dst");
    }
}

#[tokio::test]
async fn test_redirect_utf8_location_is_encoded() {
    let server = server::http(move |req| async move {
        if req.uri() == "/start" {
            http::Response::builder()
                .status(302)
                .header(
                    header::LOCATION,
                    header::HeaderValue::from_bytes("/café".as_bytes()).unwrap(),
                )
                .body(Body::default())
                .unwrap()
        } else {
            assert_eq!(req.uri(), "/caf%C3%A9");
            http::Response::builder()
                .status(StatusCode::OK)
                .body(Body::from("OK"))
                .unwrap()
        }
    });

    let url = format!("http://{}/start", server.addr());
    let dst = format!("http://{}/caf%C3%A9", server.addr());

    let res = wreq::get(&url)
        .redirect(Policy::default())
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.uri(), dst.as_str());
    assert_eq!(res.text().await.unwrap(), "OK");
}

#[tokio::test]
async fn test_redirect_location_is_encoded() {
    let server = server::http(move |req| async move {
        if req.uri() == "/start" {
            http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/dst path")
                .body(wreq::Body::default())
                .unwrap()
        } else {
            assert_eq!(req.uri().path(), "/dst%20path");
            http::Response::builder()
                .status(StatusCode::OK)
                .body(wreq::Body::default())
                .unwrap()
        }
    });

    let url = format!("http://{}/start", server.addr());
    let dst = format!("http://{}/dst%20path", server.addr());

    let client = Client::builder()
        .redirect(Policy::default())
        .build()
        .unwrap();

    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.uri(), dst.as_str());
    assert_eq!(res.status(), StatusCode::OK);
}

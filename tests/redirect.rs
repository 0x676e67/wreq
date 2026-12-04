mod support;
use std::{
    ops::ControlFlow,
    sync::{Arc, Mutex},
};

use http::StatusCode;
use http_body_util::BodyExt;
use support::server;
use wreq::{
    Body, Client, header,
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
async fn test_redirect_callback_referrer_policy() {
    const CALLBACK_REFERER: &str = "http://source.example/private?q=1";

    let server = server::http(|req| async move {
        match req.uri().path() {
            "/start" => http::Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, "/end")
                .header(header::REFERRER_POLICY, "origin")
                .body(Body::default())
                .unwrap(),
            "/end" => http::Response::new(Body::from(
                req.headers()[header::REFERER].to_str().unwrap().to_owned(),
            )),
            path => panic!("unexpected redirect path: {path}"),
        }
    });
    let policy = Policy::default().on_request(|mut req| {
        if req.uri().path() == "/end" {
            req.headers_mut().insert(
                header::REFERER,
                header::HeaderValue::from_static(CALLBACK_REFERER),
            );
        }
    });

    for (automatic, expected) in [(true, "http://source.example/"), (false, CALLBACK_REFERER)] {
        let client = Client::builder()
            .redirect(policy.clone())
            .referer(automatic)
            .no_proxy()
            .build()
            .unwrap();
        for initial in [CALLBACK_REFERER, "http://other.example/path"] {
            let response = client
                .get(format!("http://{}/start", server.addr()))
                .header(header::REFERER, initial)
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.text().await.unwrap(),
                expected,
                "{automatic}, {initial}"
            );
        }
    }
}

type Events = Arc<Mutex<Vec<String>>>;

/// Records each hop as `> METHOD PATH` and `< STATUS METHOD PATH`.
fn record(policy: Policy, events: &Events) -> Policy {
    let (requests, responses) = (events.clone(), events.clone());
    policy
        .on_request(move |req| {
            let event = format!("> {} {}", req.method(), req.uri().path());
            requests.lock().unwrap().push(event);
        })
        .on_response(move |req, res| {
            assert_eq!(res.version(), http::Version::HTTP_11);
            let event = format!(
                "< {} {} {}",
                res.status().as_u16(),
                req.method(),
                req.uri().path()
            );
            responses.lock().unwrap().push(event);
            ControlFlow::Continue(())
        })
}

fn take(events: &Events) -> Vec<String> {
    std::mem::take(&mut events.lock().unwrap())
}

/// Starts a server that redirects every request to `location`.
fn redirect_to(location: String) -> server::Server {
    server::http(move |_| {
        let location = location.clone();
        async move {
            http::Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, location)
                .body(Body::default())
                .unwrap()
        }
    })
}

#[tokio::test]
async fn test_redirect_callbacks_observe_each_hop() {
    let destination = server::http(|req| async move {
        assert_eq!(req.method(), "GET");
        assert!(!req.headers().contains_key(header::AUTHORIZATION));
        assert!(!req.headers().contains_key(header::COOKIE));
        match req.uri().path() {
            "/challenge" => http::Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, "/end")
                .body(Body::from("challenge"))
                .unwrap(),
            "/end" => http::Response::new(Body::from("done")),
            path => panic!("unexpected redirect path: {path}"),
        }
    });
    let source = redirect_to(format!("http://{}/challenge", destination.addr()));

    let events = Events::default();
    let client = Client::builder()
        .redirect(record(Policy::default(), &events))
        .no_proxy()
        .build()
        .unwrap();

    // Request policies inherit client callbacks on both synchronous and pending decisions.
    let pending = Policy::custom(|attempt| {
        attempt.pending(|attempt| async move {
            tokio::task::yield_now().await;
            attempt.follow()
        })
    });
    let responses = events.clone();
    let stop = Policy::custom(|attempt| {
        // The challenge's redirect must not reach the policy when the response hook breaks.
        assert_eq!(attempt.uri.path(), "/challenge");
        attempt.follow()
    })
    .on_response(move |req, res| {
        let event = format!(
            "< {} {} {}",
            res.status().as_u16(),
            req.method(),
            req.uri().path()
        );
        responses.lock().unwrap().push(event);
        if res
            .headers()
            .get(header::LOCATION)
            .is_some_and(|location| location == "/end")
        {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    for (policy, stops) in [(Policy::default(), false), (stop, true), (pending, false)] {
        let res = client
            .post(format!("http://{}/start", source.addr()))
            .redirect(policy)
            .header(header::AUTHORIZATION, "secret")
            .header(header::COOKIE, "key=value")
            .body("payload")
            .send()
            .await
            .unwrap();

        let (status, path, body, hops) = if stops {
            (StatusCode::FOUND, "/challenge", "challenge", 1)
        } else {
            (StatusCode::OK, "/end", "done", 2)
        };
        assert_eq!(res.status(), status);
        assert_eq!(
            res.uri(),
            format!("http://{}{path}", destination.addr()).as_str()
        );
        let history = res.extensions().get::<History>().unwrap();
        assert_eq!(history.into_iter().count(), hops);
        assert_eq!(history.into_iter().last().unwrap().uri, *res.uri());
        assert_eq!(res.text().await.unwrap(), body);

        let mut expected = vec![
            "> POST /start",
            "< 302 POST /start",
            "> GET /challenge",
            "< 302 GET /challenge",
        ];
        if !stops {
            expected.extend(["> GET /end", "< 200 GET /end"]);
        }
        assert_eq!(take(&events), expected);
    }
}

#[tokio::test]
async fn test_redirect_callback_sets_per_origin_headers() {
    #[derive(Clone)]
    struct Origin(&'static str);

    let destination = server::http(|req| async move {
        assert_eq!(req.headers()[header::AUTHORIZATION], "destination");
        http::Response::default()
    });
    let destination_addr = destination.addr();
    let source = server::http(move |req| async move {
        assert_eq!(req.headers()[header::AUTHORIZATION], "source");
        http::Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, format!("http://{destination_addr}/end"))
            .body(Body::default())
            .unwrap()
    });

    let policy = Policy::default()
        .on_request(move |mut req| {
            assert!(!req.headers().contains_key(header::AUTHORIZATION));
            let origin = if req.uri().port_u16() == Some(destination_addr.port()) {
                assert_eq!(req.extensions_mut().remove::<Origin>().unwrap().0, "source");
                "destination"
            } else {
                assert_eq!(req.extensions().get::<Origin>().unwrap().0, "caller");
                "source"
            };
            req.extensions_mut().insert(Origin(origin));
            req.headers_mut().insert(
                header::AUTHORIZATION,
                header::HeaderValue::from_static(origin),
            );
        })
        .on_response(|req, res| {
            let origin = req.extensions().get::<Origin>().unwrap().0;
            assert_eq!(req.headers()[header::AUTHORIZATION], origin);
            assert_eq!(req.headers()["sec-ch-ua-mobile"], "?0");
            assert_eq!(
                res.headers().contains_key(header::LOCATION),
                origin == "source"
            );
            ControlFlow::Continue(())
        });
    let client = Client::builder()
        .redirect(policy)
        .no_proxy()
        .build()
        .unwrap();
    let mut req = client
        .get(format!("http://{}/start", source.addr()))
        .header("sec-ch-ua-mobile", "?0")
        .build()
        .unwrap();
    req.extensions_mut().insert(Origin("caller"));

    let res = client.execute(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_redirect_callbacks_observe_unfollowed_hop() {
    let server = server::http(|req| async move {
        let res = http::Response::builder().status(StatusCode::FOUND);
        match req.uri().path() {
            "/missing" => res,
            "/invalid" => res.header(header::LOCATION, "http://invalid{host}/"),
            _ => res.header(header::LOCATION, "/unexpected"),
        }
        .body(Body::default())
        .unwrap()
    });

    let events = Events::default();
    let client = Client::builder()
        .redirect(record(Policy::default(), &events))
        .no_proxy()
        .build()
        .unwrap();

    for (path, policy, fails) in [
        ("/stop", Policy::none(), false),
        ("/stop", Policy::custom(|attempt| attempt.stop()), false),
        ("/stop", Policy::limited(0), true),
        ("/missing", Policy::default(), false),
        ("/invalid", Policy::default(), false),
        ("/unreplayable", Policy::default(), false),
    ] {
        let mut req = client
            .get(format!("http://{}{path}", server.addr()))
            .redirect(policy);
        if path == "/unreplayable" {
            let body = http_body_util::Full::new(bytes::Bytes::from_static(b"payload"));
            req = req.body(Body::wrap(body));
        }

        match req.send().await {
            Ok(res) => assert!(!fails && res.status() == StatusCode::FOUND, "{path}"),
            Err(err) => assert!(fails && err.is_redirect(), "{path}: {err}"),
        }
        assert_eq!(
            take(&events),
            [format!("> GET {path}"), format!("< 302 GET {path}")],
        );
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

    let url = format!("http://{}/async-redirect", server.addr());
    let dst = format!("http://{}/dst", server.addr());

    let client = Client::builder()
        .redirect(Policy::custom(|attempt| {
            attempt.pending(|attempt| async move {
                // Simulate async decision-making
                tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                attempt.follow()
            })
        }))
        .build()
        .unwrap();

    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.uri(), dst.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);
    assert_eq!(res.headers().get(header::SERVER).unwrap(), &"test-dst");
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

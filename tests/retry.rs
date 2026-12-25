mod support;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use support::server;
use wreq::{Client, StatusCode, retry::Policy};

fn retry_503_for_host(host: String) -> Policy {
    Policy::for_host(host).classify_fn(|req_rep| {
        if req_rep.status() == Some(StatusCode::SERVICE_UNAVAILABLE) {
            req_rep.retryable()
        } else {
            req_rep.success()
        }
    })
}

#[tokio::test]
async fn retries_apply_only_to_hosts_in_scope() {
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let server = server::http(move |_| {
        let status = match count.fetch_add(1, Ordering::Relaxed) {
            0 => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::OK,
        };
        async move {
            http::Response::builder()
                .status(status)
                .body(Default::default())
                .unwrap()
        }
    });

    for (scope, expected_status, expected_requests) in [
        (server.addr().ip().to_string(), StatusCode::OK, 2),
        ("other.test".to_owned(), StatusCode::SERVICE_UNAVAILABLE, 1),
    ] {
        requests.store(0, Ordering::Relaxed);
        let response = Client::builder_tokio()
            .retry(retry_503_for_host(scope))
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{}", server.addr()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected_status);
        assert_eq!(requests.load(Ordering::Relaxed), expected_requests);
    }
}

#[tokio::test]
async fn exchange_generated_503_does_not_retry_the_post() {
    use tower::util::MapResponseLayer;
    use wreq::{Body, Layer};

    let posts = Arc::new(AtomicUsize::new(0));
    let count = posts.clone();
    let server = server::http(move |request| {
        assert_eq!(request.method(), http::Method::POST);
        count.fetch_add(1, Ordering::Relaxed);
        async { http::Response::default() }
    });
    let client = Client::builder_tokio()
        .retry(retry_503_for_host(server.addr().ip().to_string()))
        .layer(Layer::Exchange(MapResponseLayer::new(
            |mut response: http::Response<Body>| {
                assert_eq!(response.status(), StatusCode::OK);
                *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                response
            },
        )))
        .no_proxy()
        .build()
        .unwrap();

    let response = client
        .post(format!("http://{}/operation", server.addr()))
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(posts.load(Ordering::Relaxed), 1);
}

// NOTE: using the default "current_thread" runtime here would cause the test to
// fail, because the only thread would block until `panic_rx` receives a
// notification while the client needs to be driven to get the graceful shutdown
// done.
#[cfg(feature = "http2")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn highly_concurrent_requests_to_http2_server_with_low_max_concurrent_streams() {
    let client = Client::builder_tokio()
        .http2_only()
        .no_proxy()
        .build()
        .unwrap();

    let server = server::http_with_config(
        move |req| async move {
            assert_eq!(req.version(), http::Version::HTTP_2);
            Ok::<_, std::convert::Infallible>(http::Response::default())
        },
        |builder| {
            builder.http2().max_concurrent_streams(1);
        },
    );

    let url = format!("http://{}", server.addr());

    let futs = (0..100).map(|_| {
        let client = client.clone();
        let url = url.clone();
        async move {
            let res = client.get(&url).send().await.unwrap();
            assert_eq!(res.status(), wreq::StatusCode::OK);
        }
    });
    futures_util::future::join_all(futs).await;
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn highly_concurrent_requests_to_slow_http2_server_with_low_max_concurrent_streams() {
    use support::delay_server;

    let client = Client::builder_tokio()
        .http2_only()
        .no_proxy()
        .build()
        .unwrap();

    let server = delay_server::Server::new(
        move |req| async move {
            assert_eq!(req.version(), http::Version::HTTP_2);
            http::Response::default()
        },
        |http| {
            http.http2().max_concurrent_streams(1);
        },
        std::time::Duration::from_secs(2),
    )
    .await;

    let url = format!("http://{}", server.addr());

    let futs = (0..100).map(|_| {
        let client = client.clone();
        let url = url.clone();
        async move {
            let res = client.get(&url).send().await.unwrap();
            assert_eq!(res.status(), wreq::StatusCode::OK);
        }
    });
    futures_util::future::join_all(futs).await;

    server.shutdown().await;
}

#[cfg(feature = "http2")]
mod protocol_nacks {
    use std::{error::Error as _, iter, net::SocketAddr};

    use tower::{BoxError, ServiceExt, layer::layer_fn, service_fn, util::BoxCloneSyncService};
    use wreq::{Body, Layer};

    use super::*;

    type Service = BoxCloneSyncService<http::Request<Body>, http::Response<Body>, BoxError>;

    async fn http2_server(
        respond: impl Fn(http::Request<http2::RecvStream>) -> Option<http::Response<()>>
        + Clone
        + Send
        + 'static,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let respond = respond.clone();
                connections.spawn(async move {
                    let mut connection = http2::server::handshake(socket).await.unwrap();
                    while let Some(request) = connection.accept().await {
                        let (request, mut stream) = request.unwrap();
                        if let Some(response) = respond(request) {
                            stream.send_response(response, true).unwrap();
                        } else {
                            stream.send_reset(http2::Reason::REFUSED_STREAM);
                        }
                    }
                });
            }
        });
        (addr, task)
    }

    async fn refusing_server(
        refused_requests: usize,
    ) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let (addr, task) = http2_server(move |_| {
            (count.fetch_add(1, Ordering::Relaxed) >= refused_requests)
                .then(http::Response::default)
        })
        .await;
        (addr, requests, task)
    }

    #[tokio::test]
    async fn protocol_retries_respect_the_request_limit() {
        for (policy, attempts) in [
            (Policy::default(), 3),
            (Policy::default().max_retries_per_request(1), 2),
            (Policy::never(), 1),
            (
                Policy::default().classify_fn(|req_rep| req_rep.success()),
                1,
            ),
        ] {
            let (addr, requests, server) = refusing_server(usize::MAX).await;
            let error = Client::builder_tokio()
                .http2_only()
                .no_proxy()
                .retry(policy)
                .build()
                .unwrap()
                .get(format!("http://{addr}/"))
                .send()
                .await
                .unwrap_err();
            assert!(error.is_request());
            assert_eq!(requests.load(Ordering::Relaxed), attempts);
            server.abort();
        }
    }

    #[tokio::test]
    async fn nack_after_successful_post_retries_only_the_refused_request() {
        for redirect in [false, true] {
            let posts = Arc::new(AtomicUsize::new(0));
            let gets = Arc::new(AtomicUsize::new(0));
            let post_count = posts.clone();
            let get_count = gets.clone();
            let (addr, server) = http2_server(move |request| {
                assert_eq!(request.uri().path(), "/operation");
                match *request.method() {
                    http::Method::POST => {
                        post_count.fetch_add(1, Ordering::Relaxed);
                        let response = if redirect {
                            http::Response::builder()
                                .status(http::StatusCode::SEE_OTHER)
                                .header(http::header::LOCATION, "/operation")
                                .body(())
                                .unwrap()
                        } else {
                            http::Response::default()
                        };
                        Some(response)
                    }
                    http::Method::GET => (get_count.fetch_add(1, Ordering::Relaxed) > 0)
                        .then(http::Response::default),
                    _ => panic!("unexpected method {}", request.method()),
                }
            })
            .await;
            let builder = Client::builder_tokio().http2_only().no_proxy();
            let builder = if redirect {
                builder.redirect(wreq::redirect::Policy::default())
            } else {
                builder.layer(Layer::Exchange(layer_fn(|inner: Service| {
                    service_fn(move |request: http::Request<Body>| {
                        let inner = inner.clone();
                        async move {
                            let get = http::Request::get(request.uri()).body(Body::default())?;
                            inner.clone().oneshot(request).await?;
                            inner.oneshot(get).await
                        }
                    })
                })))
            };
            let response = builder
                .build()
                .unwrap()
                .post(format!("http://{addr}/operation"))
                .body("payload")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(posts.load(Ordering::Relaxed), 1, "redirect={redirect}");
            assert_eq!(gets.load(Ordering::Relaxed), 2, "redirect={redirect}");
            server.abort();
        }
    }

    #[tokio::test]
    async fn protocol_retry_recovers_before_exchange_maps_errors() {
        let (addr, requests, server) = refusing_server(1).await;
        let response = Client::builder_tokio()
            .http2_only()
            .no_proxy()
            .layer(Layer::Exchange(layer_fn(|inner: Service| {
                inner.map_err(|_| BoxError::from("exchange replaced the transport error"))
            })))
            .build()
            .unwrap()
            .post(format!("http://{addr}/operation"))
            .body("payload")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(requests.load(Ordering::Relaxed), 2);
        server.abort();
    }

    #[tokio::test]
    async fn auxiliary_nacks_from_exchange_or_redirect_policy_do_not_retry_completed_posts() {
        let (addr, auxiliary_requests, auxiliary_server) = refusing_server(usize::MAX).await;
        let auxiliary = Client::builder_tokio()
            .http2_only()
            .no_proxy()
            .retry(Policy::never())
            .build()
            .unwrap();

        for redirect in [false, true] {
            let posts = Arc::new(AtomicUsize::new(0));
            let count = posts.clone();
            let server = server::http(move |request| {
                assert_eq!(request.method(), http::Method::POST);
                count.fetch_add(1, Ordering::Relaxed);
                async move {
                    http::Response::builder()
                        .status(if redirect { 303 } else { 200 })
                        .header(http::header::LOCATION, "/completed")
                        .body(Body::default())
                        .unwrap()
                }
            });
            let policy = Policy::for_host(server.addr().ip().to_string()).classify_fn(|req_rep| {
                if req_rep.error().is_some() {
                    req_rep.retryable()
                } else {
                    req_rep.success()
                }
            });
            let builder = Client::builder_tokio().retry(policy).no_proxy();
            let auxiliary = auxiliary.clone();
            let nack = move || {
                let request = auxiliary.get(format!("http://{addr}/auxiliary")).send();
                async move {
                    let error = request.await.unwrap_err();
                    assert!(error.is_request());
                    std::io::Error::other(error)
                }
            };
            let builder = if redirect {
                builder.redirect(wreq::redirect::Policy::custom(move |attempt| {
                    let error = nack();
                    attempt.pending(move |attempt| async move { attempt.error(error.await) })
                }))
            } else {
                builder.layer(Layer::Exchange(tower::ServiceBuilder::new().and_then(
                    move |_| {
                        let error = nack();
                        async move { Err::<http::Response<Body>, BoxError>(error.await.into()) }
                    },
                )))
            };
            let error = builder
                .build()
                .unwrap()
                .post(format!("http://{}/operation", server.addr()))
                .body("payload")
                .send()
                .await
                .unwrap_err();
            let nack = iter::successors(error.source(), |&cause| cause.source())
                .find_map(|cause| cause.downcast_ref::<http2::Error>())
                .expect("the auxiliary request's HTTP/2 error");
            assert_eq!(nack.reason(), Some(http2::Reason::REFUSED_STREAM));
            assert_eq!(posts.load(Ordering::Relaxed), 1, "redirect={redirect}");
        }
        assert_eq!(auxiliary_requests.load(Ordering::Relaxed), 2);
        auxiliary_server.abort();
    }
}

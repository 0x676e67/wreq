mod support;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use support::server;
use wreq::Client;

#[tokio::test]
async fn retries_apply_in_scope() {
    let _ = pretty_env_logger::try_init();

    let cnt = Arc::new(AtomicUsize::new(0));
    let server = server::http(move |_req| {
        let cnt = cnt.clone();
        async move {
            if cnt.fetch_add(1, Ordering::Relaxed) == 0 {
                // first req is bad
                http::Response::builder()
                    .status(http::StatusCode::SERVICE_UNAVAILABLE)
                    .body(Default::default())
                    .unwrap()
            } else {
                http::Response::default()
            }
        }
    });

    let scope = server.addr().ip().to_string();
    let policy = wreq::retry::Policy::for_host(scope).classify_fn(|req_rep| {
        if req_rep.status() == Some(http::StatusCode::SERVICE_UNAVAILABLE) {
            req_rep.retryable()
        } else {
            req_rep.success()
        }
    });

    let url = format!("http://{}", server.addr());
    let resp = Client::builder()
        .retry(policy)
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
}

// NOTE: using the default "current_thread" runtime here would cause the test to
// fail, because the only thread would block until `panic_rx` receives a
// notification while the client needs to be driven to get the graceful shutdown
// done.
#[cfg(feature = "http2")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn highly_concurrent_requests_to_http2_server_with_low_max_concurrent_streams() {
    let client = Client::builder().http2_only().no_proxy().build().unwrap();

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

    let client = Client::builder().http2_only().no_proxy().build().unwrap();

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
    use std::{error::Error as _, fmt, net::SocketAddr};

    use tower::{BoxError, ServiceExt, layer::layer_fn, service_fn, util::BoxCloneSyncService};
    use wreq::{Body, Layer};

    use super::*;

    type Service = BoxCloneSyncService<http::Request<Body>, http::Response<Body>, BoxError>;

    #[derive(Debug)]
    struct ContextError(BoxError);

    #[derive(Clone, Copy, Debug)]
    enum Wrapper {
        Context,
        Io,
    }

    impl Wrapper {
        fn wrap(self, error: BoxError) -> BoxError {
            match self {
                Self::Context => Box::new(ContextError(error)),
                Self::Io => Box::new(std::io::Error::other(error)),
            }
        }
    }

    impl fmt::Display for ContextError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("middleware operation failed")
        }
    }

    impl std::error::Error for ContextError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self.0.as_ref())
        }
    }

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
        use wreq::retry::Policy;

        for (policy, attempts) in [
            (Policy::default(), 3),
            (Policy::default().max_retries_per_request(1), 2),
            (Policy::never(), 1),
        ] {
            let (addr, requests, server) = refusing_server(usize::MAX).await;
            let error = Client::builder()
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

    async fn auxiliary_nack(client: &Client, addr: SocketAddr, raw_http2: bool) -> BoxError {
        let url = format!("http://{addr}/auxiliary");
        if raw_http2 {
            let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (sender, connection) = http2::client::handshake(socket).await.unwrap();
            let task = tokio::spawn(connection);
            let mut sender = sender.ready().await.unwrap();
            let request = http::Request::builder().uri(url).body(()).unwrap();
            let (response, _) = sender.send_request(request, true).unwrap();
            let error = response.await.unwrap_err();
            assert!(error.is_remote() && error.is_reset());
            assert_eq!(error.reason(), Some(http2::Reason::REFUSED_STREAM));
            task.abort();
            error.into()
        } else {
            let error = client.get(url).send().await.unwrap_err();
            assert!(error.is_request());
            error.into()
        }
    }

    #[tokio::test]
    async fn current_exchange_nacks_retry_through_error_wrappers() {
        for wrapper in [None, Some(Wrapper::Context), Some(Wrapper::Io)] {
            let (addr, requests, server) = refusing_server(1).await;
            let builder = Client::builder().http2_only().no_proxy();
            let builder = if let Some(wrapper) = wrapper {
                builder.layer(Layer::Exchange(layer_fn(move |inner: Service| {
                    inner.map_err(move |error| wrapper.wrap(error))
                })))
            } else {
                builder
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
            assert_eq!(requests.load(Ordering::Relaxed), 2, "wrapper={wrapper:?}");
            server.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auxiliary_nacks_do_not_retry_completed_posts() {
        let (auxiliary_addr, _, auxiliary_server) = refusing_server(usize::MAX).await;
        let auxiliary = Client::builder()
            .http2_only()
            .no_proxy()
            .retry(wreq::retry::Policy::never())
            .build()
            .unwrap();

        for (raw_http2, wrapper) in [
            (false, Wrapper::Context),
            (false, Wrapper::Io),
            (true, Wrapper::Context),
        ] {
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
                            .body(Body::from(""))
                            .unwrap()
                    }
                });
                let builder = Client::builder().no_proxy();
                let builder = if redirect {
                    let auxiliary = auxiliary.clone();
                    builder.redirect(wreq::redirect::Policy::custom(move |attempt| {
                        let auxiliary = auxiliary.clone();
                        attempt.pending(move |attempt| async move {
                            let error = auxiliary_nack(&auxiliary, auxiliary_addr, raw_http2).await;
                            attempt.error(wrapper.wrap(error))
                        })
                    }))
                } else {
                    let auxiliary = auxiliary.clone();
                    builder.layer(Layer::Exchange(layer_fn(move |inner: Service| {
                        let auxiliary = auxiliary.clone();
                        service_fn(move |request| {
                            let inner = inner.clone();
                            let auxiliary = auxiliary.clone();
                            async move {
                                let response = inner.oneshot(request).await?;
                                drop(response);
                                let error =
                                    auxiliary_nack(&auxiliary, auxiliary_addr, raw_http2).await;
                                Err::<http::Response<Body>, BoxError>(wrapper.wrap(error))
                            }
                        })
                    })))
                };
                let error = builder
                    .build()
                    .unwrap()
                    .post(format!("http://{}/operation", server.addr()))
                    .body("payload")
                    .send()
                    .await
                    .unwrap_err();
                assert!(error.source().is_some());
                assert_eq!(
                    posts.load(Ordering::Relaxed),
                    1,
                    "raw_http2={raw_http2}, wrapper={wrapper:?}, redirect={redirect}"
                );
            }
        }
        auxiliary_server.abort();
    }
}

#![cfg(feature = "tokio-rt")]

mod support;

use std::{
    error::Error as _,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures_util::future::join_all;
use http_body_util::BodyExt;
use pretty_env_logger::env_logger;
use support::{
    layer::{
        ByteCount, ClientTag, ContentTag, CountingBody, DelayLayer, ExchangeTag,
        SharedConcurrencyLimitLayer, counting_client, counting_layer,
    },
    server,
};
use tower::{
    ServiceExt,
    layer::{layer_fn, util::Identity},
    limit::ConcurrencyLimitLayer,
    service_fn,
    timeout::TimeoutLayer,
};
use wreq::{Body, Client, Layer, ResponseBuilderExt};

#[tokio::test]
async fn non_op_layer() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let client = Client::builder_tokio()
        .layer(Identity::new())
        .no_proxy()
        .build()
        .unwrap();

    let res = client.get(url).send().await;

    assert!(res.is_ok());
}

#[tokio::test]
async fn non_op_layer_with_timeout() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let client = Client::builder_tokio()
        .layer(Identity::new())
        .connector_layer(DelayLayer::new(Duration::from_secs(60)))
        .connect_timeout(Duration::from_millis(200))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}", server.addr());

    let res = client.get(url).send().await;

    let err = res.unwrap_err();

    assert!(err.is_connect() && err.is_timeout());
}

#[tokio::test]
async fn with_connect_timeout_layer_never_returning() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let client = Client::builder_tokio()
        .connector_layer(DelayLayer::new(Duration::from_secs(60)))
        .layer(TimeoutLayer::new(Duration::from_millis(100)))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}", server.addr());

    let res = client.get(url).send().await;

    let err = res.unwrap_err();

    assert!(err.is_timeout());
}

#[tokio::test]
async fn with_connect_timeout_layer_slow() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let client = Client::builder_tokio()
        .layer(DelayLayer::new(Duration::from_millis(200)))
        .layer(TimeoutLayer::new(Duration::from_millis(100)))
        .no_proxy()
        .build()
        .unwrap();

    let res = client.get(url).send().await;

    let err = res.unwrap_err();

    assert!(err.is_timeout());
}

#[tokio::test]
async fn timeout_while_waiting_for_layer_readiness() {
    use std::task::{Context, Poll};

    #[derive(Clone)]
    struct Unready;

    impl tower::Service<http::Request<Body>> for Unready {
        type Response = http::Response<Body>;
        type Error = tower::BoxError;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Err(tower::timeout::error::Elapsed::new().into()))
        }

        fn call(&mut self, _: http::Request<Body>) -> Self::Future {
            panic!("service called after readiness failed")
        }
    }

    let client = Client::builder_tokio()
        .layer(layer_fn(|_| Unready))
        .build()
        .unwrap();
    let uri = "https://example.test/readiness";
    let err = client.get(uri).send().await.unwrap_err();
    assert!(err.is_request() && err.is_timeout());
    assert_eq!(err.uri().unwrap(), uri);
}

#[tokio::test]
async fn multiple_timeout_layers_under_threshold() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let client = Client::builder_tokio()
        .layer(DelayLayer::new(Duration::from_millis(100)))
        .layer(TimeoutLayer::new(Duration::from_millis(200)))
        .layer(TimeoutLayer::new(Duration::from_millis(300)))
        .layer(TimeoutLayer::new(Duration::from_millis(500)))
        .timeout(Duration::from_millis(200))
        .no_proxy()
        .build()
        .unwrap();

    let res = client.get(url).send().await;

    assert!(res.is_ok());
}

#[tokio::test]
async fn multiple_timeout_layers_over_threshold() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let client = Client::builder_tokio()
        .layer(DelayLayer::new(Duration::from_millis(100)))
        .layer(TimeoutLayer::new(Duration::from_millis(50)))
        .layer(TimeoutLayer::new(Duration::from_millis(50)))
        .layer(TimeoutLayer::new(Duration::from_millis(50)))
        .connect_timeout(Duration::from_millis(50))
        .no_proxy()
        .build()
        .unwrap();

    let res = client.get(url).send().await;

    let err = res.unwrap_err();

    assert!(err.is_timeout());
}

#[tokio::test]
async fn layer_insert_headers() {
    let _ = env_logger::try_init();

    let server = server::http(move |req| async move {
        let headers = req.headers().clone();
        assert!(headers.contains_key("x-test-header"));
        http::Response::default()
    });

    let url = format!("http://{}", server.addr());

    let client = Client::builder_tokio()
        .layer(tower::util::MapRequestLayer::new(
            move |mut req: http::Request<wreq::Body>| {
                req.headers_mut().insert(
                    "x-test-header",
                    http::HeaderValue::from_static("test-value"),
                );
                req
            },
        ))
        .no_proxy()
        .build()
        .unwrap();

    let res = client.get(url).send().await;

    assert!(res.is_ok());
}

#[tokio::test]
async fn with_concurrency_limit_layer_timeout() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let client = Client::builder_tokio()
        .layer(DelayLayer::new(Duration::from_millis(100)))
        .layer(SharedConcurrencyLimitLayer::new(2))
        .timeout(Duration::from_millis(200))
        .pool_max_idle_per_host(0) // disable connection reuse to force resource contention on the concurrency limit semaphore
        .no_proxy()
        .build()
        .unwrap();

    // first call succeeds since no resource contention
    let res = client.get(url.clone()).send().await;
    assert!(res.is_ok());

    // 3 calls where the second two wait on the first and time out
    let mut futures = Vec::new();
    for _ in 0..3 {
        futures.push(client.clone().get(url.clone()).send());
    }

    let all_res = join_all(futures).await;

    let timed_out = all_res
        .into_iter()
        .any(|res| res.is_err_and(|err| err.is_timeout()));

    assert!(timed_out, "at least one request should have timed out");
}

#[tokio::test]
async fn with_concurrency_limit_layer_success() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let client = Client::builder_tokio()
        .layer(DelayLayer::new(Duration::from_millis(100)))
        .layer(TimeoutLayer::new(Duration::from_millis(200)))
        .layer(ConcurrencyLimitLayer::new(1)) //2
        .timeout(Duration::from_millis(1000))
        .pool_max_idle_per_host(0) // disable connection reuse to force resource contention on the concurrency limit semaphore
        .no_proxy()
        .build()
        .unwrap();

    // first call succeeds since no resource contention
    let res = client.get(url.clone()).send().await;
    assert!(res.is_ok());

    // 3 calls of which all are individually below the inner timeout
    // and the sum is below outer timeout which affects the final call which waited the whole time
    let mut futures = Vec::new();
    for _ in 0..3 {
        futures.push(client.clone().get(url.clone()).send());
    }

    let all_res = join_all(futures).await;

    for res in all_res.into_iter() {
        assert!(
            res.is_ok(),
            "neither outer long timeout or inner short timeout should be exceeded"
        );
    }
}

#[tokio::test]
async fn no_generic_bounds_required_for_client_new() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let res = wreq::Client::new(wreq::rt::tokio::TokioRuntime)
        .get(url)
        .send()
        .await;

    assert!(res.is_ok());
}

fn count<Tag: 'static>(res: &wreq::Response) -> ByteCount<Tag> {
    res.extensions().get::<ByteCount<Tag>>().unwrap().clone()
}

fn assert_counts(extensions: &http::Extensions, decoded: u64, encoded: u64) {
    assert_eq!(
        extensions.get::<ByteCount<ClientTag>>().unwrap().load(),
        decoded
    );
    assert_eq!(
        extensions.get::<ByteCount<ContentTag>>().unwrap().load(),
        encoded
    );
    assert_eq!(
        extensions.get::<ByteCount<ExchangeTag>>().unwrap().load(),
        encoded
    );
}

#[tokio::test]
async fn client_content_and_exchange_layers_count_plain_bodies_and_preserve_order() {
    const PAYLOAD: &str = "hello world";
    let len = PAYLOAD.len() as u64;
    let server = server::http(|_| async { http::Response::new(PAYLOAD.into()) });
    let url = format!("http://{}", server.addr());

    let order = Arc::new(Mutex::new(Vec::new()));
    let record = |label: &'static str| {
        let order = order.clone();
        tower::util::MapRequestLayer::new(move |req: http::Request<Body>| {
            order.lock().unwrap().push(label);
            req
        })
    };
    let client = counting_client()
        .layer(Layer::Client(record("client-1")))
        .layer(record("client-2"))
        .layer(Layer::Content(record("content-1")))
        .layer(Layer::Content(record("content-2")))
        .layer(Layer::Exchange(record("exchange-1")))
        .layer(Layer::Exchange(record("exchange-2")))
        .build()
        .unwrap();

    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.content_length(), Some(len));
    let counts = res.extensions().clone();
    assert_eq!(res.bytes().await.unwrap(), PAYLOAD);
    assert_counts(&counts, len, len);
    assert_eq!(
        *order.lock().unwrap(),
        [
            "client-2",
            "client-1",
            "content-2",
            "content-1",
            "exchange-2",
            "exchange-1"
        ]
    );

    let mut res = client.get(&url).send().await.unwrap();
    assert_eq!(res.content_length(), Some(len));
    let mut collected = Vec::new();
    while let Some(frame) = res.frame().await {
        if let Ok(data) = frame.unwrap().into_data() {
            collected.extend_from_slice(&data);
        }
    }
    assert_eq!(collected, PAYLOAD.as_bytes());
    assert_counts(res.extensions(), len, len);

    for layer in [
        Layer::Content(counting_layer::<()>()),
        Layer::Exchange(counting_layer::<()>()),
    ] {
        let client = Client::builder_tokio()
            .no_proxy()
            .layer(layer)
            .build()
            .unwrap();
        let res = client.get(&url).send().await.unwrap();
        assert_eq!(res.content_length(), Some(len));
        let bytes = count::<()>(&res);
        assert_eq!(res.bytes().await.unwrap(), PAYLOAD);
        assert_eq!(bytes.load(), len);
    }
}

#[tokio::test]
async fn response_uri_tracks_the_request_forwarded_by_layers() {
    let server = server::http(|req| async move {
        assert_eq!(req.uri().path(), "/actual");
        http::Response::builder()
            .status(http::StatusCode::NOT_FOUND)
            .body(Body::default())
            .unwrap()
    });
    let rewrite = |from: &'static str, to: &str| {
        let uri: http::Uri = format!("http://{}{to}", server.addr()).parse().unwrap();
        tower::util::MapRequestLayer::new(move |mut req: http::Request<Body>| {
            assert_eq!(req.uri().path(), from);
            *req.uri_mut() = uri.clone();
            req
        })
    };

    let alias = format!("http://{}/alias", server.addr());
    let actual: http::Uri = format!("http://{}/actual", server.addr()).parse().unwrap();
    for builder in [
        Client::builder_tokio().layer(Layer::Content(rewrite("/alias", "/actual"))),
        Client::builder_tokio()
            .layer(Layer::Content(rewrite("/alias", "/intermediate")))
            .layer(Layer::Exchange(rewrite("/intermediate", "/actual"))),
    ] {
        let client = builder.no_proxy().build().unwrap();
        let res = client.get(&alias).send().await.unwrap();
        assert_eq!(res.uri(), &actual);
        let err = res.error_for_status().unwrap_err();
        assert_eq!(err.status(), Some(http::StatusCode::NOT_FOUND));
        assert_eq!(err.uri(), Some(&actual));
    }
}

#[tokio::test]
async fn https_only_without_default_headers_rejects_http_before_content_layers() {
    let cached = layer_fn(|_| {
        service_fn(|_: http::Request<Body>| async {
            Ok::<_, tower::BoxError>(http::Response::new(Body::default()))
        })
    });
    let client = Client::builder_tokio()
        .https_only(true)
        .layer(Layer::Content(cached))
        .build()
        .unwrap();

    let uri = "http://cache.test/";
    let err = client.get(uri).send().await.unwrap_err();
    assert!(err.is_builder());
    assert_eq!(err.uri().unwrap(), uri);
    let res = client.get("https://cache.test/").send().await.unwrap();
    assert!(res.status().is_success());
}

#[tokio::test]
async fn rejected_scheme_releases_inner_concurrency_permit() {
    use futures_util::FutureExt;
    use tower::Service;

    let check = layer_fn(|inner: tower::util::BoxCloneSyncService<_, _, _>| {
        service_fn(move |req: http::Request<Body>| {
            let service = inner.clone();
            let mut other = inner.clone();
            async move {
                // Keep the rejected service alive while another clone requests the only permit.
                let mut service = service.ready_oneshot().await?;
                let result = service.call(req).await;
                other.ready().now_or_never().expect("permit still held")?;
                result
            }
        })
    });

    for limit in [
        Layer::Content(ConcurrencyLimitLayer::new(1)),
        Layer::Exchange(ConcurrencyLimitLayer::new(1)),
    ] {
        let client = Client::builder_tokio()
            .https_only(true)
            .layer(check)
            .layer(limit)
            .build()
            .unwrap();
        let err = client.get("http://example.test/").send().await.unwrap_err();
        assert!(err.is_builder());
    }
}

#[tokio::test]
async fn client_short_circuit_without_a_response_uri_uses_the_request_uri() {
    let cached = layer_fn(|_| {
        service_fn(|_: http::Request<Body>| async {
            Ok::<_, tower::BoxError>(http::Response::new(Body::default()))
        })
    });
    let client = Client::builder_tokio()
        .no_proxy()
        .layer(cached)
        .build()
        .unwrap();
    let uri = "http://cache.test/lookup?key=42";
    let res = client.get(uri).send().await.unwrap();
    assert_eq!(res.uri(), uri);
}

#[tokio::test]
async fn layers_preserve_the_uri_of_a_short_circuit_response() {
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = hits.clone();
    let server = server::http(move |_req| {
        let server_hits = server_hits.clone();
        async move {
            server_hits.fetch_add(1, Ordering::Relaxed);
            http::Response::default()
        }
    });

    let cached = layer_fn(|_inner| {
        service_fn(|_req: http::Request<Body>| async {
            Ok::<_, tower::BoxError>(
                http::Response::builder()
                    .uri(http::Uri::from_static("http://cache.test/cached"))
                    .header("x-short-circuit", "1")
                    .body(Body::from("cached"))
                    .unwrap(),
            )
        })
    });

    for layer in [Layer::Client(cached), Layer::Exchange(cached)] {
        let client = Client::builder_tokio()
            .redirect(wreq::redirect::Policy::default())
            .layer(Identity::new())
            .layer(Layer::Content(tower::util::MapRequestLayer::new(
                |mut req: http::Request<Body>| {
                    *req.uri_mut() = http::Uri::from_static("http://cache.test/lookup");
                    req
                },
            )))
            .layer(layer)
            .no_proxy()
            .build()
            .unwrap();
        let res = client
            .get(format!("http://{}", server.addr()))
            .send()
            .await
            .unwrap();
        assert_eq!(res.uri(), "http://cache.test/cached");
        assert_eq!(res.headers()["x-short-circuit"], "1");
        assert_eq!(res.content_length(), Some(6));
        assert_eq!(res.text().await.unwrap(), "cached");
    }
    assert_eq!(hits.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn content_layer_observes_the_uri_of_a_short_circuited_redirect_hop() {
    let cache = layer_fn(|_| {
        service_fn(|req: http::Request<Body>| async move {
            let mut response = http::Response::builder();
            if let Some(location) = req.uri().path().strip_prefix("/redirect") {
                response = response
                    .status(http::StatusCode::FOUND)
                    .header(http::header::LOCATION, location);
            } else if req.uri().path() == "/explicit" {
                response = response.uri(http::Uri::from_static("http://cache.test/stored"));
            }
            Ok::<_, tower::BoxError>(response.body(Body::default()).unwrap())
        })
    });
    let content = tower::ServiceBuilder::new()
        .map_request(|mut req: http::Request<Body>| {
            let mut parts = req.uri().clone().into_parts();
            parts.authority = Some(http::uri::Authority::from_static("cache.test"));
            *req.uri_mut() = http::Uri::from_parts(parts).unwrap();
            req
        })
        .map_response(|res: http::Response<Body>| {
            http::Response::<Body>::from(wreq::Response::from(res))
        })
        .into_inner();
    let client = Client::builder_tokio()
        .no_proxy()
        .redirect(wreq::redirect::Policy::default())
        .layer(Layer::Content(content))
        .layer(Layer::Exchange(cache))
        .build()
        .unwrap();

    for (path, expected) in [
        ("final", "final"),
        ("redirect/final", "final"),
        ("redirect/explicit", "stored"),
    ] {
        let res = client
            .get(format!("http://alias.test/{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.uri(), format!("http://cache.test/{expected}").as_str());
    }
}

#[tokio::test]
async fn short_circuit_uses_the_uri_of_the_selected_inner_call() {
    const FIRST: &str = "http://cache.test/first";
    const SECOND: &str = "http://cache.test/second";

    let lookup = layer_fn(|inner: tower::util::BoxCloneSyncService<_, _, _>| {
        service_fn(move |req: http::Request<Body>| {
            let (parts, _) = req.into_parts();
            let send = |uri| {
                let mut parts = parts.clone();
                parts.uri = http::Uri::from_static(uri);
                inner
                    .clone()
                    .oneshot(http::Request::from_parts(parts, Body::default()))
            };
            let first = send(FIRST);
            let second = send(SECOND);
            async move {
                let (first, _) = tokio::try_join!(biased; first, second)?;
                assert_eq!(wreq::ResponseExt::uri(&first).unwrap(), FIRST);
                Ok::<_, tower::BoxError>(first)
            }
        })
    });
    let cached = layer_fn(|_| {
        service_fn(|req: http::Request<Body>| async move {
            // Let both inner calls start before either response is ready.
            tokio::task::yield_now().await;
            Ok::<_, tower::BoxError>(http::Response::new(Body::from(req.uri().to_string())))
        })
    });
    for cache in [Layer::Exchange(cached), Layer::Content(cached)] {
        let client = Client::builder_tokio()
            .layer(cache)
            .layer(Layer::Content(lookup))
            .no_proxy()
            .build()
            .unwrap();
        let res = client.get("http://cache.test/alias").send().await.unwrap();
        assert_eq!(res.uri(), FIRST);
        assert_eq!(res.text().await.unwrap(), FIRST);
    }
}

#[tokio::test]
async fn layer_response_body_errors_are_decode() {
    use std::io;

    use bytes::Bytes;
    use futures_util::stream;
    use http_body::Frame;
    use http_body_util::StreamBody;

    fn failing_body() -> impl http_body::Body<Data = Bytes, Error = io::Error> {
        StreamBody::new(stream::iter([Err::<Frame<Bytes>, _>(io::Error::from(
            io::ErrorKind::UnexpectedEof,
        ))]))
    }

    async fn assert_decode<B>(kind: &str, make_body: fn() -> B)
    where
        B: http_body::Body<Data = Bytes> + Send + Sync + 'static,
        B::Error: Into<tower::BoxError>,
    {
        let layer = layer_fn(move |_| {
            service_fn(move |_: http::Request<Body>| async move {
                Ok::<_, tower::BoxError>(http::Response::new(make_body()))
            })
        });
        for (stage, layer) in [
            ("client", Layer::Client(layer)),
            ("content", Layer::Content(layer)),
            ("exchange", Layer::Exchange(layer)),
        ] {
            let client = Client::builder_tokio()
                .no_proxy()
                .layer(layer)
                .build()
                .unwrap();
            let res = client.get("http://example.invalid").send().await.unwrap();
            let err = res.bytes().await.unwrap_err();
            assert!(
                err.is_decode() && !err.is_request(),
                "{stage}/{kind}: {err:?}"
            );
            let source = err.source().unwrap().downcast_ref::<io::Error>().unwrap();
            assert_eq!(
                source.kind(),
                io::ErrorKind::UnexpectedEof,
                "{stage}/{kind}"
            );
        }
    }

    assert_decode("direct", failing_body).await;
    assert_decode("wrapped", || Body::wrap(failing_body())).await;
    assert_decode("mapped", || {
        Body::wrap(failing_body()).map_frame(|frame| frame)
    })
    .await;
    assert_decode("boxed", || Body::wrap(failing_body()).boxed()).await;
    #[cfg(feature = "stream")]
    assert_decode("stream", || {
        Body::wrap_stream(stream::iter([Err::<Bytes, _>(io::Error::from(
            io::ErrorKind::UnexpectedEof,
        ))]))
    })
    .await;
}

fn truncated_server(headers: &str, prefix: &[u8]) -> server::Server {
    use tokio::io::AsyncWriteExt;

    let head = format!("HTTP/1.1 200 OK\r\n{headers}\r\nConnection: close\r\n\r\n");
    let response = [head.as_bytes(), prefix].concat();
    server::low_level_with_response(move |_, socket| {
        let response = response.clone();
        Box::new(async move {
            socket.write_all(&response).await.unwrap();
            socket.shutdown().await.unwrap();
        })
    })
}

#[cfg(any(feature = "gzip", feature = "brotli", feature = "zstd"))]
mod compression {
    use std::convert::Infallible;
    #[cfg(any(feature = "gzip", feature = "brotli"))]
    use std::io::Write;

    use bytes::Bytes;
    use futures_util::stream;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
    use http_body::Frame;
    use http_body_util::StreamBody;

    use super::*;

    #[cfg(feature = "gzip")]
    fn gzip(input: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(input).unwrap();
        encoder.finish().unwrap()
    }

    #[tokio::test]
    async fn layers_count_encoded_and_decoded_bytes() {
        let plaintext = b"compressible-wreq-payload-".repeat(2048);
        let client = counting_client().build().unwrap();
        for (encoding, wire) in [
            #[cfg(feature = "gzip")]
            ("gzip", gzip(&plaintext)),
            #[cfg(feature = "brotli")]
            ("br", {
                let mut wire = Vec::new();
                brotli::CompressorWriter::new(&mut wire, 4096, 5, 22)
                    .write_all(&plaintext)
                    .unwrap();
                wire
            }),
            #[cfg(feature = "zstd")]
            ("zstd", zstd::stream::encode_all(&plaintext[..], 3).unwrap()),
        ] {
            let wire = Bytes::from(wire);
            let wire_len = wire.len();
            assert!(wire_len < plaintext.len());
            let server = server::http(move |req| {
                let mut wire = wire.clone();
                async move {
                    let body = if req.uri().path() == "/chunked" {
                        let first = wire.split_to(wire.len() / 2);
                        let frames =
                            [first, wire].map(|part| Ok::<_, Infallible>(Frame::data(part)));
                        Body::wrap(StreamBody::new(stream::iter(frames)))
                    } else {
                        Body::from(wire)
                    };
                    http::Response::builder()
                        .header(CONTENT_ENCODING, encoding)
                        .body(body)
                        .unwrap()
                }
            });
            for path in ["length", "chunked"] {
                let res = client
                    .get(format!("http://{}/{path}", server.addr()))
                    .send()
                    .await
                    .unwrap();
                assert!(!res.headers().contains_key(CONTENT_ENCODING));
                assert!(!res.headers().contains_key(CONTENT_LENGTH));
                let counts = res.extensions().clone();
                assert_eq!(
                    res.bytes().await.unwrap().as_ref(),
                    plaintext,
                    "{encoding}/{path}"
                );
                assert_counts(&counts, plaintext.len() as u64, wire_len as u64);
            }
        }
    }

    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn layers_preserve_identity_encoding_for_range_requests() {
        use http::header::{ACCEPT_ENCODING, RANGE};

        let server = server::http(|req| async move {
            assert_eq!(req.headers()[ACCEPT_ENCODING], "identity");
            http::Response::new("abcd".into())
        });
        let res = counting_client()
            .build()
            .unwrap()
            .get(format!("http://{}", server.addr()))
            .header(RANGE, "bytes=0-3")
            .send()
            .await
            .unwrap();
        assert_eq!(res.text().await.unwrap(), "abcd");
    }

    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn failed_gzip_bodies_keep_encoded_counts() {
        let wire = gzip(&b"compressible-wreq-payload-".repeat(2048));
        let prefix = &wire[..wire.len() / 2];
        let truncated = truncated_server(
            &format!("Content-Encoding: gzip\r\nContent-Length: {}", wire.len()),
            prefix,
        );
        const CORRUPT: &str = "not-a-valid-gzip-stream";
        let corrupt = server::http(|_| async {
            http::Response::builder()
                .header(CONTENT_ENCODING, "gzip")
                .body(CORRUPT.into())
                .unwrap()
        });

        let client = counting_client().build().unwrap();
        for (server, sent) in [(truncated, prefix.len()), (corrupt, CORRUPT.len())] {
            let res = client
                .get(format!("http://{}", server.addr()))
                .send()
                .await
                .unwrap();
            let content = count::<ContentTag>(&res);
            let exchange = count::<ExchangeTag>(&res);
            let err = res.bytes().await.unwrap_err();
            assert!(err.is_decode(), "{err:?}");
            assert!(
                err.source().is_some_and(|src| !src.is::<wreq::Error>()),
                "{err:?}"
            );
            assert_eq!(content.load(), sent as u64);
            assert_eq!(exchange.load(), sent as u64);
        }
    }

    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn dropping_a_gzip_body_keeps_partial_counts() {
        use futures_util::StreamExt;

        let plaintext = b"compressible-wreq-payload-".repeat(2048);
        let wire = gzip(&plaintext);
        let wire_len = wire.len();
        let prefix = Bytes::copy_from_slice(&wire[..wire_len / 2]);
        let server = server::http(move |_| {
            let first = Ok::<_, Infallible>(Frame::data(prefix.clone()));
            async move {
                // Leave the second half pending until the client drops the body.
                let frames = stream::iter([first]).chain(stream::pending());
                http::Response::builder()
                    .header(CONTENT_ENCODING, "gzip")
                    .header(CONTENT_LENGTH, wire_len)
                    .body(Body::wrap(StreamBody::new(frames)))
                    .unwrap()
            }
        });
        let mut res = counting_client()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
            .get(format!("http://{}", server.addr()))
            .send()
            .await
            .unwrap();
        let content = count::<ContentTag>(&res);
        let exchange = count::<ExchangeTag>(&res);
        let frame = res.frame().await.unwrap().unwrap();
        assert!(!frame.data_ref().unwrap().is_empty());
        let seen = content.load();
        assert!(seen > 0 && seen < wire_len as u64);
        drop(res);
        assert_eq!(content.load(), seen);
        assert_eq!(exchange.load(), seen);
    }
}

#[derive(Clone, Default)]
struct HopTracker {
    hops: Arc<Mutex<Vec<String>>>,
    total_bytes: Arc<AtomicU64>,
}

#[derive(Clone)]
struct LastHop {
    path: String,
    status: http::StatusCode,
}

#[tokio::test]
async fn exchange_runs_once_per_redirect_hop_and_observes_the_final_retry_response() {
    let requests = Arc::new(AtomicUsize::new(0));
    let server_requests = requests.clone();
    let server = server::http(move |req| {
        let request = server_requests.fetch_add(1, Ordering::Relaxed);
        async move {
            match (req.uri().path(), request) {
                ("/start", 0) => http::Response::builder()
                    .status(http::StatusCode::FOUND)
                    .header(http::header::LOCATION, "/final")
                    .body(Body::from("redirect-body"))
                    .unwrap(),
                ("/final", 1) => http::Response::builder()
                    .status(http::StatusCode::SERVICE_UNAVAILABLE)
                    .body(Body::from("busy"))
                    .unwrap(),
                ("/final", 2) => http::Response::new(Body::from("recovered")),
                other => panic!("unexpected request {other:?}"),
            }
        }
    });

    let retry_policy =
        wreq::retry::Policy::for_host(server.addr().ip().to_string()).classify_fn(|req_rep| {
            if req_rep.status() == Some(http::StatusCode::SERVICE_UNAVAILABLE) {
                req_rep.retryable()
            } else {
                req_rep.success()
            }
        });

    let hop_track_layer = layer_fn(
        |inner: tower::util::BoxCloneSyncService<
            http::Request<Body>,
            http::Response<Body>,
            tower::BoxError,
        >| {
            service_fn(move |req: http::Request<Body>| {
                let inner = inner.clone();
                async move {
                    let path = req.uri().path().to_owned();
                    let tracker = req.extensions().get::<HopTracker>().unwrap().clone();
                    tracker.hops.lock().unwrap().push(path.clone());
                    let mut res = inner.oneshot(req).await?;
                    let status = res.status();
                    res.extensions_mut().insert(LastHop { path, status });
                    Ok::<_, tower::BoxError>(
                        res.map(|body| CountingBody::new(body, tracker.total_bytes)),
                    )
                }
            })
        },
    );

    let content_calls = Arc::new(AtomicUsize::new(0));
    let content_calls_hook = content_calls.clone();
    let client = Client::builder_tokio()
        .redirect(wreq::redirect::Policy::default())
        .retry(retry_policy)
        .layer(Layer::Content(counting_layer::<ContentTag>()))
        .layer(Layer::Content(tower::util::MapRequestLayer::new(
            move |req: http::Request<Body>| {
                content_calls_hook.fetch_add(1, Ordering::Relaxed);
                req
            },
        )))
        .layer(Layer::Exchange(hop_track_layer))
        .layer(Layer::Exchange(counting_layer::<ExchangeTag>()))
        .no_proxy()
        .build()
        .unwrap();

    let tracker = HopTracker::default();
    let mut req = client
        .get(format!("http://{}/start", server.addr()))
        .build()
        .unwrap();
    req.extensions_mut().insert(tracker.clone());
    let res = client.execute(req).await.unwrap();
    assert_eq!(res.status(), http::StatusCode::OK);
    assert_eq!(requests.load(Ordering::Relaxed), 3);
    assert_eq!(content_calls.load(Ordering::Relaxed), 1);
    assert_eq!(*tracker.hops.lock().unwrap(), ["/start", "/final"]);
    let last = res.extensions().get::<LastHop>().unwrap();
    assert_eq!(last.path, "/final");
    assert_eq!(last.status, http::StatusCode::OK);
    let content_count = count::<ContentTag>(&res);
    let exchange_count = count::<ExchangeTag>(&res);
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"recovered");
    assert_eq!(content_count.load(), 9);
    assert_eq!(exchange_count.load(), 9);
    assert_eq!(tracker.total_bytes.load(Ordering::Acquire), 9);
}

#[tokio::test]
async fn client_layer_reading_a_truncated_response_preserves_the_decode_error() {
    let server = truncated_server("Content-Length: 32", b"half");
    let inspect_layer =
        tower::ServiceBuilder::new().and_then(|mut res: http::Response<Body>| async move {
            let err = res.body_mut().collect().await.unwrap_err();
            assert!(err.is_decode() && !err.is_request(), "{err:?}");
            Err::<http::Response<Body>, tower::BoxError>(err.into())
        });
    let client = Client::builder_tokio()
        .layer(Layer::Exchange(counting_layer::<ExchangeTag>()))
        .layer(inspect_layer)
        .no_proxy()
        .build()
        .unwrap();
    let err = client
        .get(format!("http://{}", server.addr()))
        .send()
        .await
        .unwrap_err();
    assert!(err.is_decode() && !err.is_request(), "{err:?}");
    assert!(err.source().is_some_and(|src| !src.is::<wreq::Error>()));
}

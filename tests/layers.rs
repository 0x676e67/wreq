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
    layer::{ByteCount, CountingBody, DelayLayer, SharedConcurrencyLimitLayer, counting_layer},
    server,
};
use tower::{
    ServiceExt,
    layer::{layer_fn, util::Identity},
    limit::ConcurrencyLimitLayer,
    service_fn,
    timeout::TimeoutLayer,
};
use wreq::{Body, Client, Layer};

struct ClientTag;
struct ContentTag;
struct ExchangeTag;

#[tokio::test]
async fn non_op_layer() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let client = Client::builder()
        .layer(Layer::Client(Identity::new()))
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

    let client = Client::builder()
        .layer(Layer::Client(Identity::new()))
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

    let client = Client::builder()
        .connector_layer(DelayLayer::new(Duration::from_secs(60)))
        .layer(Layer::Client(TimeoutLayer::new(Duration::from_millis(100))))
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

    let client = Client::builder()
        .layer(Layer::Client(DelayLayer::new(Duration::from_millis(200))))
        .layer(Layer::Client(TimeoutLayer::new(Duration::from_millis(100))))
        .no_proxy()
        .build()
        .unwrap();

    let res = client.get(url).send().await;

    let err = res.unwrap_err();

    assert!(err.is_timeout());
}

#[tokio::test]
async fn multiple_timeout_layers_under_threshold() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let client = Client::builder()
        .layer(Layer::Client(DelayLayer::new(Duration::from_millis(100))))
        .layer(Layer::Client(TimeoutLayer::new(Duration::from_millis(200))))
        .layer(Layer::Client(TimeoutLayer::new(Duration::from_millis(300))))
        .layer(Layer::Client(TimeoutLayer::new(Duration::from_millis(500))))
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

    let client = Client::builder()
        .layer(Layer::Client(DelayLayer::new(Duration::from_millis(100))))
        .layer(Layer::Client(TimeoutLayer::new(Duration::from_millis(50))))
        .layer(Layer::Client(TimeoutLayer::new(Duration::from_millis(50))))
        .layer(Layer::Client(TimeoutLayer::new(Duration::from_millis(50))))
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

    let client = Client::builder()
        .layer(Layer::Client(tower::util::MapRequestLayer::new(
            move |mut req: http::Request<wreq::Body>| {
                req.headers_mut().insert(
                    "x-test-header",
                    http::HeaderValue::from_static("test-value"),
                );
                req
            },
        )))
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

    let client = Client::builder()
        .layer(Layer::Client(DelayLayer::new(Duration::from_millis(100))))
        .layer(Layer::Client(SharedConcurrencyLimitLayer::new(2)))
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

    let client = Client::builder()
        .layer(Layer::Client(DelayLayer::new(Duration::from_millis(100))))
        .layer(Layer::Client(TimeoutLayer::new(Duration::from_millis(200))))
        .layer(Layer::Client(ConcurrencyLimitLayer::new(1))) //2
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

    let res = wreq::get(url).send().await;

    assert!(res.is_ok());
}

#[tokio::test]
async fn client_content_and_exchange_layers_count_plain_bodies_and_preserve_order() {
    let payload = b"hello world from streaming and buffered responses".to_vec();
    let expected_len = payload.len() as u64;
    let server_payload = payload.clone();
    let server = server::http(move |_req| {
        let body = server_payload.clone();
        async move { http::Response::new(Body::from(body)) }
    });

    let order = Arc::new(Mutex::new(Vec::new()));
    let record = |label: &'static str| {
        let order = order.clone();
        tower::util::MapRequestLayer::new(move |req: http::Request<Body>| {
            order.lock().unwrap().push(label);
            req
        })
    };

    let client = Client::builder()
        .layer(Layer::Client(counting_layer::<ClientTag>()))
        .layer(Layer::Client(record("client-1")))
        .layer(Layer::Client(record("client-2")))
        .layer(Layer::Content(counting_layer::<ContentTag>()))
        .layer(Layer::Content(record("content-1")))
        .layer(Layer::Content(record("content-2")))
        .layer(Layer::Exchange(counting_layer::<ExchangeTag>()))
        .layer(Layer::Exchange(record("exchange-1")))
        .layer(Layer::Exchange(record("exchange-2")))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}", server.addr());

    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.content_length(), Some(expected_len));
    let client_count = res
        .extensions()
        .get::<ByteCount<ClientTag>>()
        .unwrap()
        .clone();
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), payload.as_slice());
    assert_eq!(client_count.load(), expected_len);
    assert_eq!(content_count.load(), expected_len);
    assert_eq!(exchange_count.load(), expected_len);
    assert_eq!(
        *order.lock().unwrap(),
        vec![
            "client-2",
            "client-1",
            "content-2",
            "content-1",
            "exchange-2",
            "exchange-1",
        ]
    );

    let mut res = client.get(&url).send().await.unwrap();
    assert_eq!(res.content_length(), Some(expected_len));
    let client_count = res
        .extensions()
        .get::<ByteCount<ClientTag>>()
        .unwrap()
        .clone();
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    let mut collected = Vec::new();
    while let Some(frame) = res.frame().await {
        if let Some(data) = frame.unwrap().data_ref() {
            collected.extend_from_slice(data);
        }
    }
    assert_eq!(collected, payload);
    assert_eq!(client_count.load(), expected_len);
    assert_eq!(content_count.load(), expected_len);
    assert_eq!(exchange_count.load(), expected_len);

    // Single inner-stage configurations (no Client layer) preserve count and content_length.
    let content_only = Client::builder()
        .layer(Layer::Content(counting_layer::<ContentTag>()))
        .no_proxy()
        .build()
        .unwrap();
    let res = content_only.get(&url).send().await.unwrap();
    assert_eq!(res.content_length(), Some(expected_len));
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), payload.as_slice());
    assert_eq!(content_count.load(), expected_len);

    let exchange_only = Client::builder()
        .layer(Layer::Exchange(counting_layer::<ExchangeTag>()))
        .no_proxy()
        .build()
        .unwrap();
    let res = exchange_only.get(&url).send().await.unwrap();
    assert_eq!(res.content_length(), Some(expected_len));
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), payload.as_slice());
    assert_eq!(exchange_count.load(), expected_len);
}

#[tokio::test]
async fn client_layer_can_short_circuit_response() {
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = hits.clone();
    let server = server::http(move |_req| {
        let server_hits = server_hits.clone();
        async move {
            server_hits.fetch_add(1, Ordering::Relaxed);
            http::Response::default()
        }
    });

    let client = Client::builder()
        .layer(Layer::Client(layer_fn(|_inner| {
            service_fn(|_req: http::Request<Body>| async {
                Ok::<_, tower::BoxError>(
                    http::Response::builder()
                        .header("x-short-circuit", "1")
                        .body(Body::from("cached"))
                        .unwrap(),
                )
            })
        })))
        .no_proxy()
        .build()
        .unwrap();

    let res = client
        .get(format!("http://{}", server.addr()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["x-short-circuit"], "1");
    assert_eq!(res.content_length(), Some(6));
    assert_eq!(res.text().await.unwrap(), "cached");
    assert_eq!(hits.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn layer_response_body_errors_are_decode() {
    use std::io;

    use bytes::Bytes;
    use http_body::Frame;
    use http_body_util::StreamBody;

    fn failing_body() -> impl http_body::Body<Data = Bytes, Error = io::Error> + Send + Sync {
        StreamBody::new(futures_util::stream::iter([Err::<Frame<Bytes>, _>(
            io::Error::from(io::ErrorKind::UnexpectedEof),
        )]))
    }

    fn client_with_body<B>(stage: &str, make_body: fn() -> B) -> Client
    where
        B: http_body::Body<Data = Bytes> + Send + Sync + 'static,
        B::Error: Into<tower::BoxError>,
    {
        let layer = layer_fn(move |_inner| {
            service_fn(move |_req: http::Request<Body>| async move {
                Ok::<_, tower::BoxError>(http::Response::new(make_body()))
            })
        });
        let layer = match stage {
            "client" => Layer::Client(layer),
            "content" => Layer::Content(layer),
            "exchange" => Layer::Exchange(layer),
            _ => unreachable!(),
        };
        Client::builder().layer(layer).no_proxy().build().unwrap()
    }

    for stage in ["client", "content", "exchange"] {
        for (kind, client) in [
            ("direct", client_with_body(stage, failing_body)),
            (
                "wrapped",
                client_with_body(stage, || Body::wrap(failing_body())),
            ),
            (
                "mapped",
                client_with_body(stage, || {
                    Body::wrap(failing_body()).map_frame(|frame| frame)
                }),
            ),
            (
                "boxed",
                client_with_body(stage, || Body::wrap(failing_body()).boxed()),
            ),
            #[cfg(feature = "stream")]
            (
                "stream",
                client_with_body(stage, || {
                    Body::wrap_stream(futures_util::stream::iter([Err::<Bytes, _>(
                        io::Error::from(io::ErrorKind::UnexpectedEof),
                    )]))
                }),
            ),
        ] {
            let res = client
                .get("http://example.invalid/synthetic")
                .send()
                .await
                .unwrap();
            let err = res.bytes().await.unwrap_err();
            assert!(
                err.is_decode() && !err.is_request(),
                "{stage}/{kind}: expected decode error, got {err:?}"
            );
            let source = err.source().unwrap().downcast_ref::<io::Error>().unwrap();
            assert_eq!(
                source.kind(),
                io::ErrorKind::UnexpectedEof,
                "{stage}/{kind}"
            );
        }
    }
}

#[cfg(any(feature = "gzip", feature = "brotli", feature = "zstd"))]
async fn assert_encoded_vs_decoded_count(
    encoding: &'static str,
    plaintext: Vec<u8>,
    wire: Vec<u8>,
) {
    assert!(wire.len() < plaintext.len());
    let wire_len = wire.len() as u64;
    let plain_len = plaintext.len() as u64;
    let server = server::http(move |_req| {
        let body = wire.clone();
        async move {
            http::Response::builder()
                .header(http::header::CONTENT_ENCODING, encoding)
                .header(http::header::CONTENT_LENGTH, body.len())
                .body(Body::from(body))
                .unwrap()
        }
    });

    let client = Client::builder()
        .layer(Layer::Client(counting_layer::<ClientTag>()))
        .layer(Layer::Content(counting_layer::<ContentTag>()))
        .layer(Layer::Exchange(counting_layer::<ExchangeTag>()))
        .no_proxy()
        .build()
        .unwrap();

    let res = client
        .get(format!("http://{}", server.addr()))
        .send()
        .await
        .unwrap();
    assert!(!res.headers().contains_key(http::header::CONTENT_ENCODING));
    assert!(!res.headers().contains_key(http::header::CONTENT_LENGTH));
    let client_count = res
        .extensions()
        .get::<ByteCount<ClientTag>>()
        .unwrap()
        .clone();
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), plaintext.as_slice());
    assert_eq!(content_count.load(), wire_len);
    assert_eq!(exchange_count.load(), wire_len);
    assert_eq!(client_count.load(), plain_len);
}

#[cfg(feature = "gzip")]
fn gzip_compress(input: &[u8]) -> Vec<u8> {
    use std::io::Write;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(input).unwrap();
    encoder.finish().unwrap()
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn content_and_exchange_layers_count_gzip_chunked_truncated_corrupt_and_early_drop() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let plaintext = b"compressible-wreq-payload-".repeat(2048);
    let wire = gzip_compress(&plaintext);
    let wire_len = wire.len() as u64;
    let plain_len = plaintext.len() as u64;

    assert_encoded_vs_decoded_count("gzip", plaintext.clone(), wire.clone()).await;

    let client = Client::builder()
        .layer(Layer::Client(counting_layer::<ClientTag>()))
        .layer(Layer::Content(counting_layer::<ContentTag>()))
        .layer(Layer::Exchange(counting_layer::<ExchangeTag>()))
        .no_proxy()
        .build()
        .unwrap();

    // Chunked gzip response without Content-Length.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let chunked_wire = wire.clone();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = socket.read(&mut buf).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        for part in chunked_wire.chunks(64) {
            socket
                .write_all(format!("{:x}\r\n", part.len()).as_bytes())
                .await
                .unwrap();
            socket.write_all(part).await.unwrap();
            socket.write_all(b"\r\n").await.unwrap();
        }
        socket.write_all(b"0\r\n\r\n").await.unwrap();
    });

    let res = client
        .get(format!("http://{addr}/chunked"))
        .send()
        .await
        .unwrap();
    let client_count = res
        .extensions()
        .get::<ByteCount<ClientTag>>()
        .unwrap()
        .clone();
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), plaintext.as_slice());
    assert_eq!(content_count.load(), wire_len);
    assert_eq!(exchange_count.load(), wire_len);
    assert_eq!(client_count.load(), plain_len);

    // Range requests still negotiate identity encoding with Content and Exchange layers attached.
    let range_server = server::http(move |req| async move {
        assert_eq!(req.headers()[http::header::ACCEPT_ENCODING], "identity");
        http::Response::new(Body::from("abcd"))
    });
    let range_res = client
        .get(format!("http://{}/range", range_server.addr()))
        .header(http::header::RANGE, "bytes=0-3")
        .send()
        .await
        .unwrap();
    assert_eq!(range_res.text().await.unwrap(), "abcd");

    // Truncated gzip response keeps the encoded byte counts read before disconnect.
    let truncated_prefix = wire[..wire.len() / 2].to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = socket.read(&mut buf).await;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {wire_len}\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(&truncated_prefix).await.unwrap();
        let _ = socket.shutdown().await;
    });

    let res = client
        .get(format!("http://{addr}/truncated"))
        .send()
        .await
        .unwrap();
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    let err = res.bytes().await.unwrap_err();
    assert!(err.is_decode(), "expected decode error, got {err:?}");
    assert!(
        err.source().is_some_and(|src| !src.is::<wreq::Error>()),
        "expected single wreq::Error wrapper, got {err:?}"
    );
    let seen = content_count.load();
    assert!(
        seen > 0 && seen < wire_len,
        "unexpected count {seen} of {wire_len}"
    );
    assert_eq!(exchange_count.load(), seen);

    // Corrupt gzip payload retains pulled encoded bytes.
    let corrupt_server = server::http(move |_req| async move {
        let corrupt = b"not-a-valid-gzip-stream";
        http::Response::builder()
            .header(http::header::CONTENT_ENCODING, "gzip")
            .header(http::header::CONTENT_LENGTH, corrupt.len())
            .body(Body::from(corrupt.as_slice()))
            .unwrap()
    });
    let res = client
        .get(format!("http://{}", corrupt_server.addr()))
        .send()
        .await
        .unwrap();
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    let err = res.bytes().await.unwrap_err();
    assert!(err.is_decode(), "expected decode error, got {err:?}");
    assert!(content_count.load() > 0);
    assert_eq!(exchange_count.load(), content_count.load());

    // Dropping a streaming response early retains the encoded bytes already pulled.
    let large_plain: Vec<u8> = (0..131_072u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let large_wire = gzip_compress(&large_plain);
    let split = large_wire.len() / 2;
    let first_half = large_wire[..split].to_vec();
    let second_half = large_wire[split..].to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = socket.read(&mut buf).await;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            first_half.len() + second_half.len()
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(&first_half).await.unwrap();
        let _ = socket.flush().await;
        let _ = gate_rx.await;
        let _ = socket.write_all(&second_half).await;
    });

    let mut res = client
        .get(format!("http://{addr}/early-drop"))
        .send()
        .await
        .unwrap();
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    let first_frame = res.frame().await.expect("expected decoded frame").unwrap();
    assert!(!first_frame.data_ref().unwrap().is_empty());
    let seen = content_count.load();
    assert!(seen > 0);
    drop(res);
    let _ = gate_tx.send(());
    assert!(content_count.load() >= seen);
    assert_eq!(exchange_count.load(), content_count.load());
}

#[cfg(feature = "brotli")]
#[tokio::test]
async fn content_and_exchange_layers_count_compressed_brotli_payload() {
    use std::io::Write;

    let plaintext = b"compressible-wreq-brotli-".repeat(2048);
    let mut wire = Vec::new();
    {
        let mut encoder = brotli::CompressorWriter::new(&mut wire, 4096, 5, 22);
        encoder.write_all(&plaintext).unwrap();
    }
    assert_encoded_vs_decoded_count("br", plaintext, wire).await;
}

#[cfg(feature = "zstd")]
#[tokio::test]
async fn content_and_exchange_layers_count_compressed_zstd_payload() {
    let plaintext = b"compressible-wreq-zstd-".repeat(2048);
    let wire = zstd::stream::encode_all(plaintext.as_slice(), 3).unwrap();
    assert_encoded_vs_decoded_count("zstd", plaintext, wire).await;
}

#[derive(Clone, Default)]
struct HopTracker {
    hops: Arc<Mutex<Vec<String>>>,
    total_bytes: Arc<AtomicU64>,
}

#[derive(Clone)]
struct LastHop {
    path: String,
    attempt: Option<String>,
}

#[tokio::test]
async fn content_and_exchange_layers_differ_across_redirect_and_retry() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let server_attempts = attempts.clone();
    let server = server::http(move |req| {
        let server_attempts = server_attempts.clone();
        async move {
            match req.uri().path() {
                "/start" => http::Response::builder()
                    .status(http::StatusCode::FOUND)
                    .header(http::header::LOCATION, "/final")
                    .body(Body::from("redirect-body"))
                    .unwrap(),
                "/final" => http::Response::new(Body::from("final-ok")),
                "/retry" => {
                    let n = server_attempts.fetch_add(1, Ordering::Relaxed) + 1;
                    let status = if n == 1 {
                        http::StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        http::StatusCode::OK
                    };
                    let payload = if n == 1 { "busy" } else { "recovered" };
                    http::Response::builder()
                        .status(status)
                        .header("x-attempt", n.to_string())
                        .body(Body::from(payload))
                        .unwrap()
                }
                other => panic!("unexpected path {other}"),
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
                    let tracker = req.extensions().get::<HopTracker>().cloned();
                    if let Some(ref tracker) = tracker {
                        tracker.hops.lock().unwrap().push(path.clone());
                    }
                    let mut res = inner.oneshot(req).await?;
                    let attempt = res
                        .headers()
                        .get("x-attempt")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    res.extensions_mut().insert(LastHop { path, attempt });
                    let total =
                        tracker.map_or_else(|| Arc::new(AtomicU64::new(0)), |t| t.total_bytes);
                    Ok::<_, tower::BoxError>(res.map(|body| CountingBody::new(body, total)))
                }
            })
        },
    );

    let content_calls = Arc::new(AtomicUsize::new(0));
    let content_calls_hook = content_calls.clone();
    let client = Client::builder()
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

    // Redirect: Content runs once while Exchange runs per hop; shared request extension flows
    // across hops; unconsumed 302 body counts 0 bytes; final extensions reflect the final hop.
    let redirect_tracker = HopTracker::default();
    let mut req = client
        .get(format!("http://{}/start", server.addr()))
        .build()
        .unwrap();
    req.extensions_mut().insert(redirect_tracker.clone());
    let res = client.execute(req).await.unwrap();
    let last = res.extensions().get::<LastHop>().unwrap().clone();
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"final-ok");
    assert_eq!(content_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        *redirect_tracker.hops.lock().unwrap(),
        vec!["/start", "/final"]
    );
    assert_eq!(last.path, "/final");
    assert_eq!(content_count.load(), 8);
    assert_eq!(exchange_count.load(), 8);
    assert_eq!(redirect_tracker.total_bytes.load(Ordering::Acquire), 8);

    // Retry: Content runs once while Exchange runs per retry attempt; shared request extension is
    // cloned across retry attempts; final extensions reflect the succeeding attempt.
    let retry_tracker = HopTracker::default();
    let mut req = client
        .get(format!("http://{}/retry", server.addr()))
        .build()
        .unwrap();
    req.extensions_mut().insert(retry_tracker.clone());
    let res = client.execute(req).await.unwrap();
    let last = res.extensions().get::<LastHop>().unwrap().clone();
    let content_count = res
        .extensions()
        .get::<ByteCount<ContentTag>>()
        .unwrap()
        .clone();
    let exchange_count = res
        .extensions()
        .get::<ByteCount<ExchangeTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"recovered");
    assert_eq!(content_calls.load(Ordering::Relaxed), 2);
    assert_eq!(
        *retry_tracker.hops.lock().unwrap(),
        vec!["/retry", "/retry"]
    );
    assert_eq!(last.attempt.as_deref(), Some("2"));
    assert_eq!(content_count.load(), 9);
    assert_eq!(exchange_count.load(), 9);
    assert_eq!(retry_tracker.total_bytes.load(Ordering::Acquire), 9);

    // Truncated plain response read directly inside a Client layer reports a decode error
    // without misclassifying as a request error or double-wrapping wreq::Error.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 256];
        let _ = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\nhalf")
            .await
            .unwrap();
        let _ = socket.shutdown().await;
    });

    let inspect_layer = layer_fn(
        |inner: tower::util::BoxCloneSyncService<
            http::Request<Body>,
            http::Response<Body>,
            tower::BoxError,
        >| {
            service_fn(move |req: http::Request<Body>| {
                let inner = inner.clone();
                async move {
                    let mut res = inner.oneshot(req).await?;
                    let err = res.body_mut().collect().await.unwrap_err();
                    assert!(err.is_decode() && !err.is_request(), "unexpected {err:?}");
                    Err::<http::Response<Body>, tower::BoxError>(err.into())
                }
            })
        },
    );
    let inspect_client = Client::builder()
        .layer(Layer::Exchange(counting_layer::<ExchangeTag>()))
        .layer(Layer::Client(inspect_layer))
        .no_proxy()
        .build()
        .unwrap();
    let err = inspect_client
        .get(format!("http://{addr}/truncated-plain"))
        .send()
        .await
        .unwrap_err();
    assert!(err.is_decode() && !err.is_request(), "unexpected {err:?}");
    assert!(err.source().is_some_and(|src| !src.is::<wreq::Error>()));
}

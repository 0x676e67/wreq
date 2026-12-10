mod support;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use futures_util::future::join_all;
use http_body_util::BodyExt;
use pretty_env_logger::env_logger;
use support::{
    layer::{ByteCount, CountingLayer, DelayLayer, SharedConcurrencyLimitLayer},
    server,
};
use tower::{layer::util::Identity, limit::ConcurrencyLimitLayer, timeout::TimeoutLayer};
use wreq::{Body, Client, Layer};

struct OuterTag;
struct EncodedTag;

#[tokio::test]
async fn non_op_layer() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let url = format!("http://{}", server.addr());

    let client = Client::builder()
        .layer(Layer::Outer(Identity::new()))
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
        .layer(Layer::Outer(Identity::new()))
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
        .layer(Layer::Outer(TimeoutLayer::new(Duration::from_millis(100))))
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
        .layer(Layer::Outer(DelayLayer::new(Duration::from_millis(200))))
        .layer(Layer::Outer(TimeoutLayer::new(Duration::from_millis(100))))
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
        .layer(Layer::Outer(DelayLayer::new(Duration::from_millis(100))))
        .layer(Layer::Outer(TimeoutLayer::new(Duration::from_millis(200))))
        .layer(Layer::Outer(TimeoutLayer::new(Duration::from_millis(300))))
        .layer(Layer::Outer(TimeoutLayer::new(Duration::from_millis(500))))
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
        .layer(Layer::Outer(DelayLayer::new(Duration::from_millis(100))))
        .layer(Layer::Outer(TimeoutLayer::new(Duration::from_millis(50))))
        .layer(Layer::Outer(TimeoutLayer::new(Duration::from_millis(50))))
        .layer(Layer::Outer(TimeoutLayer::new(Duration::from_millis(50))))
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
        .layer(Layer::Outer(tower::util::MapRequestLayer::new(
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
        .layer(Layer::Outer(DelayLayer::new(Duration::from_millis(100))))
        .layer(Layer::Outer(SharedConcurrencyLimitLayer::new(2)))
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
        .layer(Layer::Outer(DelayLayer::new(Duration::from_millis(100))))
        .layer(Layer::Outer(TimeoutLayer::new(Duration::from_millis(200))))
        .layer(Layer::Outer(ConcurrencyLimitLayer::new(1))) //2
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

#[derive(Clone)]
struct ShortCircuitLayer {
    body: &'static str,
}

impl<S> tower::Layer<S> for ShortCircuitLayer {
    type Service = ShortCircuitService;

    fn layer(&self, _inner: S) -> Self::Service {
        ShortCircuitService { body: self.body }
    }
}

#[derive(Clone)]
struct ShortCircuitService {
    body: &'static str,
}

impl tower::Service<http::Request<Body>> for ShortCircuitService {
    type Response = http::Response<Body>;
    type Error = tower::BoxError;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: http::Request<Body>) -> Self::Future {
        std::future::ready(Ok(http::Response::builder()
            .header("x-short-circuit", "1")
            .body(Body::from(self.body))
            .unwrap()))
    }
}

#[tokio::test]
async fn outer_and_encoded_layers_count_plain_bodies_and_preserve_order() {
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
        .layer(Layer::Outer(CountingLayer::<OuterTag>::new()))
        .layer(Layer::Outer(record("outer-1")))
        .layer(Layer::Outer(record("outer-2")))
        .layer(Layer::Encoded(CountingLayer::<EncodedTag>::new()))
        .layer(Layer::Encoded(record("encoded-1")))
        .layer(Layer::Encoded(record("encoded-2")))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}", server.addr());

    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.content_length(), Some(expected_len));
    let outer = res
        .extensions()
        .get::<ByteCount<OuterTag>>()
        .unwrap()
        .clone();
    let encoded = res
        .extensions()
        .get::<ByteCount<EncodedTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), payload.as_slice());
    assert_eq!(outer.load(), expected_len);
    assert_eq!(encoded.load(), expected_len);
    assert_eq!(
        *order.lock().unwrap(),
        vec!["outer-2", "outer-1", "encoded-2", "encoded-1"]
    );

    let mut res = client.get(&url).send().await.unwrap();
    assert_eq!(res.content_length(), Some(expected_len));
    let outer = res
        .extensions()
        .get::<ByteCount<OuterTag>>()
        .unwrap()
        .clone();
    let encoded = res
        .extensions()
        .get::<ByteCount<EncodedTag>>()
        .unwrap()
        .clone();
    let mut collected = Vec::new();
    while let Some(frame) = res.frame().await {
        if let Some(data) = frame.unwrap().data_ref() {
            collected.extend_from_slice(data);
        }
    }
    assert_eq!(collected, payload);
    assert_eq!(outer.load(), expected_len);
    assert_eq!(encoded.load(), expected_len);

    // Encoded-only configuration (no Outer layer) also preserves count and content_length.
    let encoded_only = Client::builder()
        .layer(Layer::Encoded(CountingLayer::<EncodedTag>::new()))
        .no_proxy()
        .build()
        .unwrap();
    let res = encoded_only.get(&url).send().await.unwrap();
    assert_eq!(res.content_length(), Some(expected_len));
    let encoded = res
        .extensions()
        .get::<ByteCount<EncodedTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), payload.as_slice());
    assert_eq!(encoded.load(), expected_len);
}

#[tokio::test]
async fn outer_layer_can_short_circuit_response() {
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
        .layer(Layer::Outer(ShortCircuitLayer { body: "cached" }))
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
        .layer(Layer::Outer(CountingLayer::<OuterTag>::new()))
        .layer(Layer::Encoded(CountingLayer::<EncodedTag>::new()))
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
    let outer = res
        .extensions()
        .get::<ByteCount<OuterTag>>()
        .unwrap()
        .clone();
    let encoded = res
        .extensions()
        .get::<ByteCount<EncodedTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), plaintext.as_slice());
    assert_eq!(encoded.load(), wire_len);
    assert_eq!(outer.load(), plain_len);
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
async fn encoded_layer_counts_gzip_chunked_truncated_corrupt_and_early_drop() {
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
        .layer(Layer::Outer(CountingLayer::<OuterTag>::new()))
        .layer(Layer::Encoded(CountingLayer::<EncodedTag>::new()))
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
    let outer = res
        .extensions()
        .get::<ByteCount<OuterTag>>()
        .unwrap()
        .clone();
    let encoded = res
        .extensions()
        .get::<ByteCount<EncodedTag>>()
        .unwrap()
        .clone();
    assert_eq!(res.bytes().await.unwrap().as_ref(), plaintext.as_slice());
    assert_eq!(encoded.load(), wire_len);
    assert_eq!(outer.load(), plain_len);

    // Range requests still negotiate identity encoding with Layer::Encoded attached.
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

    // Truncated gzip response keeps the encoded byte count read before disconnect.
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
    let encoded = res
        .extensions()
        .get::<ByteCount<EncodedTag>>()
        .unwrap()
        .clone();
    let err = res.bytes().await.unwrap_err();
    assert!(err.is_decode(), "expected decode error, got {err:?}");
    let seen = encoded.load();
    assert!(
        seen > 0 && seen < wire_len,
        "unexpected count {seen} of {wire_len}"
    );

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
    let encoded = res
        .extensions()
        .get::<ByteCount<EncodedTag>>()
        .unwrap()
        .clone();
    let err = res.bytes().await.unwrap_err();
    assert!(err.is_decode(), "expected decode error, got {err:?}");
    assert!(encoded.load() > 0);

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
    let encoded = res
        .extensions()
        .get::<ByteCount<EncodedTag>>()
        .unwrap()
        .clone();
    let first_frame = res.frame().await.expect("expected decoded frame").unwrap();
    assert!(!first_frame.data_ref().unwrap().is_empty());
    let seen = encoded.load();
    assert!(seen > 0);
    drop(res);
    let _ = gate_tx.send(());
    assert!(encoded.load() >= seen);
}

#[cfg(feature = "brotli")]
#[tokio::test]
async fn encoded_layer_counts_compressed_brotli_payload() {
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
async fn encoded_layer_counts_compressed_zstd_payload() {
    let plaintext = b"compressible-wreq-zstd-".repeat(2048);
    let wire = zstd::stream::encode_all(plaintext.as_slice(), 3).unwrap();
    assert_encoded_vs_decoded_count("zstd", plaintext, wire).await;
}

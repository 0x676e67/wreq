mod support;
use std::{io::Write, ops::ControlFlow, sync::mpsc};

use flate2::{Compression, write::GzEncoder};
use support::server;
use tokio::io::AsyncWriteExt;
use tower::util::MapResponseLayer;
use wreq::header;

#[tokio::test]
async fn gzip_response() {
    gzip_case(10_000, 4096).await;
}

#[tokio::test]
async fn gzip_single_byte_chunks() {
    gzip_case(10, 1).await;
}

#[tokio::test]
async fn test_gzip_empty_body() {
    let server = server::http(move |req| async move {
        assert_eq!(req.method(), "HEAD");

        http::Response::builder()
            .header("content-encoding", "gzip")
            .body(Default::default())
            .unwrap()
    });

    let res = wreq::head(format!("http://{}/gzip", server.addr()))
        .send()
        .await
        .unwrap();

    let body = res.text().await.unwrap();

    assert_eq!(body, "");
}

#[tokio::test]
async fn test_accept_header_is_not_changed_if_set() {
    let server = server::http(move |req| async move {
        assert_eq!(req.headers()["accept"], "application/json");
        let offer = &req.headers()[header::ACCEPT_ENCODING];
        assert!(offer.to_str().unwrap().contains("gzip"));
        #[cfg(all(feature = "zstd", feature = "deflate", feature = "brotli"))]
        assert_eq!(offer, "gzip, deflate, br, zstd");
        http::Response::default()
    });

    let res = wreq::get(format!("http://{}/accept", server.addr()))
        .header(
            wreq::header::ACCEPT,
            wreq::header::HeaderValue::from_static("application/json"),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn test_accept_encoding_header_is_not_changed_if_set() {
    let server = server::http(move |req| async move {
        assert_eq!(req.headers()["accept"], "*/*");
        assert_eq!(
            req.headers()[header::ACCEPT_ENCODING],
            "gzip,identity;q=0.5"
        );
        http::Response::default()
    });

    let res = wreq::get(format!("http://{}/accept-encoding", server.addr()))
        .header(wreq::header::ACCEPT, "*/*")
        .header(
            wreq::header::ACCEPT_ENCODING,
            wreq::header::HeaderValue::from_static("gzip,identity;q=0.5"),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn test_range_requests_preserve_encoding_and_partial_bytes() {
    let encoded = || bytes::Bytes::from(gzip_compress(RESPONSE_CONTENT.as_bytes()));
    let server = server::http(move |req| async move {
        let encoded = encoded();
        assert_eq!(req.headers()[header::RANGE], "bytes=0-3");
        let response = http::Response::builder().header(header::CONTENT_ENCODING, "gzip");
        let codings = header_values(req.headers(), header::ACCEPT_ENCODING);
        let (response, encoded) = match req.uri().path() {
            "/identity" => {
                assert_eq!(codings, ["identity"]);
                (response, encoded)
            }
            "/partial" => {
                assert_eq!(codings, ["gzip", "x-gzip;q=0.5"]);
                // x-gzip is an alias for gzip, so both codings can use the same fixture.
                (
                    response.header(header::CONTENT_ENCODING, "x-gzip"),
                    gzip_compress(&encoded).into(),
                )
            }
            "/full" => {
                assert_eq!(codings, ["gzip"]);
                return response
                    .header(header::CONTENT_LENGTH, encoded.len())
                    .body(encoded.into())
                    .unwrap();
            }
            path => panic!("unexpected path: {path}"),
        };
        response
            .status(http::StatusCode::PARTIAL_CONTENT)
            .header(
                header::CONTENT_RANGE,
                format!("bytes 0-3/{}", encoded.len()),
            )
            .header(header::CONTENT_LENGTH, "4")
            .body(encoded.slice(..4).into())
            .unwrap()
    });

    let client = wreq::Client::new();
    let range = |path| {
        client
            .get(format!("http://{}/{path}", server.addr()))
            .header(header::RANGE, "bytes=0-3")
    };
    let encoded = encoded();
    for (request, expected_codings, representation) in [
        (range("identity"), &["gzip"][..], encoded.clone()),
        (
            range("partial")
                .header(header::ACCEPT_ENCODING, "gzip")
                .header(header::ACCEPT_ENCODING, "x-gzip;q=0.5"),
            &["gzip", "x-gzip"][..],
            gzip_compress(&encoded).into(),
        ),
    ] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), http::StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            header_values(response.headers(), header::CONTENT_ENCODING),
            expected_codings
        );
        assert_eq!(
            response.headers()[header::CONTENT_RANGE],
            format!("bytes 0-3/{}", representation.len())
        );
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "4");
        assert_eq!(response.bytes().await.unwrap(), representation.slice(..4));
    }

    let response = range("full")
        .header(header::ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
    assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        RESPONSE_CONTENT.as_bytes()
    );
}

fn header_values(
    headers: &header::HeaderMap,
    name: header::HeaderName,
) -> Vec<&header::HeaderValue> {
    headers.get_all(name).iter().collect()
}

#[tokio::test]
async fn test_range_negotiation_after_redirect_callbacks() {
    let encoded = gzip_compress(RESPONSE_CONTENT.as_bytes());
    for request_gzip in [true, false] {
        let server = server::http(move |req| async move {
            let encodings = header_values(req.headers(), header::ACCEPT_ENCODING);
            let location = match req.uri().path() {
                "/manual" => {
                    assert_eq!(req.headers()[header::RANGE], "bytes=0-3");
                    assert_eq!(encodings, ["gzip;q=0.5"]);
                    "/range"
                }
                "/range" => {
                    assert_eq!(req.headers()[header::RANGE], "bytes=0-3");
                    assert_eq!(encodings, request_gzip.then_some("identity").as_slice());
                    "/regular"
                }
                "/regular" => {
                    assert!(!req.headers().contains_key(header::RANGE));
                    assert_eq!(encodings, request_gzip.then_some("gzip").as_slice());

                    let encoded = gzip_compress(RESPONSE_CONTENT.as_bytes());
                    return http::Response::builder()
                        .header(header::CONTENT_ENCODING, "gzip")
                        .header(header::CONTENT_LENGTH, encoded.len())
                        .body(encoded.into())
                        .unwrap();
                }
                path => panic!("unexpected path: {path}"),
            };
            http::Response::builder()
                .status(http::StatusCode::FOUND)
                .header(header::LOCATION, location)
                .body(Default::default())
                .unwrap()
        });

        let policy = wreq::redirect::Policy::default().on_request(|mut request| {
            match request.uri().path() {
                "/manual" => {
                    assert!(!request.headers().contains_key(header::ACCEPT_ENCODING));
                    request.headers_mut().insert(
                        header::ACCEPT_ENCODING,
                        header::HeaderValue::from_static("gzip;q=0.5"),
                    );
                }
                "/range" => {
                    if request.headers().contains_key(header::RANGE) {
                        assert_eq!(request.headers()[header::ACCEPT_ENCODING], "gzip;q=0.5");
                    } else {
                        assert!(!request.headers().contains_key(header::ACCEPT_ENCODING));
                    }
                    request.extensions_mut().clear();
                    request.headers_mut().remove(header::ACCEPT_ENCODING);
                }
                "/regular" => {
                    assert!(!request.headers().contains_key(header::ACCEPT_ENCODING));
                    request.headers_mut().remove(header::RANGE);
                    return;
                }
                path => panic!("unexpected path: {path}"),
            }
            request
                .headers_mut()
                .insert(header::RANGE, header::HeaderValue::from_static("bytes=0-3"));
        });
        let (headers_tx, headers_rx) = mpsc::channel();
        let raw_headers_tx = headers_tx.clone();
        let policy = policy.on_response(move |request, response| {
            if request.uri().path() == "/regular" {
                raw_headers_tx.send(response.headers().clone()).unwrap();
            }
            ControlFlow::Continue(())
        });
        let client = wreq::Client::builder()
            .redirect(policy)
            .gzip(!request_gzip)
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .layer(MapResponseLayer::new(move |response: http::Response<_>| {
                headers_tx.send(response.headers().clone()).unwrap();
                response
            }))
            .build()
            .unwrap();
        for path in ["range", "manual"] {
            let request = client
                .get(format!("http://{}/{path}", server.addr()))
                .gzip(request_gzip);
            #[cfg(feature = "brotli")]
            let request = request.brotli(false);
            #[cfg(feature = "zstd")]
            let request = request.zstd(false);
            #[cfg(feature = "deflate")]
            let request = request.deflate(false);

            let response = request.send().await.unwrap();
            assert_eq!(response.uri().path(), "/regular");
            let raw_headers = headers_rx.try_recv().unwrap();
            assert_eq!(raw_headers[header::CONTENT_ENCODING], "gzip");
            assert_eq!(
                raw_headers[header::CONTENT_LENGTH],
                encoded.len().to_string()
            );
            let middleware_headers = headers_rx.try_recv().unwrap();
            assert_eq!(&middleware_headers, response.headers());
            if request_gzip {
                assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
                assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
                assert_eq!(response.text().await.unwrap(), RESPONSE_CONTENT);
            } else {
                assert_eq!(response.headers(), &raw_headers);
                assert_eq!(response.bytes().await.unwrap(), encoded);
            }
        }
    }
}

#[tokio::test]
async fn concurrent_requests_keep_their_gzip_settings_on_retry() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use tokio::sync::Barrier;

    let first_attempt = Arc::new(AtomicBool::new(true));
    let both_started = Arc::new(Barrier::new(2));
    let server = server::http(move |req| {
        let decode = req.uri().path() == "/decoded";
        let retry = decode && first_attempt.swap(false, Ordering::Relaxed);
        let both_started = both_started.clone();
        async move {
            if retry || !decode {
                both_started.wait().await;
            }
            let offers_gzip = req
                .headers()
                .get(header::ACCEPT_ENCODING)
                .is_some_and(|value| value.to_str().unwrap().split(", ").any(|s| s == "gzip"));
            assert_eq!(offers_gzip, decode);
            if retry {
                return http::Response::builder()
                    .status(http::StatusCode::SERVICE_UNAVAILABLE)
                    .body(Default::default())
                    .unwrap();
            }
            http::Response::builder()
                .header(header::CONTENT_ENCODING, "gzip")
                .body(gzip_compress(RESPONSE_CONTENT.as_bytes()).into())
                .unwrap()
        }
    });

    let host = server.addr().ip().to_string();
    let policy = wreq::retry::Policy::for_host(host).classify_fn(|pair| {
        if pair.status() == Some(http::StatusCode::SERVICE_UNAVAILABLE) {
            pair.retryable()
        } else {
            pair.success()
        }
    });
    let client = wreq::Client::builder()
        .no_gzip()
        .retry(policy)
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let url = format!("http://{}", server.addr());
    let (decoded, raw) = tokio::try_join!(
        client.get(format!("{url}/decoded")).gzip(true).send(),
        client.get(format!("{url}/raw")).send(),
    )
    .unwrap();
    assert_eq!(decoded.status(), http::StatusCode::OK);
    assert_eq!(decoded.text().await.unwrap(), RESPONSE_CONTENT);
    assert_eq!(
        raw.bytes().await.unwrap(),
        gzip_compress(RESPONSE_CONTENT.as_bytes())
    );
}

#[tokio::test]
async fn copying_callback_extensions_preserves_the_new_requests_encoding() {
    let server = server::http(|req| async move {
        let offered = req
            .headers()
            .get(header::ACCEPT_ENCODING)
            .map_or("", |value| value.to_str().unwrap());
        http::Response::new(offered.to_owned().into())
    });
    let (tx, rx) = mpsc::channel();
    let client = wreq::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .build()
        .unwrap();
    let url = format!("http://{}", server.addr());
    let capture = wreq::redirect::Policy::none().on_response(move |request, _| {
        tx.send(request.extensions().clone()).unwrap();
        ControlFlow::Continue(())
    });
    let offered = client
        .get(&url)
        .gzip(true)
        .redirect(capture)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(offered.split(", ").any(|name| name == "gzip"));

    let snapshot = rx.try_recv().unwrap();
    let mut copied = client.get(&url).build().unwrap();
    *copied.extensions_mut() = snapshot.clone();
    let replace = wreq::redirect::Policy::none().on_request(move |mut request| {
        *request.extensions_mut() = snapshot.clone();
    });
    let (from_callback, from_builder) = tokio::try_join!(
        client.get(&url).redirect(replace).send(),
        client.execute(copied)
    )
    .unwrap();
    assert_eq!(from_callback.text().await.unwrap(), "");
    assert_eq!(from_builder.text().await.unwrap(), "");
}

async fn gzip_case(response_size: usize, chunk_size: usize) {
    use futures_util::stream::StreamExt;

    let content: String = (0..response_size).fold(String::new(), |mut acc, i| {
        acc.push_str(&format!("test {i}"));
        acc
    });
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content.as_bytes()).unwrap();
    let gzipped_content = encoder.finish().unwrap();

    let mut response = format!(
        "\
         HTTP/1.1 200 OK\r\n\
         Server: test-accept\r\n\
         Content-Encoding: gzip\r\n\
         Content-Length: {}\r\n\
         \r\n",
        gzipped_content.len()
    )
    .into_bytes();
    response.extend(&gzipped_content);

    let server = server::http(move |req| {
        assert!(
            req.headers()["accept-encoding"]
                .to_str()
                .unwrap()
                .contains("gzip")
        );

        let gzipped = gzipped_content.clone();
        async move {
            let len = gzipped.len();
            let stream =
                futures_util::stream::unfold((gzipped, 0), move |(gzipped, pos)| async move {
                    let chunk = gzipped.chunks(chunk_size).nth(pos)?.to_vec();

                    Some((chunk, (gzipped, pos + 1)))
                });

            let body = wreq::Body::wrap_stream(stream.map(Ok::<_, std::convert::Infallible>));

            http::Response::builder()
                .header("content-encoding", "gzip")
                .header("content-length", len)
                .body(body)
                .unwrap()
        }
    });

    let res = wreq::get(format!("http://{}/gzip", server.addr()))
        .send()
        .await
        .expect("response");

    let body = res.text().await.expect("text");
    assert_eq!(body, content);
}

const COMPRESSED_RESPONSE_HEADERS: &[u8] = b"HTTP/1.1 200 OK\x0d\x0a\
            Content-Type: text/plain\x0d\x0a\
            Connection: keep-alive\x0d\x0a\
            Content-Encoding: gzip\x0d\x0a";

const RESPONSE_CONTENT: &str = "some message here";

fn gzip_compress(input: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(input).unwrap();
    encoder.finish().unwrap()
}

#[tokio::test]
async fn test_non_chunked_non_fragmented_response() {
    let server = server::low_level_with_response(|_raw_request, client_socket| {
        Box::new(async move {
            let gzipped_content = gzip_compress(RESPONSE_CONTENT.as_bytes());
            let content_length_header =
                format!("Content-Length: {}\r\n\r\n", gzipped_content.len()).into_bytes();
            let response = [
                COMPRESSED_RESPONSE_HEADERS,
                &content_length_header,
                &gzipped_content,
            ]
            .concat();

            client_socket
                .write_all(response.as_slice())
                .await
                .expect("response write_all failed");
            client_socket.flush().await.expect("response flush failed");
        })
    });

    let res = wreq::get(format!("http://{}/", server.addr()))
        .send()
        .await
        .expect("response");

    assert_eq!(res.text().await.expect("text"), RESPONSE_CONTENT);
}

#[tokio::test]
async fn test_chunked_fragmented_response_1() {
    const DELAY_BETWEEN_RESPONSE_PARTS: tokio::time::Duration =
        tokio::time::Duration::from_millis(1000);
    const DELAY_MARGIN: tokio::time::Duration = tokio::time::Duration::from_millis(50);

    let server = server::low_level_with_response(|_raw_request, client_socket| {
        Box::new(async move {
            let gzipped_content = gzip_compress(RESPONSE_CONTENT.as_bytes());
            let response_first_part = [
                COMPRESSED_RESPONSE_HEADERS,
                format!(
                    "Transfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                    gzipped_content.len()
                )
                .as_bytes(),
                &gzipped_content,
            ]
            .concat();
            let response_second_part = b"\r\n0\r\n\r\n";

            client_socket
                .write_all(response_first_part.as_slice())
                .await
                .expect("response_first_part write_all failed");
            client_socket
                .flush()
                .await
                .expect("response_first_part flush failed");

            tokio::time::sleep(DELAY_BETWEEN_RESPONSE_PARTS).await;

            client_socket
                .write_all(response_second_part)
                .await
                .expect("response_second_part write_all failed");
            client_socket
                .flush()
                .await
                .expect("response_second_part flush failed");
        })
    });

    let start = tokio::time::Instant::now();
    let res = wreq::get(format!("http://{}/", server.addr()))
        .send()
        .await
        .expect("response");

    assert_eq!(res.text().await.expect("text"), RESPONSE_CONTENT);
    assert!(start.elapsed() >= DELAY_BETWEEN_RESPONSE_PARTS - DELAY_MARGIN);
}

#[tokio::test]
async fn test_chunked_fragmented_response_2() {
    const DELAY_BETWEEN_RESPONSE_PARTS: tokio::time::Duration =
        tokio::time::Duration::from_millis(1000);
    const DELAY_MARGIN: tokio::time::Duration = tokio::time::Duration::from_millis(50);

    let server = server::low_level_with_response(|_raw_request, client_socket| {
        Box::new(async move {
            let gzipped_content = gzip_compress(RESPONSE_CONTENT.as_bytes());
            let response_first_part = [
                COMPRESSED_RESPONSE_HEADERS,
                format!(
                    "Transfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                    gzipped_content.len()
                )
                .as_bytes(),
                &gzipped_content,
                b"\r\n",
            ]
            .concat();
            let response_second_part = b"0\r\n\r\n";

            client_socket
                .write_all(response_first_part.as_slice())
                .await
                .expect("response_first_part write_all failed");
            client_socket
                .flush()
                .await
                .expect("response_first_part flush failed");

            tokio::time::sleep(DELAY_BETWEEN_RESPONSE_PARTS).await;

            client_socket
                .write_all(response_second_part)
                .await
                .expect("response_second_part write_all failed");
            client_socket
                .flush()
                .await
                .expect("response_second_part flush failed");
        })
    });

    let start = tokio::time::Instant::now();
    let res = wreq::get(format!("http://{}/", server.addr()))
        .send()
        .await
        .expect("response");

    assert_eq!(res.text().await.expect("text"), RESPONSE_CONTENT);
    assert!(start.elapsed() >= DELAY_BETWEEN_RESPONSE_PARTS - DELAY_MARGIN);
}

#[tokio::test]
async fn test_chunked_fragmented_response_with_extra_bytes() {
    const DELAY_BETWEEN_RESPONSE_PARTS: tokio::time::Duration =
        tokio::time::Duration::from_millis(1000);
    const DELAY_MARGIN: tokio::time::Duration = tokio::time::Duration::from_millis(50);

    let server = server::low_level_with_response(|_raw_request, client_socket| {
        Box::new(async move {
            let gzipped_content = gzip_compress(RESPONSE_CONTENT.as_bytes());
            let response_first_part = [
                COMPRESSED_RESPONSE_HEADERS,
                format!(
                    "Transfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                    gzipped_content.len()
                )
                .as_bytes(),
                &gzipped_content,
            ]
            .concat();
            let response_second_part = b"\r\n2ab\r\n0\r\n\r\n";

            client_socket
                .write_all(response_first_part.as_slice())
                .await
                .expect("response_first_part write_all failed");
            client_socket
                .flush()
                .await
                .expect("response_first_part flush failed");

            tokio::time::sleep(DELAY_BETWEEN_RESPONSE_PARTS).await;

            client_socket
                .write_all(response_second_part)
                .await
                .expect("response_second_part write_all failed");
            client_socket
                .flush()
                .await
                .expect("response_second_part flush failed");
        })
    });

    let start = tokio::time::Instant::now();
    let res = wreq::get(format!("http://{}/", server.addr()))
        .send()
        .await
        .expect("response");

    let err = res.text().await.expect_err("there must be an error");
    assert!(err.is_decode());
    assert!(start.elapsed() >= DELAY_BETWEEN_RESPONSE_PARTS - DELAY_MARGIN);
}

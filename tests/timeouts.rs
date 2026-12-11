#![cfg(feature = "tokio-rt")]

mod support;
use std::{net::Ipv4Addr, time::Duration};

use pretty_env_logger::env_logger;
use support::{
    layer::{DelayLayer, counting_client},
    server,
};
use wreq::{Client, Layer};

#[tokio::test]
async fn client_timeout() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| {
        async {
            // delay returning the response
            tokio::time::sleep(Duration::from_millis(300)).await;
            http::Response::default()
        }
    });

    let url = format!("http://{}/slow", server.addr());
    for builder in [Client::builder_tokio().no_proxy(), counting_client()] {
        let client = builder.timeout(Duration::from_millis(100)).build().unwrap();
        let err = client.get(&url).send().await.unwrap_err();

        assert!(err.is_request() && err.is_timeout(), "{err:?}");
        assert_eq!(err.uri().unwrap(), url.as_str());
    }
}

#[tokio::test]
async fn request_timeout() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| {
        async {
            // delay returning the response
            tokio::time::sleep(Duration::from_millis(300)).await;
            http::Response::default()
        }
    });

    let client = Client::builder_tokio().no_proxy().build().unwrap();

    let url = format!("http://{}/slow", server.addr());

    let err = client
        .get(&url)
        .timeout(Duration::from_millis(100))
        .send()
        .await
        .unwrap_err();

    assert!(err.is_timeout() && !err.is_connect());
    assert_eq!(err.uri().map(|u| u.to_string()), Some(url));
}

#[tokio::test]
async fn connect_timeout() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });

    let client = Client::builder_tokio()
        .connector_layer(DelayLayer::new(Duration::from_secs(60)))
        .connect_timeout(Duration::from_millis(100))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}", server.addr());

    let err = client
        .get(&url)
        .timeout(Duration::from_millis(1000))
        .send()
        .await
        .unwrap_err();

    assert!(err.is_timeout());
}

/// A server that withholds unidirectional stream credit, which the client's HTTP/3 control and
/// QPACK streams need
/// ([RFC 9114 Section 6.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2)), does not
/// stall connection setup: the request is sent, and its timeout bounds the missing response.
#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_setup_does_not_wait_for_stream_credit() {
    use support::h3;

    let mut transport = quic::TransportConfig::default();
    transport.max_concurrent_uni_streams(0u32.into());
    let endpoint = h3::endpoint(&h3::Certificate::new("127.0.0.1"), Some(transport));
    let addr = endpoint.local_addr().unwrap();
    // Takes the request stream and never answers.
    let server = tokio::spawn(async move {
        let connection = endpoint.accept().await.unwrap().await.unwrap();
        let request = connection.accept_bi().await.unwrap();
        (connection, request)
    });

    // A stalled setup would end with the shorter connect timeout instead.
    let client = Client::builder_tokio()
        .no_proxy()
        .http3_only()
        .tls_verify(false)
        .connect_timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    let err = tokio::time::timeout(
        Duration::from_secs(10),
        client
            .get(format!("https://{addr}/"))
            .timeout(Duration::from_secs(1))
            .send(),
    )
    .await
    .expect("the request timeout must end the request")
    .unwrap_err();
    assert!(err.is_timeout() && !err.is_connect(), "{err:?}");
    // The request reached the server.
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn connect_tries_the_next_resolved_address() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });
    let unavailable = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let unavailable_addr = unavailable.local_addr().unwrap();
    drop(unavailable);
    let client = Client::builder_tokio()
        .resolve_to_addrs("many_addrs", [unavailable_addr, server.addr()])
        .connect_timeout(Duration::from_millis(100))
        .no_proxy()
        .build()
        .unwrap();

    let _ = client
        .get("http://many_addrs/eventual")
        .timeout(Duration::from_millis(1000))
        .send()
        .await
        .unwrap();
}

#[cfg(feature = "stream")]
#[tokio::test]
async fn response_timeout() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| {
        async {
            // immediate response, but delayed body
            let body = wreq::Body::wrap_stream(futures_util::stream::once(async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok::<_, std::convert::Infallible>("Hello")
            }));

            http::Response::new(body)
        }
    });

    let client = Client::builder_tokio()
        .timeout(Duration::from_millis(500))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}/slow", server.addr());
    let res = client.get(&url).send().await.expect("Failed to get");
    let err = res.text().await.unwrap_err();

    assert!(err.is_body() && err.is_timeout());
}

#[cfg(feature = "stream")]
#[tokio::test]
async fn total_timeout_includes_response_head_and_body() {
    let _ = env_logger::try_init();

    // Each delay is shorter than the timeout, but together they exceed it.
    let server = server::http(move |_req| async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let body = wreq::Body::wrap_stream(futures_util::stream::once(async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok::<_, std::convert::Infallible>("Hello")
        }));
        http::Response::new(body)
    });

    let client = Client::builder_tokio()
        .timeout(Duration::from_millis(220))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}/slow", server.addr());
    let res = client.get(&url).send().await.expect("Failed to get");
    let err = res.text().await.unwrap_err();

    assert!(err.is_body() && err.is_timeout());
}

#[tokio::test]
async fn read_timeout_applies_to_headers() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| {
        async {
            // delay returning the response
            tokio::time::sleep(Duration::from_millis(300)).await;
            http::Response::default()
        }
    });

    let client = Client::builder_tokio()
        .read_timeout(Duration::from_millis(100))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}/slow", server.addr());

    let err = client.get(&url).send().await.unwrap_err();

    assert!(err.is_timeout());
    assert_eq!(err.uri().map(|u| u.to_string()), Some(url));
}

#[cfg(feature = "stream")]
#[tokio::test]
async fn read_timeout_applies_to_body() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| {
        async {
            // immediate response, but delayed body
            let body = wreq::Body::wrap_stream(futures_util::stream::once(async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok::<_, std::convert::Infallible>("Hello")
            }));

            http::Response::new(body)
        }
    });

    let client = Client::builder_tokio()
        .read_timeout(Duration::from_millis(100))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}/slow", server.addr());
    let res = client.get(&url).send().await.expect("Failed to get");
    let err = res.text().await.unwrap_err();

    assert!(err.is_body() && err.is_timeout());
}

#[cfg(feature = "stream")]
#[tokio::test]
async fn read_timeout_allows_slow_reads_and_caller_pauses() {
    use futures_util::StreamExt;

    let _ = env_logger::try_init();

    let server = server::http(move |_req| {
        async {
            // immediate response, but body that has slow chunks
            let slow = futures_util::stream::unfold(0, |state| async move {
                if state < 3 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Some((
                        Ok::<_, std::convert::Infallible>(state.to_string()),
                        state + 1,
                    ))
                } else {
                    None
                }
            });
            let body = wreq::Body::wrap_stream(slow);

            http::Response::new(body)
        }
    });

    let client = Client::builder_tokio()
        .read_timeout(Duration::from_millis(200))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}/slow", server.addr());
    let res = client.get(&url).send().await.expect("Failed to get");
    let mut stream = res.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk.expect("body chunk"));
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(body, b"012");
}

#[tokio::test]
async fn response_body_timeout_forwards_size_hint() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::new(b"hello".to_vec().into()) });

    let client = Client::builder_tokio().no_proxy().build().unwrap();

    let url = format!("http://{}/slow", server.addr());

    let res = client
        .get(&url)
        .timeout(Duration::from_secs(1))
        .send()
        .await
        .expect("response");

    assert_eq!(res.content_length(), Some(5));
}

#[tokio::test]
async fn read_timeout_applies_to_layer_response_bodies() {
    use futures_util::StreamExt;
    use http_body_util::{BodyStream, StreamBody};
    use tower::util::MapResponseLayer;

    let _ = env_logger::try_init();

    let server = server::http(|_| async { http::Response::new("Hello".into()) });
    let url = format!("http://{}/slow", server.addr());
    let delay = MapResponseLayer::new(|res: http::Response<wreq::Body>| {
        res.map(|body| {
            StreamBody::new(BodyStream::new(body).then(|frame| async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                frame
            }))
        })
    });
    for (stage, layer) in [
        ("client", Layer::Client(delay.clone())),
        ("content", Layer::Content(delay.clone())),
        ("exchange", Layer::Exchange(delay)),
    ] {
        let client = counting_client()
            .layer(layer)
            .read_timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let res = client.get(&url).send().await.unwrap();
        let err = res.text().await.unwrap_err();
        assert!(
            err.is_body() && err.is_timeout(),
            "{stage}: expected body timeout, got {err:?}"
        );
    }
}

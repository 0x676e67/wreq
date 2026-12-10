mod support;
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use pretty_env_logger::env_logger;
use support::{
    layer::{CountingLayer, DelayBodyLayer, DelayLayer},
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

    let client = Client::builder()
        .timeout(Duration::from_millis(100))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}/slow", server.addr());
    let err = client.get(&url).send().await.unwrap_err();

    assert!(err.is_timeout());
    assert_eq!(err.uri().map(|u| u.to_string()), Some(url));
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

    let client = Client::builder().no_proxy().build().unwrap();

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

    let client = Client::builder()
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

#[tokio::test]
async fn connect_many_timeout_succeeds() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::default() });
    let unavailable = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let unavailable_addr = unavailable.local_addr().unwrap();
    drop(unavailable);
    let port = server.addr().port();

    let client = Client::builder()
        .resolve_to_addrs("many_addrs", [unavailable_addr, server.addr()])
        .connect_timeout(Duration::from_millis(100))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://many_addrs:{port}/eventual");

    let _ = client
        .get(url)
        .timeout(Duration::from_millis(1000))
        .send()
        .await
        .unwrap();
}

#[tokio::test]
async fn connect_many_timeout() {
    let _ = env_logger::try_init();

    let client = Client::builder()
        .resolve_to_addrs(
            "many_addrs",
            [
                SocketAddr::from((Ipv4Addr::LOCALHOST, 81)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 82)),
            ],
        )
        .connector_layer(DelayLayer::new(Duration::from_secs(60)))
        .connect_timeout(Duration::from_millis(100))
        .no_proxy()
        .build()
        .unwrap();

    let url = "http://many_addrs:81/slow".to_string();

    let err = client
        .get(url)
        .timeout(Duration::from_millis(1000))
        .send()
        .await
        .unwrap_err();

    assert!(err.is_connect() && err.is_timeout());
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

    let client = Client::builder()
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

    let client = Client::builder()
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

    let client = Client::builder()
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

    let client = Client::builder()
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
async fn read_timeout_allows_slow_response_body() {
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

    let client = Client::builder()
        .read_timeout(Duration::from_millis(200))
        //.timeout(Duration::from_millis(200))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}/slow", server.addr());
    let res = client.get(&url).send().await.expect("Failed to get");
    let body = res.text().await.expect("body text");

    assert_eq!(body, "012");
}

#[cfg(feature = "stream")]
#[tokio::test]
async fn read_timeout_ignores_time_between_reads() {
    use futures_util::StreamExt;

    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::new("Hello".into()) });

    let client = Client::builder()
        .read_timeout(Duration::from_millis(100))
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}/pause", server.addr());
    let res = client.get(&url).send().await.expect("Failed to get");
    let mut stream = res.bytes_stream();
    assert_eq!(stream.next().await.unwrap().unwrap(), "Hello");

    tokio::time::sleep(Duration::from_millis(300)).await;
    let next = stream.next().await.transpose().expect("read after pause");
    assert!(next.is_none());
}

#[tokio::test]
async fn response_body_timeout_forwards_size_hint() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::new(b"hello".to_vec().into()) });

    let client = Client::builder().no_proxy().build().unwrap();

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
async fn timeout_classification_preserved_with_body_wrapping_layers() {
    struct ClientTag;
    struct ContentTag;
    struct ExchangeTag;

    let _ = env_logger::try_init();

    // Body read timeout triggered via DelayBodyLayer at Client, Content, and Exchange stages.
    let server = server::http(move |_req| async { http::Response::new(b"Hello".to_vec().into()) });
    let url = format!("http://{}/slow", server.addr());

    for stage in ["client", "content", "exchange"] {
        let mut builder = Client::builder()
            .layer(Layer::Client(CountingLayer::<ClientTag>::new()))
            .layer(Layer::Content(CountingLayer::<ContentTag>::new()))
            .layer(Layer::Exchange(CountingLayer::<ExchangeTag>::new()))
            .read_timeout(Duration::from_millis(100))
            .no_proxy();
        let delay = DelayBodyLayer::new(Duration::from_millis(300));
        builder = match stage {
            "client" => builder.layer(Layer::Client(delay)),
            "content" => builder.layer(Layer::Content(delay)),
            _ => builder.layer(Layer::Exchange(delay)),
        };
        let res = builder.build().unwrap().get(&url).send().await.unwrap();
        let err = res.text().await.unwrap_err();
        assert!(
            err.is_body() && err.is_timeout(),
            "{stage}: expected body timeout, got {err:?}"
        );
    }

    // Request header timeout with body-wrapping layers mounted at all stages.
    let slow_head = server::http(move |_req| async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        http::Response::default()
    });
    let client = Client::builder()
        .layer(Layer::Client(CountingLayer::<ClientTag>::new()))
        .layer(Layer::Content(CountingLayer::<ContentTag>::new()))
        .layer(Layer::Exchange(CountingLayer::<ExchangeTag>::new()))
        .timeout(Duration::from_millis(100))
        .no_proxy()
        .build()
        .unwrap();
    let err = client
        .get(format!("http://{}", slow_head.addr()))
        .send()
        .await
        .unwrap_err();
    assert!(err.is_timeout(), "expected request timeout, got {err:?}");
}

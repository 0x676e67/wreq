mod support;
#[cfg(feature = "http2")]
#[path = "support/tls_cert.rs"]
mod tls_cert;

#[cfg(feature = "json")]
use std::collections::HashMap;

use bytes::Bytes;
use http::{
    HeaderMap, HeaderValue, StatusCode, Version,
    header::{
        self, ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, REFERER,
        TRANSFER_ENCODING, USER_AGENT,
    },
};
use http_body_util::{BodyExt, Full};
use pretty_env_logger::env_logger;
use support::server;
use tokio::io::AsyncWriteExt;
use wreq::{Client, Emulation, header::OrigHeaderMap, http1::Http1Options, tls::TlsInfo};

#[tokio::test]
async fn auto_headers() {
    let server = server::http(move |req| async move {
        assert_eq!(req.method(), "GET");

        assert_eq!(req.headers()["accept"], "*/*");
        assert_eq!(req.headers().get("user-agent"), None);
        if cfg!(feature = "gzip") {
            assert!(
                req.headers()["accept-encoding"]
                    .to_str()
                    .unwrap()
                    .contains("gzip")
            );
        }
        if cfg!(feature = "brotli") {
            assert!(
                req.headers()["accept-encoding"]
                    .to_str()
                    .unwrap()
                    .contains("br")
            );
        }
        if cfg!(feature = "zstd") {
            assert!(
                req.headers()["accept-encoding"]
                    .to_str()
                    .unwrap()
                    .contains("zstd")
            );
        }
        if cfg!(feature = "deflate") {
            assert!(
                req.headers()["accept-encoding"]
                    .to_str()
                    .unwrap()
                    .contains("deflate")
            );
        }

        http::Response::default()
    });

    let url = format!("http://{}/1", server.addr());
    let res = Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(&url)
        .header(wreq::header::ACCEPT, "*/*")
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);
    assert_eq!(res.remote_addr(), Some(server.addr()));
}

#[tokio::test]
async fn test_headers_order_with_client() {
    use http::HeaderValue;
    use wreq::{
        Client,
        header::{ACCEPT, CONTENT_TYPE, USER_AGENT},
    };

    let server = server::http(move |req| async move {
        assert_eq!(req.method(), "POST");

        let expected_headers = [
            ("cookie", "cookie1=cookie1-value"),
            ("cookie", "cookie2=cookie2-value"),
            ("user-agent", "my-test-client"),
            ("accept", "*/*"),
            ("content-type", "application/json"),
            ("authorization", "Bearer test-token"),
            ("referer", "https://example.com"),
            ("cache-control", "no-cache"),
        ];

        for (i, (expected_key, expected_value)) in expected_headers.iter().enumerate() {
            let (key, value) = req.headers().iter().nth(i).unwrap();
            assert_eq!(key.as_str(), *expected_key);
            assert_eq!(value.as_bytes(), expected_value.as_bytes());
        }

        let full: Vec<u8> = req
            .into_body()
            .collect()
            .await
            .expect("must succeed")
            .to_bytes()
            .to_vec();

        assert_eq!(full, br#"{"message":"hello"}"#);

        http::Response::default()
    });

    let url = format!("http://{}/test", server.addr());

    let client = Client::builder()
        .no_proxy()
        .default_headers({
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static("*/*"));
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            headers.insert(USER_AGENT, HeaderValue::from_static("my-test-client"));
            headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer test-token"));
            headers.insert(REFERER, HeaderValue::from_static("https://example.com"));
            headers.append("cookie", HeaderValue::from_static("cookie1=cookie1-value"));
            headers.append("cookie", HeaderValue::from_static("cookie2=cookie2-value"));
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            headers
        })
        .orig_headers({
            let mut orig_headers = OrigHeaderMap::new();
            orig_headers.insert("cookie");
            orig_headers.insert("user-agent");
            orig_headers.insert("accept");
            orig_headers.insert("content-type");
            orig_headers.insert("authorization");
            orig_headers.insert("referer");
            orig_headers.insert("cache-control");
            orig_headers
        })
        .build()
        .unwrap();

    let res = client
        .post(&url)
        .body(r#"{"message":"hello"}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn test_headers_order_with_request() {
    use http::HeaderValue;
    use wreq::{
        Client,
        header::{ACCEPT, CONTENT_TYPE, USER_AGENT},
    };

    let server = server::http(move |req| async move {
        assert_eq!(req.method(), "POST");

        let expected_headers = [
            ("user-agent", "my-test-client"),
            ("accept", "*/*"),
            ("content-type", "application/json"),
            ("authorization", "Bearer test-token"),
            ("referer", "https://example.com"),
            ("cookie", "cookie1=cookie1"),
            ("cookie", "cookie2=cookie2"),
            ("cache-control", "no-cache"),
        ];

        for (i, (expected_key, expected_value)) in expected_headers.iter().enumerate() {
            let (key, value) = req.headers().iter().nth(i).unwrap();
            assert_eq!(key.as_str(), *expected_key);
            assert_eq!(value.as_bytes(), expected_value.as_bytes());
        }

        let full: Vec<u8> = req
            .into_body()
            .collect()
            .await
            .expect("must succeed")
            .to_bytes()
            .to_vec();

        assert_eq!(full, br#"{"message":"hello"}"#);

        http::Response::default()
    });

    let url = format!("http://{}/test", server.addr());

    let client = Client::builder().no_proxy().build().unwrap();

    let res = client
        .post(&url)
        .headers({
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static("*/*"));
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            headers.insert(USER_AGENT, HeaderValue::from_static("my-test-client"));
            headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer test-token"));
            headers.insert(REFERER, HeaderValue::from_static("https://example.com"));
            headers.append("cookie", HeaderValue::from_static("cookie1=cookie1"));
            headers.append("cookie", HeaderValue::from_static("cookie2=cookie2"));
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            headers
        })
        .orig_headers({
            let mut orig_headers = OrigHeaderMap::new();
            orig_headers.insert("user-agent");
            orig_headers.insert("accept");
            orig_headers.insert("content-type");
            orig_headers.insert("authorization");
            orig_headers.insert("referer");
            orig_headers.insert("cookie");
            orig_headers.insert("cache-control");
            orig_headers
        })
        .body(r#"{"message":"hello"}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn test_overwrite_headers() {
    let server = server::http(move |req| async move {
        let path = req.uri().path();
        match path {
            "/1" => {
                assert_eq!(req.method(), "GET");
                assert_eq!(req.headers()[USER_AGENT], "my-custom-agent");
                let mut cookies = req.headers().get_all(COOKIE).iter();
                assert_eq!(cookies.next().unwrap(), "a=b");
                assert_eq!(cookies.next().unwrap(), "c=d");
                assert_eq!(cookies.next(), None);
            }
            "/2" => {
                assert_eq!(req.method(), "GET");
                assert_eq!(req.headers()[USER_AGENT], "my-custom-agent");
                let mut cookies = req.headers().get_all(COOKIE).iter();
                assert_eq!(cookies.next().unwrap(), "e=f");
                assert_eq!(cookies.next().unwrap(), "g=h");
                assert_eq!(cookies.next(), None);
            }
            "/3" => {
                assert_eq!(req.method(), "GET");
                assert_eq!(req.headers()[USER_AGENT], "default-agent");
                let mut cookies = req.headers().get_all(COOKIE).iter();
                assert_eq!(cookies.next().unwrap(), "a=b");
                assert_eq!(cookies.next().unwrap(), "c=d");
                assert_eq!(cookies.next(), None);
            }
            "/4" => {
                assert_eq!(req.method(), "GET");
                assert_eq!(req.headers()[USER_AGENT], "default-agent");
                let mut cookies = req.headers().get_all(COOKIE).iter();
                assert_eq!(cookies.next().unwrap(), "e=f");
                assert_eq!(cookies.next().unwrap(), "g=h");
                assert_eq!(cookies.next(), None);
            }
            _ => {
                unreachable!("Unexpected request path: {}", path);
            }
        }

        http::Response::default()
    });

    let mut default_headers = header::HeaderMap::new();
    default_headers.insert(
        USER_AGENT,
        header::HeaderValue::from_static("default-agent"),
    );
    default_headers.insert(COOKIE, header::HeaderValue::from_static("a=b"));
    default_headers.append(COOKIE, header::HeaderValue::from_static("c=d"));

    let client = Client::builder()
        .no_proxy()
        .default_headers(default_headers)
        .build()
        .unwrap();

    let url = format!("http://{}/1", server.addr());
    let res = client
        .get(&url)
        .header(USER_AGENT, "my-custom-agent")
        .send()
        .await
        .unwrap();
    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);

    let url = format!("http://{}/2", server.addr());
    let res = client
        .get(&url)
        .header(USER_AGENT, "my-custom-agent")
        .header(COOKIE, "e=f")
        .header(COOKIE, "g=h")
        .send()
        .await
        .unwrap();
    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);

    let url = format!("http://{}/3", server.addr());
    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);

    let url = format!("http://{}/4", server.addr());
    let res = client
        .get(&url)
        .header(COOKIE, "e=f")
        .header(COOKIE, "g=h")
        .send()
        .await
        .unwrap();
    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn donot_set_content_length_0_if_have_no_body() {
    let server = server::http(move |req| async move {
        let headers = req.headers();
        assert_eq!(headers.get(CONTENT_LENGTH), None);
        assert!(headers.get(CONTENT_TYPE).is_none());
        assert!(headers.get(TRANSFER_ENCODING).is_none());
        http::Response::default()
    });

    let url = format!("http://{}/content-length", server.addr());
    let res = Client::builder()
        .no_proxy()
        .build()
        .expect("client builder")
        .get(&url)
        .send()
        .await
        .expect("request");

    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn user_agent() {
    let server = server::http(move |req| async move {
        assert_eq!(req.headers()["user-agent"], "wreq-test-agent");
        http::Response::default()
    });

    let url = format!("http://{}/ua", server.addr());
    let res = Client::builder()
        .user_agent("wreq-test-agent")
        .build()
        .expect("client builder")
        .get(&url)
        .send()
        .await
        .expect("request");

    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn response_text() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::new("Hello".into()) });

    let client = Client::new();

    let res = client
        .get(format!("http://{}/text", server.addr()))
        .send()
        .await
        .expect("Failed to get");
    assert_eq!(res.content_length(), Some(5));
    let text = res.text().await.expect("Failed to get text");
    assert_eq!("Hello", text);
}

#[tokio::test]
async fn response_bytes() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::new("Hello".into()) });

    let client = Client::new();

    let res = client
        .get(format!("http://{}/bytes", server.addr()))
        .send()
        .await
        .expect("Failed to get");
    assert_eq!(res.content_length(), Some(5));
    let bytes = res.bytes().await.expect("res.bytes()");
    assert_eq!("Hello", bytes);
}

#[tokio::test]
#[cfg(feature = "json")]
async fn response_json() {
    let _ = env_logger::try_init();

    let server = server::http(move |_req| async { http::Response::new("\"Hello\"".into()) });

    let client = Client::new();

    let res = client
        .get(format!("http://{}/json", server.addr()))
        .send()
        .await
        .expect("Failed to get");
    let text = res.json::<String>().await.expect("Failed to get json");
    assert_eq!("Hello", text);
}

#[tokio::test]
async fn body_pipe_response() {
    let _ = env_logger::try_init();

    let server = server::http(move |req| async move {
        if req.uri() == "/get" {
            http::Response::new("pipe me".into())
        } else {
            assert_eq!(req.uri(), "/pipe");
            assert_eq!(req.headers()["content-length"], "7");

            let full: Vec<u8> = req
                .into_body()
                .collect()
                .await
                .expect("must succeed")
                .to_bytes()
                .to_vec();

            assert_eq!(full, b"pipe me");

            http::Response::default()
        }
    });

    let client = Client::new();

    let res1 = client
        .get(format!("http://{}/get", server.addr()))
        .send()
        .await
        .expect("get1");

    assert_eq!(res1.status(), wreq::StatusCode::OK);
    assert_eq!(res1.content_length(), Some(7));

    // and now ensure we can "pipe" the response to another request
    let res2 = client
        .post(format!("http://{}/pipe", server.addr()))
        .body(res1)
        .send()
        .await
        .expect("res2");

    assert_eq!(res2.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn overridden_dns_resolution_with_gai() {
    let _ = env_logger::builder().is_test(true).try_init();
    let server = server::http(move |_req| async { http::Response::new("Hello".into()) });

    let overridden_domain = "rust-lang.org";
    let url = format!(
        "http://{overridden_domain}:{}/domain_override",
        server.addr().port()
    );
    let client = Client::builder()
        .no_proxy()
        .resolve(overridden_domain, server.addr())
        .build()
        .expect("client builder");
    let req = client.get(&url);
    let res = req.send().await.expect("request");

    assert_eq!(res.status(), wreq::StatusCode::OK);
    let text = res.text().await.expect("Failed to get text");
    assert_eq!("Hello", text);
}

#[tokio::test]
async fn overridden_dns_resolution_with_gai_multiple() {
    let _ = env_logger::builder().is_test(true).try_init();
    let server = server::http(move |_req| async { http::Response::new("Hello".into()) });

    let overridden_domain = "rust-lang.org";
    let url = format!(
        "http://{overridden_domain}:{}/domain_override",
        server.addr().port()
    );
    // the server runs on IPv4 localhost, so provide both IPv4 and IPv6 and let the happy eyeballs
    // algorithm decide which address to use.
    let client = Client::builder()
        .no_proxy()
        .resolve_to_addrs(
            overridden_domain,
            [
                std::net::SocketAddr::new(
                    std::net::IpAddr::V6(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
                    server.addr().port(),
                ),
                server.addr(),
            ],
        )
        .build()
        .expect("client builder");
    let req = client.get(&url);
    let res = req.send().await.expect("request");

    assert_eq!(res.status(), wreq::StatusCode::OK);
    let text = res.text().await.expect("Failed to get text");
    assert_eq!("Hello", text);
}

#[cfg(feature = "hickory-dns")]
#[tokio::test]
async fn overridden_dns_resolution_with_hickory_dns() {
    let _ = env_logger::builder().is_test(true).try_init();
    let server = server::http(move |_req| async { http::Response::new("Hello".into()) });

    let overridden_domain = "rust-lang.org";
    let url = format!(
        "http://{overridden_domain}:{}/domain_override",
        server.addr().port()
    );
    let client = Client::builder()
        .no_proxy()
        .resolve(overridden_domain, server.addr())
        .build()
        .expect("client builder");
    let req = client.get(&url);
    let res = req.send().await.expect("request");

    assert_eq!(res.status(), wreq::StatusCode::OK);
    let text = res.text().await.expect("Failed to get text");
    assert_eq!("Hello", text);
}

#[cfg(feature = "hickory-dns")]
#[tokio::test]
async fn overridden_dns_resolution_with_hickory_dns_multiple() {
    let _ = env_logger::builder().is_test(true).try_init();
    let server = server::http(move |_req| async { http::Response::new("Hello".into()) });

    let overridden_domain = "rust-lang.org";
    let url = format!(
        "http://{overridden_domain}:{}/domain_override",
        server.addr().port()
    );
    // the server runs on IPv4 localhost, so provide both IPv4 and IPv6 and let the happy eyeballs
    // algorithm decide which address to use.
    let client = Client::builder()
        .no_proxy()
        .resolve_to_addrs(
            overridden_domain,
            [
                std::net::SocketAddr::new(
                    std::net::IpAddr::V6(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
                    server.addr().port(),
                ),
                server.addr(),
            ],
        )
        .build()
        .expect("client builder");
    let req = client.get(&url);
    let res = req.send().await.expect("request");

    assert_eq!(res.status(), wreq::StatusCode::OK);
    let text = res.text().await.expect("Failed to get text");
    assert_eq!("Hello", text);
}

#[test]
#[cfg(feature = "query")]
fn query_appends_parameters() {
    let client = Client::new();
    let empty: [(&str, &str); 0] = [];
    let cases = [
        (
            "http://example.com",
            "http://example.com/?foo=bar&foo=a+b%26c%3Dd",
        ),
        (
            "http://example.com/path",
            "http://example.com/path?foo=bar&foo=a+b%26c%3Dd",
        ),
        (
            "http://example.com/path?",
            "http://example.com/path?foo=bar&foo=a+b%26c%3Dd",
        ),
        (
            "http://EXAMPLE.com:80/a/../%2f?foo=original&encoded=%2f+%20",
            "http://example.com/%2f?foo=original&encoded=%2f+%20&foo=bar&foo=a+b%26c%3Dd",
        ),
        (
            "https://example.com?existing=1",
            "https://example.com/?existing=1&foo=bar&foo=a+b%26c%3Dd",
        ),
        (
            "custom://example.com?existing=1",
            "custom://example.com/?existing=1&foo=bar&foo=a+b%26c%3Dd",
        ),
        (
            "https://[::1]:443/path?existing=%2F",
            "https://[::1]/path?existing=%2F&foo=bar&foo=a+b%26c%3Dd",
        ),
        (
            "https://example.com/a/%2e%2e/b?quoted='value'",
            "https://example.com/b?quoted=%27value%27&foo=bar&foo=a+b%26c%3Dd",
        ),
    ];

    for (uri, expected) in cases {
        let original = client.get(uri).build().unwrap();
        let request = client.get(uri).query(&empty).build().unwrap();
        assert_eq!(request.uri().to_string(), original.uri().to_string());

        let request = client
            .get(uri)
            .query(&[("foo", "bar")])
            .query(&empty)
            .query(&[("foo", "a b&c=d")])
            .build()
            .unwrap();
        assert_eq!(request.uri().to_string(), expected);
        assert!(
            request
                .uri()
                .path_and_query()
                .unwrap()
                .as_str()
                .starts_with('/')
        );
    }

    let error = client
        .get("http://example.com/")
        .query(&42)
        .query(&[("foo", "bar")])
        .build()
        .unwrap_err();
    assert!(error.is_builder());

    for (method, uri) in [
        (http::Method::CONNECT, "example.com:80"),
        (http::Method::GET, "/relative"),
    ] {
        let request = wreq::Request::new(method, uri.parse().unwrap());
        let error = wreq::RequestBuilder::from_parts(client.clone(), request)
            .query(&[("foo", "bar")])
            .build()
            .unwrap_err();
        assert!(error.is_builder());
    }
}

#[test]
#[cfg(feature = "json")]
fn add_json_default_content_type_if_not_set_manually() {
    let mut map = HashMap::new();
    map.insert("body", "json");
    let content_type = http::HeaderValue::from_static("application/vnd.api+json");
    let req = Client::new()
        .post("https://google.com/")
        .header(CONTENT_TYPE, &content_type)
        .json(&map)
        .build()
        .expect("request is not valid");

    assert_eq!(content_type, req.headers().get(CONTENT_TYPE).unwrap());
}

#[test]
#[cfg(feature = "json")]
fn update_json_content_type_if_set_manually() {
    let mut map = HashMap::new();
    map.insert("body", "json");
    let req = Client::new()
        .post("https://google.com/")
        .json(&map)
        .build()
        .expect("request is not valid");

    assert_eq!("application/json", req.headers().get(CONTENT_TYPE).unwrap());
}

#[tokio::test]
async fn test_tls_info() {
    let resp = Client::builder()
        .tls_info(true)
        .build()
        .expect("client builder")
        .get("https://google.com")
        .send()
        .await
        .expect("response");
    let tls_info = resp.extensions().get::<TlsInfo>().unwrap();
    let peer_certificate = tls_info.peer_certificate();
    assert!(peer_certificate.is_some());
    let der = peer_certificate.unwrap();
    assert_eq!(der[0], 0x30); // ASN.1 SEQUENCE

    let resp = Client::builder()
        .build()
        .expect("client builder")
        .get("https://google.com")
        .send()
        .await
        .expect("response");
    let tls_info = resp.extensions().get::<TlsInfo>();
    assert!(tls_info.is_none());
}

#[tokio::test]
async fn close_connection_after_idle_timeout() {
    let mut server = server::http(move |_| async move { http::Response::default() });

    let client = Client::builder()
        .pool_idle_timeout(std::time::Duration::from_secs(1))
        .build()
        .unwrap();

    let url = format!("http://{}", server.addr());

    client.get(&url).send().await.unwrap();

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    assert!(
        server
            .events()
            .iter()
            .any(|e| matches!(e, server::Event::ConnectionClosed))
    );
}

#[tokio::test]
async fn http1_reason_phrase() {
    let server = server::low_level_with_response(|_raw_request, client_socket| {
        Box::new(async move {
            client_socket
                .write_all(b"HTTP/1.1 418 I'm not a teapot\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("response write_all failed");
        })
    });

    let client = Client::new();

    let res = client
        .get(format!("http://{}", server.addr()))
        .send()
        .await
        .expect("Failed to get");

    assert_eq!(
        res.error_for_status().unwrap_err().to_string(),
        format!(
            "HTTP status client error (418 I'm not a teapot) for uri (http://{}/)",
            server.addr()
        )
    );
}

#[tokio::test]
async fn request_http1_options_apply_to_its_connection() {
    let server = server::low_level_with_response(|_raw_request, client_socket| {
        Box::new(async move {
            client_socket
                .write_all(b"HTTP/1.1 200 OK\r\nx-a: 1\r\nx-b: 2\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("response write_all failed");
        })
    });
    let url = format!("http://{}", server.addr());

    // The connection opened for a request takes the request's own options: three response
    // headers exceed its limit of two.
    let emulation = Emulation::builder()
        .http1_options(Http1Options::builder().max_headers(2).build())
        .build(Default::default());
    let res = Client::new().get(&url).emulation(emulation).send().await;
    assert!(res.is_err());

    // Without them, the client's options apply.
    let res = Client::new().get(&url).send().await.expect("Failed to get");
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn error_has_url() {
    let u = "http://does.not.exist.local/ever";
    let err = wreq::get(u).send().await.unwrap_err();
    assert_eq!(
        err.uri().map(ToString::to_string).as_deref(),
        Some(u),
        "{err:?}"
    );
}

#[tokio::test]
async fn http1_only() {
    let server = server::http(move |_| async move { http::Response::default() });

    let resp = Client::builder()
        .http1_only()
        .build()
        .unwrap()
        .get(format!("http://{}", server.addr()))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.version(), wreq::Version::HTTP_11);

    let resp = wreq::get(format!("http://{}", server.addr()))
        .version(Version::HTTP_11)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.version(), wreq::Version::HTTP_11);
}

#[cfg(not(feature = "http2"))]
#[tokio::test]
async fn http2_requires_feature() {
    let server = server::http(move |_| async move { http::Response::default() });

    let err = wreq::get(format!("http://{}", server.addr()))
        .version(Version::HTTP_2)
        .send()
        .await
        .unwrap_err();

    assert!(err.is_request(), "{err:?}");
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn http2_only() {
    let server = server::http(move |_| async move { http::Response::default() });

    let resp = Client::builder()
        .http2_only()
        .build()
        .unwrap()
        .get(format!("http://{}", server.addr()))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.version(), wreq::Version::HTTP_2);

    let resp = wreq::get(format!("http://{}", server.addr()))
        .version(Version::HTTP_2)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.version(), wreq::Version::HTTP_2);
}

#[cfg(feature = "http2")]
async fn accept_tls(
    listener: &tokio::net::TcpListener,
    acceptor: &btls::ssl::SslAcceptor,
) -> tokio_btls::SslStream<tokio::net::TcpStream> {
    let (socket, _) = listener.accept().await.unwrap();
    let ssl = btls::ssl::Ssl::new(acceptor.context()).unwrap();
    let mut stream = tokio_btls::SslStream::new(ssl, socket).unwrap();
    std::pin::Pin::new(&mut stream).accept().await.unwrap();
    stream
}

#[cfg(feature = "http2")]
async fn serve_tls(stream: tokio_btls::SslStream<tokio::net::TcpStream>, id: &'static str) {
    use std::convert::Infallible;

    use hyper_util::{
        rt::{TokioExecutor, TokioIo},
        server::conn::auto::Builder,
    };

    // Select the server protocol from ALPN so request sniffing cannot hide a mismatch.
    let builder = Builder::new(TokioExecutor::new());
    let builder = match stream.ssl().selected_alpn_protocol() {
        Some(b"h2") => builder.http2_only(),
        _ => builder.http1_only(),
    };
    let service = hyper::service::service_fn(move |_| async move {
        Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from(id))))
    });
    builder
        .serve_connection(TokioIo::new(stream), service)
        .await
        .unwrap();
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn connection_pool_cache() {
    use std::time::Duration;

    use btls::ssl::{AlpnError, select_next_proto};
    use wreq::tls::{AlpnProtocol, TlsOptions};

    let (cert, key) = tls_cert::self_signed("localhost", [127, 0, 0, 1].into());
    let h1 = Version::HTTP_11;
    let h2 = Version::HTTP_2;
    let only_h1 = b"\x08http/1.1".as_slice();
    let both = b"\x02h2\x08http/1.1".as_slice();
    let tls = TlsOptions::builder()
        .alpn_protocols([AlpnProtocol::HTTP1])
        .build();
    for (protocols, builder, expected, default_id) in [
        (b"".as_slice(), Client::builder(), h1, "first"),
        (only_h1, Client::builder(), h1, "first"),
        (both, Client::builder(), h2, "first"),
        (both, Client::builder().tls_options(tls), h1, "first"),
        (both, Client::builder().http1_only(), h2, "second"),
        (both, Client::builder().http2_only(), h2, "first"),
    ] {
        let mut acceptor = tls_cert::acceptor_builder(&cert, &key);
        if !protocols.is_empty() {
            acceptor.set_alpn_select_callback(move |_, offered| {
                select_next_proto(protocols, offered).ok_or(AlpnError::ALERT_FATAL)
            });
        }
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            for id in ["first", "second"] {
                let stream = accept_tls(&listener, &acceptor).await;
                connections.spawn(serve_tls(stream, id));
            }
            drop(listener);
            while let Some(result) = connections.join_next().await {
                result.unwrap();
            }
        });
        let client = builder
            .no_proxy()
            .tls_verify(false)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        for (version, wire, id) in [
            (h2, expected, "first"),
            (h1, h1, "second"),
            (h2, expected, "first"),
        ] {
            let response = client.get(&url).version(version).send().await.unwrap();
            assert_eq!(response.version(), wire);
            assert_eq!(response.bytes().await.unwrap(), id);
        }
        let response = client.get(&url).send().await.unwrap();
        assert_eq!(response.bytes().await.unwrap(), default_id);
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn https_forward_proxy_keeps_http1_without_alpn() {
    use std::time::Duration;

    use btls::ssl::AlpnError;

    let (cert, key) = tls_cert::self_signed("localhost", [127, 0, 0, 1].into());
    let mut acceptor = tls_cert::acceptor_builder(&cert, &key);
    acceptor.set_alpn_select_callback(|_, _| Err(AlpnError::ALERT_FATAL));
    let acceptor = acceptor.build();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("https://{}", listener.local_addr().unwrap());
    let server = async {
        let stream = accept_tls(&listener, &acceptor).await;
        serve_tls(stream, "proxy").await;
    };
    let request = async {
        let client = Client::builder()
            .no_proxy()
            .tls_verify(false)
            .http1_only()
            .proxy(wreq::Proxy::all(proxy).unwrap())
            .build()
            .unwrap();
        let response = client.get("http://example.test/").send().await.unwrap();
        assert_eq!(response.version(), Version::HTTP_11);
        assert_eq!(response.bytes().await.unwrap(), "proxy");
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, request)
    })
    .await
    .unwrap();
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn http2_only_requires_h2_alpn() {
    use std::time::Duration;

    use tokio::io::AsyncReadExt;

    let (cert, key) = tls_cert::self_signed("localhost", [127, 0, 0, 1].into());
    let acceptor = tls_cert::acceptor(&cert, &key);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let builder = || Client::builder().no_proxy().tls_verify(false).http2_only();
    let client = builder().build().unwrap();
    let proxied = builder()
        .proxy(wreq::Proxy::all(&url).unwrap())
        .build()
        .unwrap();
    for (request, proxy) in [
        (client.get(&url), false),
        (client.get(&url).version(Version::HTTP_2), false),
        (proxied.get("http://example.test/"), true),
    ] {
        let server = async {
            let mut stream = accept_tls(&listener, &acceptor).await;
            // A failed negotiation must send neither an HTTP/2 preface nor an HTTP/1 request.
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        let (_, result) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, request.send())
        })
        .await
        .unwrap();
        let err = result.unwrap_err();
        assert_eq!(err.is_connect(), !proxy, "{err:?}");
        assert_eq!(err.is_proxy_connect(), proxy, "{err:?}");
        assert!(
            support::error::inspect(err)
                .iter()
                .any(|msg| msg.contains("h2 ALPN"))
        );
    }
}

#[tokio::test]
async fn http1_send_case_sensitive_headers() {
    // Create a request with a case-sensitive header
    let mut orig_headers = OrigHeaderMap::new();
    orig_headers.insert("X-custom-header");
    orig_headers.insert("Host");

    let resp = wreq::get("https://tls.browserleaks.com")
        .header("X-Custom-Header", "value")
        .orig_headers(orig_headers)
        .version(Version::HTTP_11)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(resp.contains("X-custom-header"));
    assert!(resp.contains("Host"));
}

#[tokio::test]
async fn tunnel_includes_proxy_auth_with_multiple_proxies() {
    let url = "http://hyper.rs.local/prox";
    let server1 = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), url);
        assert_eq!(req.headers()["host"], "hyper.rs.local");
        assert_eq!(
            req.headers()["proxy-authorization"],
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert_eq!(req.headers()["proxy-header"], "proxy2");
        async { http::Response::default() }
    });

    let proxy_url = format!("http://Aladdin:open%20sesame@{}", server1.addr());

    let mut headers1 = wreq::header::HeaderMap::new();
    headers1.insert("proxy-header", "proxy1".parse().unwrap());

    let mut headers2 = wreq::header::HeaderMap::new();
    headers2.insert("proxy-header", "proxy2".parse().unwrap());

    let client = Client::builder()
        // When processing proxy headers, the first one is iterated,
        // and if the current URL does not match, the proxy is skipped
        .proxy(
            wreq::Proxy::https(&proxy_url)
                .unwrap()
                .custom_http_headers(headers1.clone()),
        )
        // When processing proxy headers, the second one is iterated,
        // and for the current URL matching, the proxy will be used
        .proxy(
            wreq::Proxy::http(&proxy_url)
                .unwrap()
                .custom_http_headers(headers2.clone()),
        )
        .build()
        .unwrap();

    let res = client.get(url).send().await.unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);

    let client = Client::builder()
        // When processing proxy headers, the first one is iterated,
        // and for the current URL matching, the proxy will be used
        .proxy(
            wreq::Proxy::http(&proxy_url)
                .unwrap()
                .custom_http_headers(headers2),
        )
        // When processing proxy headers, the second one is iterated,
        // and if the current URL does not match, the proxy is skipped
        .proxy(
            wreq::Proxy::https(&proxy_url)
                .unwrap()
                .custom_http_headers(headers1),
        )
        .build()
        .unwrap();

    let res = client.get(url).send().await.unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn skip_default_headers() {
    let server = server::http(move |req| async move {
        let path = req.uri().path();
        match path {
            "/skip" => {
                assert_eq!(req.method(), "GET");
                assert_eq!(req.headers().get(USER_AGENT), None);
                assert_eq!(req.headers().get(ACCEPT), None);
            }
            "/no_skip" => {
                assert_eq!(req.method(), "GET");
                assert_eq!(req.headers()[USER_AGENT], "test-agent");
                assert_eq!(req.headers()[ACCEPT], "*/*");
            }
            _ => unreachable!("Unexpected request path: {path}"),
        }

        http::Response::default()
    });

    let client = Client::builder()
        .default_headers({
            let mut headers = wreq::header::HeaderMap::new();
            headers.insert(USER_AGENT, "test-agent".parse().unwrap());
            headers.insert(ACCEPT, "*/*".parse().unwrap());
            headers
        })
        .no_proxy()
        .build()
        .unwrap();

    let url = format!("http://{}/skip", server.addr());
    let res = client
        .get(&url)
        .default_headers(false)
        .send()
        .await
        .unwrap();
    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);

    let url = format!("http://{}/no_skip", server.addr());
    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn test_client_same_header_values_append() {
    let server = server::http(move |req| async move {
        let path = req.uri().path();
        match path {
            "/duplicate-cookies" => {
                let cookie_values: Vec<_> = req.headers().get_all(header::COOKIE).iter().collect();
                assert_eq!(cookie_values.len(), 1);
                assert_eq!(cookie_values[0], "duplicate=same_value");
            }
            "/no-duplicate-cookies" => {
                let cookie_values: Vec<_> = req.headers().get_all(header::COOKIE).iter().collect();
                assert_eq!(cookie_values.len(), 3);
                assert_eq!(cookie_values[0], "duplicate=same_value");
                assert_eq!(cookie_values[1], "unique1=value1");
                assert_eq!(cookie_values[2], "unique2=value2");
            }
            _ => unreachable!("Unexpected request path: {}", path),
        }

        http::Response::default()
    });

    let client = Client::builder()
        .no_proxy()
        .default_headers({
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                HeaderValue::from_static("duplicate=same_value"),
            );
            headers.append(header::COOKIE, HeaderValue::from_static("unique1=value1"));
            headers.append(header::COOKIE, HeaderValue::from_static("unique2=value2"));
            headers
        })
        .build()
        .unwrap();

    let res = client
        .get(format!("http://{}/duplicate-cookies", server.addr()))
        .header(header::COOKIE, "duplicate=same_value")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), wreq::StatusCode::OK);

    let res = client
        .get(format!("http://{}/no-duplicate-cookies", server.addr()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[cfg(all(
    feature = "gzip",
    feature = "brotli",
    feature = "deflate",
    feature = "zstd"
))]
#[tokio::test]
async fn test_client_default_accept_encoding() {
    let server = server::http(move |req| async move {
        let accept_encoding = req.headers().get(header::ACCEPT_ENCODING).unwrap();
        if req.uri() == "/default" {
            assert_eq!(accept_encoding, "zstd");
        }

        if req.uri() == "/custom" {
            assert_eq!(accept_encoding, "gzip");
        }

        http::Response::default()
    });

    let client = Client::builder()
        .default_headers({
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("zstd"));
            headers
        })
        .no_proxy()
        .build()
        .unwrap();

    let _ = client
        .get(format!("http://{}/default", server.addr()))
        .send()
        .await
        .unwrap();

    let _ = client
        .get(format!("http://{}/custom", server.addr()))
        .header(header::ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
}

#[tokio::test]
async fn response_trailers() {
    let server = server::http(move |req| async move {
        assert_eq!(req.uri().path(), "/trailers");

        let body = Full::new(Bytes::from("HelloWorld!")).with_trailers(async move {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("chunky-trailer1", HeaderValue::from_static("value1"));
            trailers.insert("chunky-trailer2", HeaderValue::from_static("value2"));
            Some(Ok(trailers))
        });
        let mut resp = http::Response::new(wreq::Body::wrap(body));
        resp.headers_mut().insert(
            header::TRAILER,
            header::HeaderValue::from_static("chunky-trailer1, chunky-trailer2"),
        );
        resp.headers_mut().insert(
            header::TRANSFER_ENCODING,
            header::HeaderValue::from_static("chunked"),
        );

        resp
    });

    let mut res = wreq::get(format!("http://{}/trailers", server.addr()))
        .header(header::TE, "trailers")
        .send()
        .await
        .expect("Failed to get response");

    assert_eq!(res.status(), StatusCode::OK);

    let mut body_content = Vec::new();
    let mut trailers = HeaderMap::default();
    while let Some(chunk) = res.frame().await {
        match chunk
            .unwrap()
            .into_data()
            .map_err(|frame| frame.into_trailers())
        {
            Ok(res) => {
                body_content.extend_from_slice(&res);
            }
            Err(Ok(res)) => {
                trailers.extend(res);
            }
            _ => (),
        }
    }

    let body = String::from_utf8(body_content).expect("Invalid UTF-8");
    assert_eq!(body, "HelloWorld!");
    assert_eq!(trailers["chunky-trailer1"], "value1");
    assert_eq!(trailers["chunky-trailer2"], "value2");
}

#[tokio::test]
async fn dns_resolution_failure_is_dns_error() {
    let _ = env_logger::builder().is_test(true).try_init();

    struct FailingResolver;

    impl wreq::dns::Resolve for FailingResolver {
        fn resolve(&self, _name: wreq::dns::Name) -> reqwest::dns::Resolving {
            Box::pin(async { Err("simulated resolver failure".into()) })
        }
    }

    let client = Client::builder()
        .no_proxy()
        .dns_resolver(FailingResolver)
        .build()
        .expect("client builder");

    let err = client.get("http://hyper.rs").send().await.unwrap_err();

    assert!(err.is_dns(), "expected a DNS error, got: {err:?}");
    assert!(err.is_connect(), "expected is_connect() to also be true");
}

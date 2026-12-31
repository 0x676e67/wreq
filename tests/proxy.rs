mod support;
use std::{env, sync::LazyLock};

use support::server;
use tokio::sync::Mutex;
use wreq::Client;

// serialize tests that read from / write to environment variables
static HTTP_PROXY_ENV_MUTEX: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[tokio::test]
async fn http_proxy() {
    let url = "http://hyper.rs.local/prox";
    let server = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), url);
        assert_eq!(req.headers()["host"], "hyper.rs.local");

        async { http::Response::default() }
    });

    let proxy = format!("http://{}", server.addr());

    let res = Client::builder()
        .proxy(wreq::Proxy::http(&proxy).unwrap())
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn http_proxy_basic_auth() {
    let url = "http://hyper.rs.local/prox";
    let server = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), url);
        assert_eq!(req.headers()["host"], "hyper.rs.local");
        assert_eq!(
            req.headers()["proxy-authorization"],
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );

        async { http::Response::default() }
    });

    let proxy = format!("http://{}", server.addr());

    let res = Client::builder()
        .proxy(
            wreq::Proxy::http(&proxy)
                .unwrap()
                .basic_auth("Aladdin", "open sesame"),
        )
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn http_proxy_headers_on_explicit_connect() {
    let server = server::http(|req| async move {
        assert_eq!(req.method(), http::Method::CONNECT);
        assert_eq!(req.uri(), "connect.test:8443");
        assert_eq!(
            req.headers()["proxy-authorization"],
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert_eq!(req.headers()["x-custom-header"], "value");

        // Reject the request after inspecting it so no tunnel is established.
        http::Response::builder()
            .status(http::StatusCode::FORBIDDEN)
            .body(Default::default())
            .unwrap()
    });
    let mut headers = http::HeaderMap::new();
    headers.insert("x-custom-header", "value".parse().unwrap());
    let proxy = wreq::Proxy::http(format!("http://{}", server.addr()))
        .unwrap()
        .basic_auth("Aladdin", "open sesame")
        .custom_http_headers(headers);
    let res = Client::builder()
        .proxy(proxy)
        .build()
        .unwrap()
        .request(http::Method::CONNECT, "http://connect.test:8443/")
        .version(http::Version::HTTP_11)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn http_proxy_basic_auth_parsed() {
    let url = "http://hyper.rs.local/prox";
    let server = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), url);
        assert_eq!(req.headers()["host"], "hyper.rs.local");
        assert_eq!(
            req.headers()["proxy-authorization"],
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );

        async { http::Response::default() }
    });

    let proxy = format!("http://Aladdin:open%20sesame@{}", server.addr());

    let res = Client::builder()
        .proxy(wreq::Proxy::http(&proxy).unwrap())
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);

    let res = wreq::get(url)
        .proxy(wreq::Proxy::http(&proxy).unwrap())
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn system_http_proxy_basic_auth_parsed() {
    let url = "http://hyper.rs.local/prox";
    let server = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), url);
        assert_eq!(req.headers()["host"], "hyper.rs.local");
        assert_eq!(
            req.headers()["proxy-authorization"],
            "Basic QWxhZGRpbjpvcGVuc2VzYW1l"
        );

        async { http::Response::default() }
    });

    // avoid races with other tests that change "http_proxy"
    let _env_lock = HTTP_PROXY_ENV_MUTEX.lock().await;

    // save system setting first.
    let system_proxy = env::var("http_proxy");

    // set-up http proxy.
    unsafe {
        env::set_var(
            "http_proxy",
            format!("http://Aladdin:opensesame@{}", server.addr()),
        )
    }

    let res = Client::builder()
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);

    // reset user setting.
    unsafe {
        match system_proxy {
            Err(_) => env::remove_var("http_proxy"),
            Ok(proxy) => env::set_var("http_proxy", proxy),
        }
    }
}

#[tokio::test]
async fn test_no_proxy() {
    let server = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), "/4");

        async { http::Response::default() }
    });
    let proxy = format!("http://{}", server.addr());
    let url = format!("http://{}/4", server.addr());

    // set up proxy and use no_proxy to clear up client builder proxies.
    let res = Client::builder()
        .proxy(wreq::Proxy::http(&proxy).unwrap())
        .no_proxy()
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url.as_str());
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn no_proxy_wildcard_skips_only_the_current_proxy() {
    let first = server::http(|_| async { http::Response::new("first".into()) });
    let second = server::http(|_| async { http::Response::new("second".into()) });
    let url = format!("http://{}/", first.addr());
    let proxy = wreq::Proxy::all(&url)
        .unwrap()
        .no_proxy(wreq::NoProxy::from_string("*"));

    let res = Client::builder()
        .proxy(proxy)
        .proxy(wreq::Proxy::all(format!("http://{}", second.addr())).unwrap())
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();

    assert_eq!(res.text().await.unwrap(), "second");
}

#[tokio::test]
async fn test_using_system_proxy() {
    let url = "http://not.a.real.sub.hyper.rs.local/prox";
    let server = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), url);
        assert_eq!(req.headers()["host"], "not.a.real.sub.hyper.rs.local");

        async { http::Response::default() }
    });

    // avoid races with other tests that change "http_proxy"
    let _env_lock = HTTP_PROXY_ENV_MUTEX.lock().await;

    // save system setting first.
    let system_proxy = env::var("http_proxy");
    // set-up http proxy.
    unsafe {
        env::set_var("http_proxy", format!("http://{}", server.addr()));
    }
    // system proxy is used by default
    let res = wreq::get(url).send().await.unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);

    // reset user setting.
    unsafe {
        match system_proxy {
            Err(_) => env::remove_var("http_proxy"),
            Ok(proxy) => env::set_var("http_proxy", proxy),
        }
    }
}

#[tokio::test]
async fn http_over_http() {
    let url = "http://hyper.rs.local/prox";

    let server = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), url);
        assert_eq!(req.headers()["host"], "hyper.rs.local");

        async { http::Response::default() }
    });

    let proxy = format!("http://{}", server.addr());

    let res = Client::builder()
        .proxy(wreq::Proxy::http(&proxy).unwrap())
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn http_proxy_custom_headers() {
    let url = "http://hyper.rs.local/prox";
    let server = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), url);
        assert_eq!(req.headers()["host"], "hyper.rs.local");
        assert_eq!(
            req.headers()["proxy-authorization"],
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert_eq!(req.headers()["x-custom-header"], "value");

        async { http::Response::default() }
    });

    let proxy = format!("http://Aladdin:open%20sesame@{}", server.addr());

    let proxy = wreq::Proxy::http(&proxy).unwrap().custom_http_headers({
        let mut headers = http::HeaderMap::new();
        headers.insert("x-custom-header", "value".parse().unwrap());
        headers
    });

    let res = Client::builder()
        .proxy(proxy.clone())
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);

    let res = wreq::get(url).proxy(proxy).send().await.unwrap();

    assert_eq!(res.uri(), url);
    assert_eq!(res.status(), wreq::StatusCode::OK);
}

#[tokio::test]
async fn tunnel_detects_auth_required() {
    let url = "https://hyper.rs.local/prox";

    let server = server::http(move |req| {
        assert_eq!(req.method(), "CONNECT");
        assert_eq!(req.uri(), "hyper.rs.local:443");
        assert!(
            !req.headers()
                .contains_key(http::header::PROXY_AUTHORIZATION)
        );

        async {
            let mut res = http::Response::default();
            *res.status_mut() = http::StatusCode::PROXY_AUTHENTICATION_REQUIRED;
            res
        }
    });

    let proxy = format!("http://{}", server.addr());

    let err = Client::builder()
        .proxy(wreq::Proxy::https(&proxy).unwrap())
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap_err();

    assert!(err.is_proxy_connect(), "{err:?}");
    assert!(err.is_proxy_auth(), "{err:?}");
}

#[cfg(feature = "socks")]
async fn loopback_proxy_error(
    proxy_prefix: &str,
    handshake: impl AsyncFnOnce(tokio::net::TcpStream),
) -> wreq::Error {
    use std::time::Duration;

    use tokio::{net::TcpListener, time::timeout};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("{proxy_prefix}{}", listener.local_addr().unwrap());
    let client = Client::builder()
        .proxy(wreq::Proxy::all(proxy).unwrap())
        .build()
        .unwrap();
    let serve = async {
        let (stream, _) = listener.accept().await.unwrap();
        handshake(stream).await;
    };
    let request = client.get("https://hyper.rs.local/prox").send();
    let (response, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(request, serve)
    })
    .await
    .expect("loopback proxy exchange timed out");
    response.unwrap_err()
}

#[cfg(feature = "socks")]
#[tokio::test]
async fn socks5_preserves_rejected_credentials_error() {
    use std::error::Error;

    use netty::proxy::socks::SocksError;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let err = loopback_proxy_error("socks5h://user:pass@", async |mut stream| {
        let mut greeting = [0; 4];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 2, 0, 2]);
        stream.write_all(&[5, 2]).await.unwrap();

        let mut credentials = [0; 11];
        stream.read_exact(&mut credentials).await.unwrap();
        assert_eq!(credentials, *b"\x01\x04user\x04pass");
        stream.write_all(&[1, 1]).await.unwrap();
    })
    .await;

    assert!(err.is_proxy_connect(), "{err:?}");
    assert!(err.is_proxy_auth(), "{err:?}");
    assert!(
        std::iter::successors(err.source(), |&source| source.source()).any(|source| matches!(
            source.downcast_ref::<SocksError>(),
            Some(SocksError::PasswordAuthFailure(1))
        )),
        "{err:?}"
    );
}

#[cfg(feature = "socks")]
#[tokio::test]
async fn socks5_handshake_reset_remains_a_proxy_connect_error() {
    use std::{error::Error, io, time::Duration};

    use socket2::SockRef;
    use tokio::io::AsyncReadExt;

    for (proxy_prefix, expected_greeting, expected_reset) in
        [("socks5h://", [5, 1, 0], false), ("http://", *b"CON", true)]
    {
        let err = loopback_proxy_error(proxy_prefix, async |mut stream| {
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, expected_greeting);
            SockRef::from(&stream)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
        })
        .await;

        assert!(err.is_proxy_connect(), "{proxy_prefix}: {err:?}");
        assert!(
            std::iter::successors(err.source(), |&source| source.source())
                .filter_map(|source| source.downcast_ref::<io::Error>())
                .any(|source| source.kind() == io::ErrorKind::ConnectionReset),
            "{proxy_prefix}: {err:?}"
        );
        assert_eq!(
            err.is_connection_reset(),
            expected_reset,
            "{proxy_prefix}: {err:?}"
        );
    }
}

#[tokio::test]
async fn tunnel_includes_proxy_auth() {
    let url = "https://hyper.rs.local/prox";

    let server = server::http(move |req| {
        assert_eq!(req.method(), "CONNECT");
        assert_eq!(req.uri(), "hyper.rs.local:443");
        assert_eq!(
            req.headers()["proxy-authorization"],
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );

        async {
            // return 400 to not actually deal with TLS tunneling
            let mut res = http::Response::default();
            *res.status_mut() = http::StatusCode::BAD_REQUEST;
            res
        }
    });

    let proxy = format!("http://Aladdin:open%20sesame@{}", server.addr());

    let err = Client::builder()
        .proxy(wreq::Proxy::https(&proxy).unwrap())
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap_err();

    assert!(!err.is_proxy_auth(), "{err:?}");
    let err = support::error::inspect(err).pop().unwrap();
    assert!(
        err.contains("unsuccessful"),
        "tunnel unsuccessful expected, got: {err:?}"
    );
}

#[tokio::test]
async fn tunnel_includes_user_agent() {
    let url = "https://hyper.rs.local/prox";

    let server = server::http(move |req| {
        assert_eq!(req.method(), "CONNECT");
        assert_eq!(req.uri(), "hyper.rs.local:443");
        assert_eq!(req.headers()["user-agent"], "wreq-test");

        async {
            // return 400 to not actually deal with TLS tunneling
            let mut res = http::Response::default();
            *res.status_mut() = http::StatusCode::BAD_REQUEST;
            res
        }
    });

    let proxy = format!("http://{}", server.addr());

    let err = Client::builder()
        .proxy(wreq::Proxy::https(&proxy).unwrap().custom_http_headers({
            let mut headers = http::HeaderMap::new();
            headers.insert("user-agent", "wreq-test".parse().unwrap());
            headers
        }))
        .user_agent("wreq-test")
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap_err();

    let err = support::error::inspect(err).pop().unwrap();
    assert!(
        err.contains("unsuccessful"),
        "tunnel unsuccessful expected, got: {err:?}"
    );
}

#[tokio::test]
async fn tunnel_reports_proxy_status() {
    use std::error::Error as _;

    use netty::proxy::tunnel::TunnelError;

    let url = "https://hyper.rs.local/prox";

    let server = server::http(move |req| {
        assert_eq!(req.method(), "CONNECT");
        assert_eq!(req.uri(), "hyper.rs.local:443");

        async {
            // reject the tunnel with a status callers can tell apart
            let mut res = http::Response::default();
            *res.status_mut() = http::StatusCode::PAYMENT_REQUIRED;
            res
        }
    });

    let proxy = format!("http://{}", server.addr());

    let err = Client::builder()
        .proxy(wreq::Proxy::https(&proxy).unwrap())
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap_err();

    assert!(err.is_proxy_connect(), "{err:?}");
    assert!(!err.is_proxy_auth(), "{err:?}");
    let tunnel_error = std::iter::successors(err.source(), |&source| source.source())
        .find_map(|source| source.downcast_ref::<TunnelError>());
    assert!(
        matches!(
            tunnel_error,
            Some(TunnelError::TunnelUnsuccessful(
                http::StatusCode::PAYMENT_REQUIRED
            ))
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn proxy_tunnel_connect_error() {
    struct Resolver;

    impl wreq::dns::Resolve for Resolver {
        fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
            Box::pin(async move {
                match name.as_str() {
                    "invalid.proxy" => Err("proxy DNS lookup failed".into()),
                    "example.com" => Ok(Box::new(std::iter::once(std::net::SocketAddr::from((
                        [127, 0, 0, 1],
                        0,
                    )))) as wreq::dns::Addrs),
                    _ => panic!("unexpected DNS lookup: {name}"),
                }
            })
        }
    }

    let client = Client::builder()
        .tls_verify(false)
        .no_proxy()
        .dns_resolver(Resolver)
        .build()
        .unwrap();

    let invalid_proxies = vec![
        "http://invalid.proxy:8080",
        "https://invalid.proxy:8080",
        "socks4://invalid.proxy:8080",
        "socks4a://invalid.proxy:8080",
        "socks5://invalid.proxy:8080",
        "socks5h://invalid.proxy:8080",
    ];

    let target_urls = ["https://example.com", "http://example.com"];

    for proxy in invalid_proxies {
        for url in target_urls {
            let err = client
                .get(url)
                .proxy(wreq::Proxy::all(proxy).unwrap())
                .send()
                .await
                .unwrap_err();

            assert!(
                err.is_proxy_connect(),
                "proxy connect error expected, got: {err:?}"
            );
            assert!(!err.is_proxy_auth(), "{err:?}");
        }
    }
}

#[tokio::test]
async fn https_connect_proxy_keeps_hostname_verification() {
    #[path = "support/tls_cert.rs"]
    mod tls_cert;

    use std::{pin::Pin, sync::mpsc};

    use btls::ssl::Ssl;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };
    use wreq::tls::trust::{CertStore, TlsVerifyDecision};

    // Trusted certificate valid for `proxy.test` / 192.0.2.1, not for loopback 127.0.0.1.
    let (cert, key) = tls_cert::self_signed("proxy.test", [192, 0, 2, 1].into());
    let der = cert.to_der().unwrap();
    let acceptor = tls_cert::acceptor(&cert, &key);
    let (origin_cert, origin_key) = tls_cert::self_signed("origin.test", [192, 0, 2, 2].into());
    let origin_der = origin_cert.to_der().unwrap();
    let origin = tls_cert::acceptor(&origin_cert, &origin_key);
    let store = CertStore::from_der_certs([der.as_slice(), origin_der.as_slice()]).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let (tcp, _) = listener.accept().await.unwrap();
            let ssl = Ssl::new(acceptor.context()).unwrap();
            let mut stream = tokio_btls::SslStream::new(ssl, tcp).unwrap();
            if Pin::new(&mut stream).accept().await.is_err() {
                continue;
            }

            let mut reader = BufReader::new(&mut stream);
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert_ne!(reader.read_until(b'\n', &mut request).await.unwrap(), 0);
            }
            if request.starts_with(b"CONNECT origin.test:443 ") {
                // Act as the origin inside the established tunnel.
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let ssl = Ssl::new(origin.context()).unwrap();
                let mut stream = tokio_btls::SslStream::new(ssl, stream).unwrap();
                Pin::new(&mut stream).accept().await.unwrap();
                let mut buf = [0u8; 512];
                assert_ne!(stream.read(&mut buf).await.unwrap(), 0);
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                    .await
                    .unwrap();
            } else {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n")
                    .await;
            }
        }
    });

    let proxy = format!("https://{addr}");
    let (tx, rx) = mpsc::channel();
    let client_builder = || {
        let tx = tx.clone();
        Client::builder()
            .no_proxy()
            .resolve("proxy.test", addr)
            .tls_cert_store(store.clone())
            .tls_verify_callback(move |ctx| {
                let _ = tx.send((ctx.host().to_owned(), ctx.peer_certificate()));
                TlsVerifyDecision::UseDefault
            })
    };

    // `tls_verify_hostname(false)` must not bypass hostname verification on the HTTPS proxy hop.
    let err = client_builder()
        .tls_verify_hostname(false)
        .proxy(wreq::Proxy::https(&proxy).unwrap())
        .build()
        .unwrap()
        .get("https://target.test/")
        .send()
        .await
        .unwrap_err();
    assert!(rx.try_recv().is_err());
    assert!(err.is_proxy_connect(), "{err:?}");
    assert!(
        format!("{err:?}").contains("CERTIFICATE_VERIFY_FAILED"),
        "{err:?}"
    );

    // An HTTP target only needs a TLS handshake with the proxy.
    let trusted_proxy = format!("https://proxy.test:{}", addr.port());
    let response = client_builder()
        .proxy(wreq::Proxy::http(&trusted_proxy).unwrap())
        .build()
        .unwrap()
        .get("http://target.test/")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), wreq::StatusCode::BAD_GATEWAY);
    assert!(rx.try_recv().is_err());

    let response = client_builder()
        .proxy(wreq::Proxy::https(&trusted_proxy).unwrap())
        .build()
        .unwrap()
        .get("https://origin.test/")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), wreq::StatusCode::OK);
    let (host, leaf) = rx.try_recv().unwrap();
    assert_eq!(host, "origin.test");
    assert_eq!(leaf.to_der().unwrap(), origin_der);
    assert!(rx.try_recv().is_err());

    // `tls_verify(false)` skips proxy certificate verification and reaches the CONNECT response.
    let err = Client::builder()
        .no_proxy()
        .tls_verify(false)
        .proxy(wreq::Proxy::https(&proxy).unwrap())
        .build()
        .unwrap()
        .get("https://target.test/")
        .send()
        .await
        .unwrap_err();
    assert!(
        !format!("{err:?}").contains("CERTIFICATE_VERIFY_FAILED"),
        "{err:?}"
    );
    assert!(err.is_proxy_connect(), "{err:?}");

    server.await.unwrap();
}

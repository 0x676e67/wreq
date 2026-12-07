#![cfg(feature = "tokio-rt")]

mod support;
use support::server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wreq::Client;

async fn reply(upgrade: hyper::upgrade::OnUpgrade, expected: &[u8], reply: &[u8]) {
    let mut io = hyper_util::rt::TokioIo::new(upgrade.await.unwrap());
    let mut buf = vec![0; expected.len()];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, expected);
    io.write_all(reply).await.unwrap();
}

async fn assert_exchange(response: wreq::Response, message: &[u8], expected: &[u8]) {
    let mut io = response.upgrade().await.unwrap();
    io.write_all(message).await.unwrap();
    let mut buf = Vec::new();
    io.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, expected);
}

#[cfg(any(feature = "http2", feature = "ws"))]
fn count_connections(server: &mut server::Server) -> impl FnMut() -> usize + '_ {
    let mut accepted = 0;
    move || {
        // events() drains the queue, so keep the total across assertions.
        accepted += server
            .events()
            .into_iter()
            .filter(|event| matches!(event, server::Event::ConnectionAccepted))
            .count();
        accepted
    }
}

#[cfg(feature = "ws")]
fn websocket_handshake(key: &http::HeaderValue) -> http::Response<wreq::Body> {
    use http::header::{CONNECTION, SEC_WEBSOCKET_ACCEPT, UPGRADE};
    use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

    http::Response::builder()
        .status(http::StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, "websocket")
        .header(CONNECTION, "upgrade")
        .header(SEC_WEBSOCKET_ACCEPT, derive_accept_key(key.as_bytes()))
        .body(wreq::Body::default())
        .unwrap()
}

#[cfg(all(feature = "ws", any(feature = "http2", feature = "http3")))]
async fn echo_websocket(io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};

    let mut ws = WebSocketStream::from_raw_socket(io, Role::Server, None).await;
    while let Some(Ok(message)) = ws.next().await {
        if message.is_text() && ws.send(message).await.is_err() {
            break;
        }
    }
}

#[cfg(all(feature = "ws", any(feature = "http2", feature = "http3")))]
async fn assert_ws_ping(ws: &mut wreq::ws::WebSocket) {
    use wreq::ws::message::Message;

    ws.send(Message::text("ping")).await.unwrap();
    assert_eq!(ws.recv().await.unwrap().unwrap(), Message::text("ping"));
}

#[tokio::test]
async fn http_upgrade() {
    let server = server::http(move |req| {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.headers()["connection"], "upgrade");
        assert_eq!(req.headers()["upgrade"], "foobar");

        tokio::spawn(reply(hyper::upgrade::on(req), b"foo=bar", b"bar=foo"));

        async {
            http::Response::builder()
                .status(http::StatusCode::SWITCHING_PROTOCOLS)
                .header(http::header::CONNECTION, "upgrade")
                .header(http::header::UPGRADE, "foobar")
                .body(wreq::Body::default())
                .unwrap()
        }
    });

    let res = Client::builder_tokio()
        .build()
        .unwrap()
        .get(format!("http://{}", server.addr()))
        .header(http::header::CONNECTION, "upgrade")
        .header(http::header::UPGRADE, "foobar")
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), http::StatusCode::SWITCHING_PROTOCOLS);
    assert_exchange(res, b"foo=bar", b"bar=foo").await;
}

#[tokio::test]
async fn adaptive_upgrade_rejects_http10_before_connecting() {
    use http::header::{CONNECTION, UPGRADE};
    use wreq::upgrade::Upgrade;

    let mut server = server::http(|_| async { http::Response::default() });
    let client = Client::builder_tokio().no_proxy().build().unwrap();
    let error = client
        .get(format!("http://{}/chat", server.addr()))
        .version(http::Version::HTTP_10)
        .header(CONNECTION, "upgrade")
        .header(UPGRADE, "chat")
        .upgrade(Upgrade::adaptive("chat"))
        .send()
        .await
        .unwrap_err();
    assert!(
        format!("{error:?}").contains("UserUnsupportedVersion"),
        "{error:?}"
    );
    assert!(server.events().is_empty());
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn adaptive_and_extended_connect_custom_protocol() {
    use std::convert::Infallible;

    #[cfg(feature = "cookies")]
    use http::header::{COOKIE, SET_COOKIE};
    use http::{
        Method, StatusCode, Version,
        header::{CONNECTION, UPGRADE},
    };
    use http_body_util::BodyExt;
    use wreq::upgrade::{Protocol, Upgrade};

    const PROTO: Protocol = Protocol::from_static("foobar");

    fn stream_body() -> wreq::Body {
        wreq::Body::wrap(http_body_util::StreamBody::new(futures_util::stream::once(
            async {
                Ok::<_, Infallible>(http_body::Frame::data(bytes::Bytes::from_static(
                    b"stream-body",
                )))
            },
        )))
    }

    for enabled in [true, false] {
        let mut server = server::http_with_config(
            async |mut req: http::Request<hyper::body::Incoming>| {
                let mut res = http::Response::new(wreq::Body::default());
                if req.method() == Method::CONNECT {
                    assert_eq!(
                        req.extensions()
                            .get::<hyper::ext::Protocol>()
                            .map(hyper::ext::Protocol::as_str),
                        Some("foobar")
                    );
                    assert!(
                        [UPGRADE, CONNECTION]
                            .iter()
                            .all(|h| !req.headers().contains_key(h))
                    );
                    assert!(!req.headers().contains_key("x-hop"));
                    #[cfg(feature = "cookies")]
                    if req.headers().contains_key("x-adaptive") {
                        assert!(!req.headers().contains_key(COOKIE));
                    } else {
                        assert_eq!(req.headers()[COOKIE], "session=secret");
                    }
                } else if req.headers().contains_key(UPGRADE) {
                    assert_eq!(req.headers()["x-hop"], "secret");
                    assert_eq!(req.headers()["x-keep"], "1");
                    #[cfg(feature = "cookies")]
                    if req.method() == Method::GET {
                        assert_eq!(req.headers()[COOKIE], "manual=1");
                    }
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    if req.method() == Method::POST {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        assert_eq!(body, &b"stream-body"[..]);
                    }
                    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    res.headers_mut().insert(UPGRADE, "foobar".parse().unwrap());
                    res.headers_mut()
                        .insert(CONNECTION, "upgrade".parse().unwrap());
                    tokio::spawn(reply(on_upgrade, b"ping", b"ping"));
                    return Ok::<_, Infallible>(res);
                } else {
                    #[cfg(feature = "cookies")]
                    res.headers_mut()
                        .insert(SET_COOKIE, "session=secret; Path=/".parse().unwrap());
                    return Ok::<_, Infallible>(res);
                }
                assert_eq!(req.headers()["x-keep"], "1");
                tokio::spawn(reply(hyper::upgrade::on(req), b"ping", b"ping"));
                Ok::<_, Infallible>(res)
            },
            move |b| {
                if enabled {
                    b.http2().enable_connect_protocol();
                }
            },
        );
        let builder = Client::builder_tokio().http2_only().no_proxy();
        #[cfg(feature = "cookies")]
        let builder = builder.cookie_store(true);
        let client = builder.build().unwrap();
        let url = format!("http://{}/tunnel", server.addr());

        client
            .get(&url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let adaptive = client
            .get(&url)
            .header(CONNECTION, "upgrade, x-hop, Cookie")
            .header(UPGRADE, "foobar")
            .header("x-hop", "secret")
            .header("x-adaptive", "1")
            .header("x-keep", "1");
        #[cfg(feature = "cookies")]
        let adaptive = adaptive.header(COOKIE, "manual=1");
        let res = adaptive
            .upgrade(Upgrade::adaptive(PROTO))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.version(),
            if enabled {
                Version::HTTP_2
            } else {
                Version::HTTP_11
            }
        );
        let mut accepted = count_connections(&mut server);
        assert_eq!(accepted(), if enabled { 1 } else { 2 });
        assert_exchange(res, b"ping", b"ping").await;

        // An unknown-length streaming body must stay on HTTP/1 so the body is never dropped.
        if enabled {
            let res = client
                .post(&url)
                .header(CONNECTION, "upgrade, x-hop")
                .header(UPGRADE, "foobar")
                .header("x-hop", "secret")
                .header("x-keep", "1")
                .body(stream_body())
                .upgrade(Upgrade::adaptive(PROTO))
                .send()
                .await
                .unwrap();
            assert_eq!(res.version(), Version::HTTP_11);
            assert_exchange(res, b"ping", b"ping").await;
        }

        let explicit = client
            .request(Method::CONNECT, &url)
            .header("x-keep", "1")
            .upgrade(Upgrade::extended_connect(PROTO))
            .send()
            .await;
        if enabled {
            let response = explicit.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.version(), Version::HTTP_2);
            assert_exchange(response, b"ping", b"ping").await;

            // Explicit HTTP/2 extended CONNECT must reject unknown-length streaming bodies
            // instead of silently dropping them when handing the stream to the tunnel.
            let err = client
                .request(Method::CONNECT, &url)
                .body(stream_body())
                .upgrade(Upgrade::extended_connect(PROTO))
                .send()
                .await
                .unwrap_err();
            assert!(err.is_request(), "{err:?}");
            assert!(
                format!("{err:?}").contains("extended CONNECT does not support a request body"),
                "{err:?}"
            );
        } else {
            assert!(
                format!("{:?}", explicit.unwrap_err())
                    .contains("peer did not enable extended CONNECT")
            );
        }
    }
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn http2_upgrade() {
    let server = server::http_with_config(
        move |req| {
            assert_eq!(req.method(), http::Method::CONNECT);
            assert_eq!(req.version(), http::Version::HTTP_2);

            tokio::spawn(reply(hyper::upgrade::on(req), b"foo=bar", b"bar=foo"));

            async { Ok::<_, std::convert::Infallible>(http::Response::default()) }
        },
        |builder| {
            let mut http2 = builder.http2();
            http2.enable_connect_protocol();
        },
    );

    let res = Client::builder_tokio()
        .http2_only()
        .build()
        .unwrap()
        .request(http::Method::CONNECT, format!("http://{}", server.addr()))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), http::StatusCode::OK);
    assert_eq!(res.version(), http::Version::HTTP_2);
    assert_exchange(res, b"foo=bar", b"bar=foo").await;
}

#[tokio::test]
async fn connect_target_names_default_port() {
    let server = server::http(|req| async move {
        assert_eq!(req.method(), http::Method::CONNECT);
        http::Response::builder()
            .header("x-target", req.uri().to_string())
            .header("x-host", req.headers()[http::header::HOST].clone())
            .body(wreq::Body::default())
            .unwrap()
    });
    // A forward proxy receives the CONNECT target, which must name the elided port.
    let proxy = wreq::Proxy::http(format!("http://{}", server.addr())).unwrap();
    for (builder, version) in [
        (Client::builder_tokio(), http::Version::HTTP_11),
        #[cfg(feature = "http2")]
        (Client::builder_tokio().http2_only(), http::Version::HTTP_2),
    ] {
        let client = builder.proxy(proxy.clone()).build().unwrap();
        // `Uri` accepts a port a u16 cannot hold, which is not an elided one.
        for (authority, target) in [
            ("connect.test", "connect.test:80"),
            ("connect.test:65536", "connect.test:65536"),
        ] {
            let res = client
                .request(http::Method::CONNECT, format!("http://{authority}/"))
                .header(http::header::HOST, authority)
                .send()
                .await
                .unwrap();
            assert_eq!(res.version(), version);
            assert_eq!(res.headers()["x-target"], target);
            // HTTP/1 keeps the caller's Host; multiplexed versions align it with `:authority`.
            let host = match version {
                http::Version::HTTP_2 => target,
                _ => authority,
            };
            assert_eq!(res.headers()["x-host"], host);
        }
    }

    #[cfg(feature = "http2")]
    {
        let client = Client::builder_tokio().proxy(proxy).build().unwrap();
        let mut request = client
            .request(http::Method::CONNECT, "http://connect.test/")
            .version(http::Version::HTTP_11)
            .build()
            .unwrap();
        request
            .extensions_mut()
            .insert(http2::ext::Protocol::from_static("foobar"));
        let error = client.execute(request).await.unwrap_err();
        assert!(format!("{error:?}").contains("UserUnsupportedVersion"));
    }
}

#[cfg(feature = "ws")]
#[tokio::test]
async fn websocket_uses_dedicated_http1_connection() {
    let mut server = server::http(|req| async move {
        match req.headers().get(http::header::SEC_WEBSOCKET_KEY) {
            Some(key) => websocket_handshake(key),
            None => http::Response::default(),
        }
    });
    let addr = server.addr();
    let mut accepted = count_connections(&mut server);

    let client = Client::builder_tokio().no_proxy().build().unwrap();
    let get = || {
        client
            .get(format!("http://{addr}"))
            .version(http::Version::HTTP_11)
            .send()
    };
    get().await.unwrap().bytes().await.unwrap();
    assert_eq!(accepted(), 1);

    // The handshake opens its own socket instead of taking the idle keep-alive one.
    let websocket = client
        .websocket(format!("ws://{addr}"))
        .send()
        .await
        .unwrap()
        .into_websocket()
        .await
        .unwrap();
    assert_eq!(accepted(), 2);
    drop(websocket);

    // The idle connection is still pooled, and the WebSocket socket never joined it.
    get().await.unwrap().bytes().await.unwrap();
    assert_eq!(accepted(), 2);

    let request =
        client
            .get(format!("ws://{addr}"))
            .upgrade(wreq::upgrade::Upgrade::extended_connect(
                wreq::upgrade::Protocol::WEBSOCKET,
            ));
    let websocket = wreq::ws::WebSocketRequestBuilder::new(request)
        .version(http::Version::HTTP_11)
        .send()
        .await
        .unwrap()
        .into_websocket()
        .await
        .unwrap();
    assert_eq!(accepted(), 2);
    drop(websocket);

    // The explicit HTTP/1.1 handshake consumed the idle socket.
    get().await.unwrap().bytes().await.unwrap();
    assert_eq!(accepted(), 3);

    // An explicit dedicated upgrade must leave the idle HTTP/1.1 socket in the pool.
    let request = client
        .get(format!("ws://{addr}"))
        .upgrade(wreq::upgrade::Upgrade::http1());
    let websocket = wreq::ws::WebSocketRequestBuilder::new(request)
        .version(http::Version::HTTP_11)
        .send()
        .await
        .unwrap()
        .into_websocket()
        .await
        .unwrap();
    assert_eq!(accepted(), 4);
    drop(websocket);
    get().await.unwrap().bytes().await.unwrap();
    assert_eq!(accepted(), 4);
}

#[cfg(all(feature = "ws", feature = "http2"))]
#[tokio::test]
async fn websocket_reuses_established_http2_with_extended_connect() {
    use std::{convert::Infallible, error::Error as _};

    use http::{
        Method,
        header::{CONNECTION, SEC_WEBSOCKET_KEY, UPGRADE},
    };

    async fn echo(upgrade: hyper::upgrade::OnUpgrade) {
        echo_websocket(hyper_util::rt::TokioIo::new(upgrade.await.unwrap())).await;
    }

    for enabled in [true, false] {
        let mut server = server::http_with_config(
            |mut req: http::Request<hyper::body::Incoming>| async move {
                let mut res = http::Response::new(wreq::Body::default());
                if req.uri().path() == "/redirect" {
                    *res.status_mut() = http::StatusCode::SEE_OTHER;
                    res.headers_mut()
                        .insert(http::header::LOCATION, "/".parse().unwrap());
                    return Ok::<_, Infallible>(res);
                }
                if req.method() == Method::CONNECT {
                    // RFC 8441 §5: no RFC 6455 key or connection-specific fields.
                    assert_eq!(req.version(), http::Version::HTTP_2);
                    let protocol = req.extensions().get::<hyper::ext::Protocol>().unwrap();
                    assert_eq!(protocol.as_str(), "websocket");
                    for name in [SEC_WEBSOCKET_KEY, UPGRADE, CONNECTION] {
                        assert!(!req.headers().contains_key(name));
                    }
                    tokio::spawn(echo(hyper::upgrade::on(&mut req)));
                } else if let Some(key) = req.headers().get(SEC_WEBSOCKET_KEY) {
                    assert_eq!(req.version(), http::Version::HTTP_11);
                    res = websocket_handshake(key);
                    tokio::spawn(echo(hyper::upgrade::on(&mut req)));
                }
                Ok::<_, Infallible>(res)
            },
            move |builder| {
                if enabled {
                    builder.http2().enable_connect_protocol();
                }
            },
        );
        let client = Client::builder_tokio()
            .http2_only()
            .no_proxy()
            .redirect(wreq::redirect::Policy::default())
            .build()
            .unwrap();
        let ws_url = format!("ws://{}", server.addr());
        let http_url = format!("http://{}", server.addr());
        let mut accepted = count_connections(&mut server);

        // The default WebSocket route does not open an HTTP/2 connection.
        let response = client.websocket(&ws_url).send().await.unwrap();
        assert_eq!(response.version(), http::Version::HTTP_11);
        drop(response);
        assert_eq!(accepted(), 1);

        let response = client.get(&http_url).send().await.unwrap();
        assert_eq!(response.version(), http::Version::HTTP_2);
        response.bytes().await.unwrap();
        assert_eq!(accepted(), 2);

        // The default route reuses the connection only if its peer enabled extended CONNECT.
        let response = client.websocket(&ws_url).send().await.unwrap();
        let expected = if enabled {
            http::Version::HTTP_2
        } else {
            http::Version::HTTP_11
        };
        assert_eq!(response.version(), expected);
        let mut websocket = response.into_websocket().await.unwrap();
        assert_ws_ping(&mut websocket).await;
        assert_eq!(accepted(), if enabled { 2 } else { 3 });

        // The shared connection stays reusable while the tunnel is open.
        let response = client.get(&http_url).send().await.unwrap();
        assert_eq!(response.version(), http::Version::HTTP_2);
        response.bytes().await.unwrap();
        let before = if enabled { 2 } else { 3 };
        assert_eq!(accepted(), before);
        drop(websocket);

        // Explicit HTTP/2 shares this client's group, but has its own on an automatic client:
        // a new connection waits for SETTINGS, and a known refusal fails before sending
        // instead of retrying the same connection.
        let auto = Client::builder_tokio().no_proxy().build().unwrap();
        for client in [&client, &auto, &auto] {
            let result = client
                .websocket(&ws_url)
                .version(http::Version::HTTP_2)
                .send()
                .await;
            if enabled {
                assert_eq!(result.unwrap().version(), http::Version::HTTP_2);
            } else {
                let error = result.unwrap_err();
                let mut source = error.source();
                let mut disabled = false;
                while let Some(error) = source {
                    disabled |= error
                        .to_string()
                        .contains("peer did not enable extended CONNECT");
                    source = error.source();
                }
                assert!(disabled, "{error:?}");
            }
        }
        assert_eq!(accepted(), before + 1);

        // Without a version override, an explicit HTTP/1 upgrade still bypasses warm HTTP/2.
        if enabled {
            let request = client.get(&ws_url).upgrade(wreq::upgrade::Upgrade::http1());
            let response = wreq::ws::WebSocketRequestBuilder::new(request)
                .send()
                .await
                .unwrap();
            assert_eq!(response.version(), http::Version::HTTP_11);
            let websocket = response.into_websocket().await.unwrap();
            assert_eq!(accepted(), before + 2);
            drop(websocket);
        }

        // A 303 keeps the default WebSocket handshake on both HTTP/1.1 and HTTP/2.
        let response = client
            .websocket(format!("{ws_url}/redirect"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.uri().path(), "/");
        assert_eq!(response.version(), expected);
        let mut websocket = response.into_websocket().await.unwrap();
        assert_ws_ping(&mut websocket).await;
    }
}

#[cfg(all(feature = "ws", feature = "http3"))]
#[tokio::test]
async fn websocket_reuses_established_http3_with_extended_connect() {
    use bytes::BytesMut;
    use http::{
        Method, Response, Version,
        header::{CONNECTION, SEC_WEBSOCKET_KEY, UPGRADE},
    };
    use support::h3;
    use wreq::ws::WebSocketResponse;

    /// Echoes text messages on the tunnel of an accepted extended CONNECT. Tungstenite runs on
    /// one end of a pipe whose other end is pumped to and from the request stream.
    async fn echo(stream: h3::RequestStream) {
        let (mut send, mut recv) = stream.split();
        let (io, tunnel) = tokio::io::duplex(4096);
        let (mut reader, mut writer) = tokio::io::split(tunnel);
        let inbound = async move {
            while let Ok(Some(mut data)) = recv.recv_data().await {
                if writer.write_all_buf(&mut data).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        };
        let outbound = async move {
            let mut buf = BytesMut::with_capacity(4096);
            while reader.read_buf(&mut buf).await.is_ok_and(|n| n > 0) {
                if send.send_data(buf.split().freeze()).await.is_err() {
                    break;
                }
            }
            let _ = send.finish().await;
        };
        tokio::join!(inbound, outbound, echo_websocket(io));
    }

    async fn ping(response: WebSocketResponse) {
        assert_eq!(response.version(), Version::HTTP_3);
        let mut websocket = response.into_websocket().await.unwrap();
        assert_ws_ping(&mut websocket).await;
    }

    for enabled in [true, false] {
        let certificate = h3::Certificate::new("localhost");
        let endpoint = h3::endpoint(&certificate, None);
        let server = h3::Server::serve(endpoint, enabled, |request, mut stream| async move {
            stream.send_response(Response::new(())).await.unwrap();
            if request.method() == Method::CONNECT {
                // RFC 9220 §3 follows RFC 8441 §5: no RFC 6455 key or connection-specific fields.
                assert_eq!(
                    request.extensions().get::<http3::ext::Protocol>(),
                    Some(&http3::ext::Protocol::WEBSOCKET)
                );
                for name in [SEC_WEBSOCKET_KEY, UPGRADE, CONNECTION] {
                    assert!(!request.headers().contains_key(name));
                }
                echo(stream).await;
            } else {
                stream.finish().await.unwrap();
            }
        });
        // Nothing listens on TCP, so a fallback to a dedicated HTTP/1.1 connection fails.
        let client = Client::builder_tokio()
            .no_proxy()
            .http3_only()
            .resolve("localhost", server.addr())
            .tls_cert_store(certificate.cert_store())
            .build()
            .unwrap();
        let port = server.addr().port();
        let ws_url = format!("wss://localhost:{port}/chat");
        let http_url = format!("https://localhost:{port}/");

        // The default WebSocket route does not open an HTTP/3 connection.
        let error = client.websocket(&ws_url).send().await.unwrap_err();
        assert!(error.is_connect(), "{error:?}");
        assert_eq!(server.connections(), 0);

        let response = client.get(&http_url).send().await.unwrap();
        assert_eq!(response.version(), Version::HTTP_3);
        response.bytes().await.unwrap();
        assert_eq!(server.connections(), 1);

        // The default route reuses the connection only if its peer enabled extended CONNECT.
        let result = client.websocket(&ws_url).send().await;
        if enabled {
            ping(result.unwrap()).await;

            // A dedicated HTTP/1 handshake must still try TCP, even with HTTP/3 available.
            let request = client.get(&ws_url).upgrade(wreq::upgrade::Upgrade::http1());
            let error = wreq::ws::WebSocketRequestBuilder::new(request)
                .send()
                .await
                .unwrap_err();
            assert!(error.is_connect(), "{error:?}");
        } else {
            let error = result.unwrap_err();
            assert!(error.is_connect(), "{error:?}");
        }
        assert_eq!(server.connections(), 1);

        // Explicit HTTP/3 shares the client's group; a known refusal fails before sending.
        let result = client
            .websocket(&ws_url)
            .version(Version::HTTP_3)
            .send()
            .await;
        if enabled {
            ping(result.unwrap()).await;
        } else {
            let error = format!("{:?}", result.unwrap_err());
            assert!(
                error.contains("peer did not enable extended CONNECT"),
                "{error}"
            );
        }
        assert_eq!(server.connections(), 1);
    }
}

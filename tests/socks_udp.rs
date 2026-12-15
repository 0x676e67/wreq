#![cfg(all(feature = "http3", feature = "socks", feature = "tokio-rt"))]

mod support;

use std::{
    error::Error as StdError,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, Version, header::PROXY_AUTHORIZATION};
use socket2::SockRef;
use support::h3;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use wreq::{Client, ClientBuilder, Proxy, dns, tls::TlsVersion};

const TIMEOUT: Duration = Duration::from_secs(5);

struct Origin {
    server: h3::Server,
    certificate: h3::Certificate,
    requests: mpsc::UnboundedReceiver<Request<()>>,
}

struct SocksProxy {
    addr: SocketAddr,
    associated: mpsc::UnboundedReceiver<()>,
    closed: mpsc::UnboundedReceiver<()>,
    shutdown: Option<oneshot::Sender<bool>>,
    task: JoinHandle<()>,
}

enum Mode {
    Relay {
        origin: SocketAddr,
        remote: bool,
        address: RelayAddress,
        source: Option<Ipv4Addr>,
    },
    Reject,
    Stall,
}

#[derive(Clone, Copy)]
enum RelayAddress {
    Mapped,
    Wildcard,
    Domain,
}

enum RelayLookup {
    Resolve,
    Fail,
    Pending(mpsc::UnboundedSender<oneshot::Receiver<()>>),
}

struct Resolver {
    lookups: Arc<Mutex<Vec<String>>>,
    remote: bool,
    relay: RelayLookup,
}

async fn next<T>(receiver: &mut mpsc::UnboundedReceiver<T>) -> T {
    tokio::time::timeout(TIMEOUT, receiver.recv())
        .await
        .expect("server observation timed out")
        .expect("server stopped before sending its observation")
}

fn address(bytes: &[u8]) -> (String, u16, usize) {
    let (host, end) = match bytes[0] {
        1 => (
            Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4]).to_string(),
            5,
        ),
        3 => {
            let end = 2 + usize::from(bytes[1]);
            (String::from_utf8(bytes[2..end].to_vec()).unwrap(), end)
        }
        4 => (
            Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[1..17]).unwrap()).to_string(),
            17,
        ),
        kind => panic!("unexpected SOCKS address type: {kind}"),
    };
    (
        host,
        u16::from_be_bytes([bytes[end], bytes[end + 1]]),
        end + 2,
    )
}

/// Display messages of `error` and its sources.
fn messages(error: &(dyn StdError + 'static)) -> Vec<String> {
    std::iter::successors(Some(error), |&error| error.source())
        .map(ToString::to_string)
        .collect()
}

/// Counts ERROR events on this thread, which a current-thread test runtime drives.
fn count_errors() -> (Arc<AtomicUsize>, tracing::subscriber::DefaultGuard) {
    let errors = Arc::new(AtomicUsize::new(0));
    let counter = errors.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::ERROR)
        .with_writer(move || {
            counter.fetch_add(1, Ordering::Relaxed);
            io::sink()
        })
        .finish();
    (errors, tracing::subscriber::set_default(subscriber))
}

async fn read_address(stream: &mut TcpStream) {
    let kind = stream.read_u8().await.unwrap();
    let len = match kind {
        1 => 4,
        4 => 16,
        3 => usize::from(stream.read_u8().await.unwrap()),
        kind => panic!("unexpected ASSOCIATE address type: {kind}"),
    };
    let mut bytes = vec![0; len + 2];
    stream.read_exact(&mut bytes).await.unwrap();
}

async fn read_credentials(control: &mut TcpStream) {
    assert_eq!(control.read_u8().await.unwrap(), 5);
    let mut methods = vec![0; usize::from(control.read_u8().await.unwrap())];
    control.read_exact(&mut methods).await.unwrap();
    assert!(methods.contains(&2));
    control.write_all(&[5, 2]).await.unwrap();
    assert_eq!(control.read_u8().await.unwrap(), 1);
    for expected in [b"user".as_slice(), b"pass".as_slice()] {
        let mut value = vec![0; usize::from(control.read_u8().await.unwrap())];
        control.read_exact(&mut value).await.unwrap();
        assert_eq!(value, expected);
    }
}

async fn read_association(control: &mut TcpStream) {
    control.write_all(&[1, 0]).await.unwrap();
    let mut head = [0; 3];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head, [5, 3, 0]);
    read_address(control).await;
}

// ===== impl Origin =====

impl Origin {
    fn new() -> Self {
        let certificate = h3::Certificate::new("origin.test");
        let (sender, requests) = mpsc::unbounded_channel();
        let endpoint = h3::endpoint(&certificate, None);
        let server = h3::Server::serve(endpoint, false, move |request, mut stream| {
            let sender = sender.clone();
            async move {
                if request.uri().path() == "/echo" {
                    assert!(!request.headers().contains_key(PROXY_AUTHORIZATION));
                    assert!(!request.headers().contains_key("x-proxy-only"));
                    return h3::echo(stream).await;
                }
                let stall = request.uri().path() == "/stall";
                sender.send(request).unwrap();
                if stall {
                    std::future::pending::<()>().await;
                }
                stream.send_response(Response::new(())).await.unwrap();
                stream
                    .send_data(Bytes::from_static(b"through socks udp"))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
            }
        });
        Self {
            server,
            certificate,
            requests,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.server.addr()
    }

    fn url(&self) -> String {
        format!("https://origin.test:{}/", self.addr().port())
    }
}

// ===== impl SocksProxy =====

impl SocksProxy {
    async fn new(mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (associated_sender, associated) = mpsc::unbounded_channel();
        let (closed_sender, closed) = mpsc::unbounded_channel();
        let (shutdown, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut control, peer) = listener.accept().await.unwrap();
            read_credentials(&mut control).await;
            if matches!(mode, Mode::Reject) {
                control.write_all(&[1, 1]).await.unwrap();
            } else {
                read_association(&mut control).await;
                associated_sender.send(()).unwrap();
            }

            let mut control_byte = [0];
            if let Mode::Relay {
                origin,
                remote,
                address: relay_address,
                source,
            } = mode
            {
                if let Some(source) = source {
                    assert_eq!(peer.ip(), source);
                }
                let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                upstream.connect(origin).await.unwrap();
                let mut reply = match relay_address {
                    RelayAddress::Mapped => {
                        // An IPv4-mapped relay still requires an IPv4 socket.
                        let mut reply = vec![5, 0, 0, 4];
                        reply.extend_from_slice(&Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
                        reply
                    }
                    // A wildcard BND.ADDR refers to the control connection's peer.
                    RelayAddress::Wildcard => vec![5, 0, 0, 1, 0, 0, 0, 0],
                    RelayAddress::Domain => b"\x05\x00\x00\x03\x0arelay.test".to_vec(),
                };
                reply.extend_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
                control.write_all(&reply).await.unwrap();
                let mut outbound = vec![0; 65535];
                let mut inbound = vec![0; 65535];
                let mut client = None;
                loop {
                    tokio::select! {
                        received = relay.recv_from(&mut outbound) => {
                            let (len, sender) = received.unwrap();
                            if let Some(source) = source {
                                assert_eq!(sender.ip(), source);
                            }
                            if let Some(client) = client {
                                assert_eq!(sender, client, "one association must use one UDP socket");
                            } else {
                                client = Some(sender);
                            }
                            let packet = &outbound[..len];
                            assert_eq!(&packet[..3], &[0, 0, 0]);
                            assert_eq!(packet[3], if remote { 3 } else { 1 });
                            let (host, port, len) = address(&packet[3..]);
                            assert_eq!(host, if remote { "origin.test" } else { "127.0.0.1" });
                            assert_eq!(port, origin.port());
                            upstream.send(&packet[3 + len..]).await.unwrap();
                        }
                        received = upstream.recv(&mut inbound) => {
                            let len = received.unwrap();
                            let mut packet = if matches!(relay_address, RelayAddress::Domain) {
                                b"\x00\x00\x00\x03\x0bORIGIN.TEST".to_vec()
                            } else {
                                vec![0, 0, 0, 1, 127, 0, 0, 1]
                            };
                            packet.extend_from_slice(&origin.port().to_be_bytes());
                            packet.extend_from_slice(&inbound[..len]);
                            relay.send_to(&packet, client.unwrap()).await.unwrap();
                        }
                        received = control.read(&mut control_byte) => {
                            assert_eq!(received.unwrap(), 0);
                            break;
                        }
                        reset = &mut stopped => {
                            if reset == Ok(true) {
                                SockRef::from(&control).set_linger(Some(Duration::ZERO)).unwrap();
                            }
                            break;
                        }
                        accepted = listener.accept() => panic!("unexpected second association: {accepted:?}"),
                    }
                }
            } else {
                assert_eq!(control.read(&mut control_byte).await.unwrap(), 0);
            }
            drop(control);
            closed_sender.send(()).unwrap();
        });
        Self {
            addr,
            associated,
            closed,
            shutdown: Some(shutdown),
            task,
        }
    }

    fn client(
        &self,
        origin: &Origin,
        remote: bool,
        lookups: Arc<Mutex<Vec<String>>>,
    ) -> ClientBuilder {
        let scheme = if remote { "socks5h" } else { "socks5" };
        Client::builder_tokio()
            .no_proxy()
            .http3_only()
            .retry(wreq::retry::Policy::never())
            .dns_resolver(Resolver {
                lookups,
                remote,
                relay: RelayLookup::Resolve,
            })
            .tls_cert_store(origin.certificate.cert_store())
            .proxy(
                Proxy::all(format!("{scheme}://proxy.test:{}", self.addr.port()))
                    .unwrap()
                    .basic_auth("user", "pass"),
            )
            .timeout(TIMEOUT)
    }
}

impl Drop for SocksProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ===== impl Resolver =====

impl dns::Resolve for Resolver {
    fn resolve(&self, name: dns::Name) -> dns::Resolving {
        self.lookups.lock().unwrap().push(name.as_str().to_owned());
        if name.as_str() == "relay.test" {
            return match &self.relay {
                RelayLookup::Resolve => Box::pin(async {
                    // Prefer the control peer's address family and the port from BND.PORT.
                    let addresses = [
                        "[::1]:1".parse().unwrap(),
                        "0.0.0.0:1".parse().unwrap(),
                        "127.0.0.1:1".parse().unwrap(),
                    ];
                    Ok(Box::new(addresses.into_iter()) as dns::Addrs)
                }),
                RelayLookup::Fail => {
                    Box::pin(async { Err(io::Error::other("relay resolution failed").into()) })
                }
                RelayLookup::Pending(sender) => {
                    let sender = sender.clone();
                    Box::pin(async move {
                        let (dropped, receiver) = oneshot::channel();
                        sender.send(receiver).unwrap();
                        let result = std::future::pending().await;
                        drop(dropped);
                        result
                    })
                }
            };
        }
        let allowed =
            name.as_str() == "proxy.test" || (!self.remote && name.as_str() == "origin.test");
        Box::pin(async move {
            if !allowed {
                return Err(io::Error::other(format!("unexpected local lookup: {name}")).into());
            }
            Ok(Box::new(std::iter::once("127.0.0.1:0".parse().unwrap())) as dns::Addrs)
        })
    }
}

#[tokio::test]
async fn socks_udp_races_complete_target_handshakes() {
    struct Targets([SocketAddr; 2]);

    impl dns::Resolve for Targets {
        fn resolve(&self, name: dns::Name) -> dns::Resolving {
            assert_eq!(name.as_str(), "origin.test");
            let addrs: dns::Addrs = Box::new(self.0.into_iter());
            Box::pin(std::future::ready(Ok(addrs)))
        }
    }

    async fn associate(listener: &TcpListener) -> (TcpStream, UdpSocket) {
        let (mut control, _) = listener.accept().await.unwrap();
        read_credentials(&mut control).await;
        read_association(&mut control).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut reply = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
        reply[8..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
        control.write_all(&reply).await.unwrap();
        (control, relay)
    }

    let origin = Origin::new();
    let origin_addr = origin.addr();
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (closed, first_closed) = oneshot::channel();
    let (done, mut stop) = oneshot::channel();
    let proxy = tokio::spawn(async move {
        let (mut first, relay) = associate(&listener).await;
        let mut packet = [0; 2048];
        let (len, _) = relay.recv_from(&mut packet).await.unwrap();
        let (host, port, _) = address(&packet[3..len]);
        assert_eq!((host.as_str(), port), ("127.0.0.1", silent_addr.port()));

        // The first association delivered a target packet; leave its handshake unanswered.
        let (_second, relay) = associate(&listener).await;
        let close_first = async move {
            assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
            closed.send(()).unwrap();
        };
        let forward = async {
            let mut client = None;
            let mut header = [0; 10];
            let capacity = packet.len() - header.len();
            loop {
                tokio::select! {
                    _ = &mut stop => break,
                    received = relay.recv_from(&mut packet[..capacity]) => {
                        let (len, sender) = received.unwrap();
                        if sender == origin_addr {
                            packet.copy_within(..len, header.len());
                            packet[..header.len()].copy_from_slice(&header);
                            relay.send_to(&packet[..len + header.len()], client.unwrap()).await.unwrap();
                        } else {
                            let (host, port, _) = address(&packet[3..len]);
                            assert_eq!((host.as_str(), port), ("127.0.0.1", origin_addr.port()));
                            client = Some(sender);
                            header.copy_from_slice(&packet[..10]);
                            relay.send_to(&packet[header.len()..len], origin_addr).await.unwrap();
                        }
                    }
                }
            }
        };
        tokio::join!(close_first, forward);
    });

    let client = Client::builder_tokio()
        .no_proxy()
        .http3_only()
        .retry(wreq::retry::Policy::never())
        .dns_resolver(Targets([silent_addr, origin_addr]))
        .tls_cert_store(origin.certificate.cert_store())
        .proxy(
            Proxy::all(format!("socks5://{proxy_addr}"))
                .unwrap()
                .basic_auth("user", "pass"),
        )
        .tcp_happy_eyeballs_timeout(Duration::from_millis(20))
        .timeout(TIMEOUT)
        .build()
        .unwrap();
    let response = client.get("https://origin.test/").send().await.unwrap();
    assert_eq!(response.version(), Version::HTTP_3);
    assert_eq!(response.text().await.unwrap(), "through socks udp");
    tokio::time::timeout(TIMEOUT, first_closed)
        .await
        .unwrap()
        .unwrap();
    done.send(()).unwrap();
    proxy.await.unwrap();
}

#[cfg(feature = "compio-rt")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compio_http3_through_socks_udp() {
    let origin = Origin::new();
    let mut proxy = SocksProxy::new(Mode::Relay {
        origin: origin.addr(),
        remote: true,
        address: RelayAddress::Wildcard,
        source: None,
    })
    .await;
    h3::compio_proxy_echoes(
        Proxy::all(format!("socks5h://proxy.test:{}", proxy.addr.port())).unwrap(),
        proxy.addr,
        origin.certificate.cert_store(),
        format!("{}echo", origin.url()),
    );
    next(&mut proxy.associated).await;
    assert_eq!(origin.server.connections(), 1);
}

#[tokio::test]
async fn socks_udp_multiplexes_large_bodies_on_one_association() {
    let origin = Origin::new();
    let mut proxy = SocksProxy::new(Mode::Relay {
        origin: origin.addr(),
        remote: true,
        address: RelayAddress::Wildcard,
        source: None,
    })
    .await;
    let client = proxy.client(&origin, true, Arc::default()).build().unwrap();
    h3::concurrent_echoes(&client, &format!("{}echo", origin.url())).await;
    next(&mut proxy.associated).await;
    assert!(proxy.associated.try_recv().is_err());
    assert_eq!(origin.server.connections(), 1);
}

#[tokio::test]
async fn socks_udp_authentication_dns_and_pool_reuse() {
    // A proxy closing the association is routine and must not be logged as an I/O error.
    let (errors, _logs) = count_errors();
    for (remote, address) in [
        (false, RelayAddress::Mapped),
        (true, RelayAddress::Wildcard),
        (true, RelayAddress::Domain),
    ] {
        let source = cfg!(target_os = "linux").then_some(Ipv4Addr::new(127, 0, 0, 2));
        let mut origin = Origin::new();
        let mut proxy = SocksProxy::new(Mode::Relay {
            origin: origin.addr(),
            remote,
            address,
            source,
        })
        .await;
        let lookups = Arc::new(Mutex::new(Vec::new()));
        let client = proxy
            .client(&origin, remote, lookups.clone())
            .local_address(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
            .build()
            .unwrap();
        for _ in 0..2 {
            let response = client
                .get(origin.url())
                .local_address(source.map(std::net::IpAddr::V4))
                .send()
                .await
                .unwrap();
            assert_eq!(response.version(), Version::HTTP_3);
            assert_eq!(response.text().await.unwrap(), "through socks udp");
            let request = next(&mut origin.requests).await;
            assert_eq!(request.uri().host(), Some("origin.test"));
            assert!(!request.headers().contains_key(PROXY_AUTHORIZATION));
        }
        assert_eq!(origin.server.connections(), 1);
        next(&mut proxy.associated).await;
        assert!(proxy.associated.try_recv().is_err());
        let mut actual = lookups.lock().unwrap().clone();
        actual.sort();
        assert_eq!(
            actual,
            if matches!(address, RelayAddress::Domain) {
                vec!["proxy.test", "relay.test"]
            } else if remote {
                vec!["proxy.test"]
            } else {
                vec!["origin.test", "proxy.test"]
            }
        );

        let mut request = tokio::spawn(
            client
                .post(format!("{}stall", origin.url()))
                .local_address(source.map(std::net::IpAddr::V4))
                .send(),
        );
        let received = tokio::select! {
            received = next(&mut origin.requests) => received,
            result = &mut request => panic!("stalled request completed early: {result:?}"),
        };
        assert_eq!(received.uri().path(), "/stall");
        proxy.shutdown.take().unwrap().send(false).unwrap();
        next(&mut proxy.closed).await;
        (&mut proxy.task).await.unwrap();
        let error = request.await.unwrap().unwrap_err();
        assert!(!error.is_timeout(), "{error:?}");
    }
    assert_eq!(errors.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn socks_udp_authentication_rejection_closes_the_control_connection() {
    let origin = Origin::new();
    let mut proxy = SocksProxy::new(Mode::Reject).await;
    let error = proxy
        .client(&origin, true, Arc::default())
        .build()
        .unwrap()
        .get(origin.url())
        .send()
        .await
        .unwrap_err();
    assert!(error.is_proxy_connect() && !error.is_timeout(), "{error:?}");
    assert!(error.is_proxy_auth(), "{error:?}");
    assert!(messages(&error).contains(&"SOCKS5 authentication error".into()));
    next(&mut proxy.closed).await;
    (&mut proxy.task).await.unwrap();
    assert!(proxy.associated.try_recv().is_err());
}

#[tokio::test]
async fn proxied_http3_errors_name_the_failed_stage() {
    // Nothing listens on this port, so the proxy refuses connections.
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    // Neither the TCP control connection nor the QUIC proxy replies.
    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_addr = stalled.local_addr().unwrap();
    let _silent_udp = std::net::UdpSocket::bind(stalled_addr).unwrap();
    for scheme in ["socks5", "socks5h", "quic"] {
        let lookups = Arc::new(Mutex::new(Vec::new()));
        let client = |builder: ClientBuilder, port: u16| {
            builder
                .no_proxy()
                .http3_only()
                .retry(wreq::retry::Policy::never())
                .dns_resolver(Resolver {
                    lookups: lookups.clone(),
                    remote: scheme != "socks5",
                    relay: RelayLookup::Resolve,
                })
                .proxy(Proxy::all(format!("{scheme}://proxy.test:{port}")).unwrap())
                .timeout(TIMEOUT)
                .build()
                .unwrap()
        };

        // A local configuration error the connector finds costs no proxy setup and is not a
        // proxy error. HTTP/3 requires TLS 1.3, which only the connector checks.
        let error = client(
            Client::builder_tokio().tls_max_version(TlsVersion::TLS_1_2),
            port,
        )
        .get("https://origin.test/")
        .send()
        .await
        .unwrap_err();
        assert!(
            error.is_connect() && !error.is_proxy_connect(),
            "{scheme}: {error:?}"
        );
        assert!(lookups.lock().unwrap().is_empty(), "{scheme}");

        // A refused proxy is not reported as a failed target handshake.
        if scheme != "quic" {
            let error = client(Client::builder_tokio(), port)
                .get("https://origin.test/")
                .send()
                .await
                .unwrap_err();
            let messages = messages(&error);
            assert!(error.is_proxy_connect(), "{scheme}: {error:?}");
            assert!(
                messages.contains(&"SOCKS5 proxy connect error".into()),
                "{scheme}: {messages:?}"
            );
            assert!(
                !messages.iter().any(|message| message.contains("handshake")),
                "{scheme}: {messages:?}"
            );
        }

        let builder = Client::builder_tokio().connect_timeout(Duration::from_millis(300));
        let error = client(builder, stalled_addr.port())
            .get("https://origin.test/")
            .send()
            .await
            .unwrap_err();
        assert!(
            error.is_connect() && error.is_timeout() && !error.is_proxy_connect(),
            "{scheme}: {error:?}"
        );
    }
}

/// A connection timeout that expires once the proxy accepted the control connection, while UDP
/// ASSOCIATE or the target handshake is unanswered, is not a failed proxy dial. Both close the
/// control connection, as cancellation does.
#[tokio::test]
async fn socks_udp_timeout_and_cancellation_close_the_control_connection() {
    let origin = Origin::new();
    for timeout in [true, false] {
        let mut proxy = SocksProxy::new(Mode::Stall).await;
        let mut builder = proxy.client(&origin, true, Arc::default());
        if timeout {
            builder = builder.connect_timeout(Duration::from_secs(1));
        }
        let client = builder.build().unwrap();
        let request = tokio::spawn(client.get(origin.url()).send());
        next(&mut proxy.associated).await;
        if timeout {
            let error = request.await.unwrap().unwrap_err();
            assert!(error.is_connect() && error.is_timeout(), "{error:?}");
        } else {
            request.abort();
            assert!(request.await.unwrap_err().is_cancelled());
        }
        next(&mut proxy.closed).await;
        (&mut proxy.task).await.unwrap();
    }

    // The association opens, but nothing answers the target's Initial packets.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let mut proxy = SocksProxy::new(Mode::Relay {
        origin: silent_addr,
        remote: true,
        address: RelayAddress::Wildcard,
        source: None,
    })
    .await;
    let error = proxy
        .client(&origin, true, Arc::default())
        .connect_timeout(Duration::from_secs(1))
        .build()
        .unwrap()
        .get(format!("https://origin.test:{}/", silent_addr.port()))
        .send()
        .await
        .unwrap_err();
    assert!(
        error.is_connect() && error.is_timeout() && !error.is_proxy_connect(),
        "{error:?}"
    );
    next(&mut proxy.associated).await;
    next(&mut proxy.closed).await;
    (&mut proxy.task).await.unwrap();
}

#[tokio::test]
async fn socks_udp_relay_dns_and_control_connection_share_the_attempt_lifetime() {
    enum End {
        DnsFailure,
        Cancel,
        ControlClosed,
        ControlReset,
    }

    let origin = Origin::new();
    for end in [
        End::DnsFailure,
        End::Cancel,
        End::ControlClosed,
        End::ControlReset,
    ] {
        let mut proxy = SocksProxy::new(Mode::Relay {
            origin: origin.addr(),
            remote: true,
            address: RelayAddress::Domain,
            source: None,
        })
        .await;
        let lookups = Arc::new(Mutex::new(Vec::new()));
        let (sender, mut resolving) = mpsc::unbounded_channel();
        let client = proxy
            .client(&origin, true, lookups.clone())
            .dns_resolver(Resolver {
                lookups: lookups.clone(),
                remote: true,
                relay: if matches!(end, End::DnsFailure) {
                    RelayLookup::Fail
                } else {
                    RelayLookup::Pending(sender)
                },
            })
            .build()
            .unwrap();
        let request = tokio::spawn(client.get(origin.url()).send());
        if matches!(end, End::DnsFailure) {
            let error = request.await.unwrap().unwrap_err();
            assert!(error.is_proxy_connect() && !error.is_timeout(), "{error:?}");
        } else {
            let dropped = next(&mut resolving).await;
            if matches!(end, End::ControlClosed | End::ControlReset) {
                let reset = matches!(end, End::ControlReset);
                proxy.shutdown.take().unwrap().send(reset).unwrap();
                let error = tokio::time::timeout(Duration::from_secs(2), request)
                    .await
                    .expect("control closure must interrupt DNS before the request timeout")
                    .unwrap()
                    .unwrap_err();
                assert!(error.is_proxy_connect() && !error.is_timeout(), "{error:?}");
                if reset {
                    assert!(!error.is_connection_reset(), "{error:?}");
                    assert!(
                        std::iter::successors(error.source(), |&source| source.source())
                            .filter_map(|source| source.downcast_ref::<io::Error>())
                            .any(|source| source.kind() == io::ErrorKind::ConnectionReset),
                        "{error:?}"
                    );
                }
            } else {
                request.abort();
                assert!(request.await.unwrap_err().is_cancelled());
            }
            assert!(
                tokio::time::timeout(TIMEOUT, dropped)
                    .await
                    .expect("the pending DNS future was retained after the attempt ended")
                    .is_err()
            );
        }
        next(&mut proxy.closed).await;
        (&mut proxy.task).await.unwrap();
        assert_eq!(*lookups.lock().unwrap(), ["proxy.test", "relay.test"]);
    }
}

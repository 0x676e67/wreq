//! Drives a client through a [`TlsConnector`] implemented outside the crate.

#[allow(dead_code)]
#[path = "support/tls_cert.rs"]
mod tls_cert;

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
};

use btls::{
    pkey::{PKey, Private},
    ssl::{AlpnError, Ssl, SslAcceptor, SslConnector, SslMethod},
    x509::X509,
};
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_btls::SslStream;
use wreq::{
    Client, Emulation, Proxy, Version,
    tls::{AlpnProtocol, TlsConnector, TlsInfo, TlsOptions, TlsPeer},
};

/// What a connector was asked for: the host, the ALPN protocols and whether it is a proxy.
type Peer = (String, Vec<&'static [u8]>, bool);

/// A BoringSSL connector that records each peer and offers `offer`, or else the peer's ALPN list.
#[derive(Clone)]
struct TestConnector {
    ssl: SslConnector,
    offer: Option<&'static [u8]>,
    peers: Arc<Mutex<Vec<Peer>>>,
}

impl TestConnector {
    fn new(root: &X509) -> TestConnector {
        let mut ssl = SslConnector::builder(SslMethod::tls()).unwrap();
        ssl.cert_store_mut().add_cert(root.clone()).unwrap();
        TestConnector {
            ssl: ssl.build(),
            offer: None,
            peers: Arc::default(),
        }
    }

    fn peers(&self) -> Vec<Peer> {
        std::mem::take(&mut self.peers.lock().unwrap())
    }
}

impl<Io> TlsConnector<Io> for TestConnector
where
    Io: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    type Connection = SslStream<Io>;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    async fn connect(&self, io: Io, peer: TlsPeer<'_>) -> Result<Self::Connection, Self::Error> {
        let alpn: Vec<_> = peer
            .alpn_protocols()
            .iter()
            .map(AlpnProtocol::as_bytes)
            .collect();
        let wire = match self.offer {
            Some(offer) => offer.to_vec(),
            None => alpn
                .iter()
                .flat_map(|name| [&[name.len() as u8], *name].concat())
                .collect(),
        };
        self.peers
            .lock()
            .unwrap()
            .push((peer.host().to_owned(), alpn, peer.is_proxy()));

        let mut ssl = self.ssl.configure()?;
        if !wire.is_empty() {
            ssl.set_alpn_protos(&wire)?;
        }
        let mut stream = SslStream::new(ssl.into_ssl(peer.host())?, io)?;
        Pin::new(&mut stream).connect().await?;
        Ok(stream)
    }

    fn negotiated_alpn(stream: &Self::Connection) -> Option<&[u8]> {
        stream.ssl().selected_alpn_protocol()
    }

    fn peer_certificate_chain(stream: &Self::Connection) -> Option<Vec<Vec<u8>>> {
        let chain = stream.ssl().peer_cert_chain()?;
        chain.iter().map(|cert| cert.to_der().ok()).collect()
    }
}

/// Accepts TLS connections that select `h2` or `http/1.1`.
fn accept_tls<F, Fut>(cert: &X509, key: &PKey<Private>, serve: F) -> SocketAddr
where
    F: Fn(SslStream<TcpStream>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_certificate(cert).unwrap();
    acceptor.set_private_key(key).unwrap();
    acceptor.set_alpn_select_callback(|_, client| {
        btls::ssl::select_next_proto(b"\x02h2\x08http/1.1", client).ok_or(AlpnError::NOACK)
    });
    let acceptor = acceptor.build();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let ssl = Ssl::new(acceptor.context()).unwrap();
            let mut stream = SslStream::new(ssl, tcp).unwrap();
            if Pin::new(&mut stream).accept().await.is_ok() {
                tokio::spawn(serve(stream));
            }
        }
    });
    addr
}

/// Serves HTTP/1 and HTTP/2 over TLS.
fn serve(cert: &X509, key: &PKey<Private>) -> SocketAddr {
    accept_tls(cert, key, |stream| async move {
        let service = service_fn(|_: Request<Incoming>| async {
            Ok::<_, hyper::Error>(Response::new(Full::<bytes::Bytes>::from("hello")))
        });
        let _ = auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await;
    })
}

/// Serves CONNECT over TLS, and answers any other request itself.
fn serve_https_proxy(cert: &X509, key: &PKey<Private>) -> SocketAddr {
    accept_tls(cert, key, |stream| async move {
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            if stream.read_line(&mut request).await.unwrap_or(0) == 0 {
                return;
            }
        }
        let Some(target) = request.strip_prefix("CONNECT ") else {
            let response = b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nproxied";
            let _ = stream.write_all(response).await;
            return;
        };
        let port = target
            .split(' ')
            .next()
            .unwrap()
            .rsplit(':')
            .next()
            .unwrap();
        let mut upstream = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    })
}

fn test_cert() -> (X509, PKey<Private>) {
    tls_cert::self_signed("wreq.test", [127, 0, 0, 1].into())
}

const HTTP1: &[u8] = b"http/1.1";

const DEFAULT_ALPN: &[&[u8]] = if cfg!(feature = "http2") {
    &[b"h2", HTTP1]
} else {
    &[HTTP1]
};

const DEFAULT_VERSION: Version = if cfg!(feature = "http2") {
    Version::HTTP_2
} else {
    Version::HTTP_11
};

#[tokio::test]
async fn handshakes_go_through_the_connector() {
    let (cert, key) = test_cert();
    let addr = serve(&cert, &key);
    let url = format!("https://wreq.test:{}/", addr.port());
    let connector = TestConnector::new(&cert);
    let client = Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .tls_connector(connector.clone())
        .tls_info(true)
        .build()
        .unwrap();

    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.version(), DEFAULT_VERSION);
    let info = response.extensions().get::<TlsInfo>().unwrap();
    assert_eq!(info.peer_certificate().unwrap(), cert.to_der().unwrap());
    assert_eq!(response.text().await.unwrap(), "hello");
    let peer = ("wreq.test".to_owned(), DEFAULT_ALPN.to_vec(), false);
    assert_eq!(connector.peers(), [peer]);

    // A pinned version narrows the list.
    let pinned = client.get(&url).version(Version::HTTP_11).send().await;
    assert_eq!(pinned.unwrap().version(), Version::HTTP_11);
    let peer = ("wreq.test".to_owned(), vec![HTTP1], false);
    assert_eq!(connector.peers(), [peer]);

    // The connector, not the client, decides whether the server certificate is trusted.
    let (other, _) = test_cert();
    let untrusting = Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .tls_connector(TestConnector::new(&other))
        .build()
        .unwrap();
    let error = untrusting.get(&url).send().await.unwrap_err();
    assert!(error.is_connect(), "{error:?}");
}

#[tokio::test]
async fn proxy_handshakes_are_marked_and_offer_no_alpn() {
    let (cert, key) = test_cert();
    let addr = serve(&cert, &key);
    let proxy = serve_https_proxy(&cert, &key);
    let connector = TestConnector::new(&cert);
    let client = Client::builder()
        .proxy(Proxy::all(format!("https://{proxy}")).unwrap())
        .tls_connector(connector.clone())
        .build()
        .unwrap();
    let hop = ("127.0.0.1".to_owned(), vec![], true);

    // The test proxy only reads the port, so `wreq.test` needs no resolution here.
    let url = format!("https://wreq.test:{}/", addr.port());
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.version(), DEFAULT_VERSION);
    let target = ("wreq.test".to_owned(), DEFAULT_ALPN.to_vec(), false);
    assert_eq!(connector.peers(), [hop.clone(), target]);

    // A plain target is forwarded over the proxy connection, whatever version it pins.
    let forwarded = client.get("http://wreq.test/").version(Version::HTTP_11);
    assert_eq!(
        forwarded.send().await.unwrap().text().await.unwrap(),
        "proxied"
    );
    assert_eq!(connector.peers(), [hop]);
}

#[tokio::test]
async fn a_protocol_the_client_cannot_use_fails_the_handshake() {
    let (cert, key) = test_cert();
    let addr = serve(&cert, &key);
    let mut connector = TestConnector::new(&cert);
    connector.offer = Some(b"\x02h2");
    let client = Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .http1_only()
        .tls_connector(connector)
        .build()
        .unwrap();

    let url = format!("https://wreq.test:{}/", addr.port());
    let error = client.get(&url).send().await.unwrap_err();
    assert!(format!("{error:?}").contains("ALPN protocol"), "{error:?}");
}

#[test]
fn built_in_tls_settings_conflict_with_the_connector() {
    let (cert, _) = test_cert();
    let builder = || Client::builder().tls_connector(TestConnector::new(&cert));

    let options = builder().tls_options(TlsOptions::default()).build();
    let error = options.err().unwrap();
    assert!(error.is_builder());
    assert!(format!("{error:?}").contains("tls_options"), "{error:?}");
    let error = builder().tls_verify(false).build().err().unwrap();
    assert!(format!("{error:?}").contains("tls_verify"), "{error:?}");
}

#[tokio::test]
async fn request_tls_options_use_the_built_in_backend() {
    let (cert, key) = test_cert();
    let addr = serve(&cert, &key);
    let connector = TestConnector::new(&cert);
    let client = Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .tls_connector(connector.clone())
        .build()
        .unwrap();
    let url = format!("https://wreq.test:{}/", addr.port());
    client.get(&url).send().await.unwrap();
    assert_eq!(connector.peers().len(), 1);

    // Only the connector trusts the test certificate.
    let options = Emulation::builder()
        .tls_options(TlsOptions::default())
        .build(Default::default());
    let error = client.get(&url).emulation(options).send().await;
    assert!(error.unwrap_err().is_connect());
    assert!(connector.peers().is_empty());
}

#[tokio::test]
async fn an_emulation_brings_its_own_connector() {
    let (cert, key) = test_cert();
    let addr = serve(&cert, &key);
    let connector = TestConnector::new(&cert);
    let emulation = Emulation::builder()
        .tls_connector(connector.clone())
        .build(Default::default());
    let builder = || Client::builder().no_proxy().resolve("wreq.test", addr);
    let url = format!("https://wreq.test:{}/", addr.port());

    // On a request it replaces BoringSSL, which does not trust the test certificate.
    let client = builder().build().unwrap();
    let response = client.get(&url).emulation(emulation.clone()).send().await;
    response.unwrap().bytes().await.unwrap();
    assert_eq!(connector.peers().len(), 1);
    let error = client.get(&url).send().await.unwrap_err();
    assert!(error.is_connect(), "{error:?}");
    assert!(connector.peers().is_empty());

    // On a client it is the default.
    let client = builder().emulation(emulation.clone()).build().unwrap();
    client.get(&url).send().await.unwrap();
    assert_eq!(connector.peers().len(), 1);

    // The connector would ignore how the client was told to verify certificates.
    let client = builder().tls_verify(false).build().unwrap();
    let error = client.get(&url).emulation(emulation).send().await;
    let error = error.unwrap_err();
    assert!(error.is_builder(), "{error:?}");
    assert!(format!("{error:?}").contains("tls_verify"), "{error:?}");
}

#[path = "support/tls_cert.rs"]
mod tls_cert;

use std::{
    error::Error as _,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, OnceLock, mpsc},
};

use btls::{
    pkey::{PKey, Private},
    ssl::Ssl,
    x509::X509,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use wreq::{
    Client,
    tls::trust::{CertStore, TlsVerifyContext, TlsVerifyDecision},
};

async fn serve(cert: &X509, key: &PKey<Private>) -> SocketAddr {
    let acceptor = tls_cert::acceptor(cert, key);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    start_tls_server(listener, acceptor)
}

fn start_tls_server(listener: TcpListener, acceptor: btls::ssl::SslAcceptor) -> SocketAddr {
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let ssl = Ssl::new(acceptor.context()).unwrap();
            let mut stream = tokio_btls::SslStream::new(ssl, tcp).unwrap();
            tokio::spawn(async move {
                if Pin::new(&mut stream).accept().await.is_ok() {
                    let mut buf = [0; 1024];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                        .await;
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn verify_host_overrides_uri_host() {
    let (cert, key) = tls_cert::self_signed("wreq.test", [192, 0, 2, 1].into());
    let der = cert.to_der().unwrap();
    let url = format!("https://{}/", serve(&cert, &key).await);

    let (tx, rx) = mpsc::channel();
    let get = |host: &'static str| {
        let store = CertStore::builder()
            .add_der_cert(&der)
            .verify_host(host)
            .build()
            .unwrap();
        let tx = tx.clone();
        let client = Client::builder()
            .tls_cert_store(store)
            .tls_verify_hostname(false)
            .tls_verify_callback(move |ctx| {
                let _ = tx.send(ctx.host().to_owned());
                TlsVerifyDecision::UseDefault
            })
            .no_proxy()
            .build()
            .unwrap();
        client.get(&url).send()
    };

    // The URI names 127.0.0.1, which the certificate does not cover.
    assert!(get("wreq.test").await.unwrap().status().is_success());
    assert!(get("192.0.2.1").await.unwrap().status().is_success());
    assert!(get("other.test").await.is_err());
    assert_eq!(rx.try_iter().collect::<Vec<_>>(), ["127.0.0.1"; 3]);
}

async fn send(builder: wreq::ClientBuilder, url: &str) -> wreq::Result<wreq::Response> {
    builder.no_proxy().build().unwrap().get(url).send().await
}

fn assert_verification_failure(result: wreq::Result<wreq::Response>) {
    let error = result.unwrap_err();
    assert!(
        format!("{error:?}").contains("CERTIFICATE_VERIFY_FAILED"),
        "{error:?}"
    );
}

#[tokio::test]
async fn ca_issued_certificate_verifies_over_tls13() {
    use btls::ssl::{SslAcceptor, SslMethod, SslVersion};

    // Issued by LOCALHOST_CA for localhost and 127.0.0.1.
    const LOCALHOST_CERT: &[u8] = include_bytes!("support/localhost.cert");
    const LOCALHOST_KEY: &[u8] = include_bytes!("support/localhost.key");
    const LOCALHOST_CA: &[u8] = include_bytes!("support/localhost-ca.cert");

    let cert = X509::from_der(LOCALHOST_CERT).unwrap();
    let key = PKey::private_key_from_der(LOCALHOST_KEY).unwrap();
    let acceptor = || {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder.set_certificate(&cert).unwrap();
        builder.set_private_key(&key).unwrap();
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        builder
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://{}/",
        start_tls_server(listener, acceptor().build())
    );

    assert_verification_failure(send(Client::builder(), &url).await);
    let store = CertStore::builder()
        .add_der_cert(LOCALHOST_CA)
        .build()
        .unwrap();
    let response = send(Client::builder().tls_cert_store(store.clone()), &url)
        .await
        .unwrap();
    assert!(response.status().is_success());

    // The server only sent the leaf. The root came from the client's trust store.
    let (tx, rx) = mpsc::channel();
    let builder = Client::builder()
        .tls_cert_store(store)
        .tls_verify_callback(|_| TlsVerifyDecision::Reject)
        .tls_verify_callback(move |ctx| {
            let chain = ctx.peer_certificate_chain().collect::<Vec<_>>();
            let _ = tx.send((ctx.verify_result().is_ok(), ctx.peer_certificate(), chain));
            TlsVerifyDecision::UseDefault
        });
    assert!(send(builder, &url).await.unwrap().status().is_success());
    let (verified, leaf, chain) = rx.try_recv().unwrap();
    assert!(verified);
    assert_eq!(leaf.to_der().unwrap(), LOCALHOST_CERT);
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0].to_der().unwrap(), LOCALHOST_CERT);
    assert!(rx.try_recv().is_err());

    // Sending the root makes it visible to the callback, but doesn't establish trust.
    let mut server = acceptor();
    server
        .add_extra_chain_cert(X509::from_der(LOCALHOST_CA).unwrap())
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", start_tls_server(listener, server.build()));
    let (tx, rx) = mpsc::channel();
    let builder = Client::builder().tls_verify_callback(move |ctx| {
        let untrusted = ctx
            .verify_result()
            .is_err_and(|err| err.is_untrusted_issuer());
        let chain = ctx.peer_certificate_chain().collect::<Vec<_>>();
        let _ = tx.send((untrusted, chain));
        TlsVerifyDecision::UseDefault
    });
    assert_verification_failure(send(builder, &url).await);
    let (untrusted, chain) = rx.try_recv().unwrap();
    assert!(untrusted);
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].to_der().unwrap(), LOCALHOST_CERT);
    assert_eq!(chain[1].to_der().unwrap(), LOCALHOST_CA);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn verify_callback_reads_the_current_policy_on_each_handshake() {
    let (cert, key) = tls_cert::self_signed("wreq.test", [127, 0, 0, 1].into());
    let addr = serve(&cert, &key).await;
    let url = format!("https://other.test:{}/", addr.port());
    let der = cert.to_der().unwrap();
    let (other_cert, other_key) = tls_cert::self_signed("second.test", addr.ip());
    let other_addr = serve(&other_cert, &other_key).await;
    let store = CertStore::from_der_certs([&der, &other_cert.to_der().unwrap()]).unwrap();
    let allowed = Arc::new(OnceLock::<Vec<u8>>::new());
    let client = Client::builder()
        .no_proxy()
        .resolve("other.test", addr)
        .tls_sni(false)
        .tls_cert_store(store)
        .tls_verify_callback({
            let allowed = allowed.clone();
            move |ctx| {
                if ctx.host() == "other.test"
                    && ctx.verify_result().is_err_and(|err| err.is_name_mismatch())
                    && let Some(expected) = allowed.get()
                    && ctx
                        .peer_certificate()
                        .to_der()
                        .is_ok_and(|actual| &actual == expected)
                {
                    return TlsVerifyDecision::Accept;
                }
                TlsVerifyDecision::UseDefault
            }
        })
        .build()
        .unwrap();
    assert_verification_failure(client.get(&url).send().await);
    allowed.set(der).unwrap();
    assert!(client.get(&url).send().await.unwrap().status().is_success());

    // Same host and name mismatch, different certificate.
    let other_url = format!("https://other.test:{}/", other_addr.port());
    assert_verification_failure(client.get(other_url).send().await);
}

#[tokio::test]
async fn verify_callback_reports_certificate_validity_errors() {
    use btls::asn1::Asn1Time;

    for (start, end, expired) in [
        (Asn1Time::from_unix(0), Asn1Time::from_unix(86400), true),
        (
            Asn1Time::days_from_now(1),
            Asn1Time::days_from_now(2),
            false,
        ),
    ] {
        let (cert, key) = tls_cert::self_signed_with_validity(
            "wreq.test",
            [127, 0, 0, 1].into(),
            start.unwrap(),
            end.unwrap(),
        );
        let url = format!("https://{}/", serve(&cert, &key).await);
        let (tx, rx) = mpsc::channel();
        let builder = Client::builder()
            .tls_cert_store(CertStore::from_der_certs([&cert.to_der().unwrap()]).unwrap())
            .tls_verify_callback(move |ctx| {
                if let Err(err) = ctx.verify_result() {
                    let _ = tx.send((err.is_expired(), err.is_not_yet_valid()));
                }
                TlsVerifyDecision::UseDefault
            });
        assert_verification_failure(send(builder, &url).await);
        assert_eq!(rx.try_recv().unwrap(), (expired, !expired));
    }
}

#[tokio::test]
async fn verify_callback_can_reject_a_trusted_peer() {
    let (cert, key) = tls_cert::self_signed("wreq.test", [127, 0, 0, 1].into());
    let url = format!("https://{}/", serve(&cert, &key).await);
    let store = CertStore::from_der_certs([&cert.to_der().unwrap()]).unwrap();
    let (tx, rx) = mpsc::channel();
    let builder = Client::builder()
        .tls_cert_store(store)
        .tls_verify_callback(move |ctx| {
            let _ = tx.send(ctx.verify_result().is_ok());
            TlsVerifyDecision::Reject
        });
    let err = send(builder, &url).await.unwrap_err();
    assert!(err.is_connect(), "{err:?}");
    let mut causes = std::iter::successors(err.source(), |&source| source.source());
    assert!(
        causes.any(|cause| cause.to_string().contains("verification callback rejected")),
        "{err:?}"
    );
    assert!(causes.any(|cause| cause.is::<btls::ssl::Error>()));
    assert!(rx.try_recv().unwrap());
    assert_verification_failure(Err(err));

    let (tx, rx) = mpsc::channel();
    let reject = move |_: TlsVerifyContext<'_>| {
        let _ = tx.send(());
        TlsVerifyDecision::Reject
    };
    let builder = Client::builder()
        .tls_verify(false)
        .tls_verify_callback(reject.clone());
    assert!(send(builder, &url).await.unwrap().status().is_success());
    let builder = Client::builder()
        .tls_verify_callback(reject)
        .tls_verify(false);
    assert!(send(builder, &url).await.unwrap().status().is_success());
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn verify_callback_runs_only_on_a_full_handshake() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use wreq::tls::TlsOptions;

    let (cert, key) = tls_cert::self_signed("wreq.test", [127, 0, 0, 1].into());
    let acceptor = tls_cert::acceptor(&cert, &key);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        // Serve two requests on one connection, then resume the session on a new one.
        for resumed in [false, true] {
            let (tcp, _) = listener.accept().await.unwrap();
            let ssl = Ssl::new(acceptor.context()).unwrap();
            let mut stream = tokio_btls::SslStream::new(ssl, tcp).unwrap();
            Pin::new(&mut stream).accept().await.unwrap();
            assert_eq!(stream.ssl().session_reused(), resumed);
            let mut reader = BufReader::new(stream);
            if !resumed {
                read_request(&mut reader).await;
                reader
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
            read_request(&mut reader).await;
            reader
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
    });

    async fn read_request(reader: &mut (impl AsyncBufReadExt + Unpin)) {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert_ne!(reader.read_until(b'\n', &mut request).await.unwrap(), 0);
        }
    }

    let (tx, rx) = mpsc::channel();
    let client = Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .tls_cert_store(CertStore::from_der_certs([&cert.to_der().unwrap()]).unwrap())
        .tls_options(TlsOptions::builder().pre_shared_key(true).build())
        .tls_verify_callback(move |_| {
            let _ = tx.send(());
            TlsVerifyDecision::UseDefault
        })
        .build()
        .unwrap();
    for _ in 0..3 {
        assert!(client.get(&url).send().await.unwrap().status().is_success());
    }
    server.await.unwrap();
    assert_eq!(rx.try_iter().count(), 1);
}

#[tokio::test]
async fn self_signed_certificate_requires_explicit_trust() {
    use wreq::tls::TlsInfo;

    let (cert, key) = tls_cert::self_signed("wreq.test", [127, 0, 0, 1].into());
    let addr = serve(&cert, &key).await;
    let url = format!("https://{addr}/");

    assert_verification_failure(send(Client::builder(), &url).await);
    assert_verification_failure(send(Client::builder().tls_verify_hostname(false), &url).await);

    let builder = Client::builder().tls_verify(false).tls_info(true);
    let response = send(builder, &url).await.unwrap();
    assert!(response.status().is_success());
    let peer_cert = response
        .extensions()
        .get::<TlsInfo>()
        .and_then(TlsInfo::peer_certificate)
        .unwrap();
    assert_eq!(peer_cert, cert.to_der().unwrap().as_slice());

    let response = send(Client::builder().tls_verify(false), &url)
        .await
        .unwrap();
    assert!(response.extensions().get::<TlsInfo>().is_none());

    let store = CertStore::builder()
        .add_der_cert(peer_cert)
        .build()
        .unwrap();
    let named = |host: &'static str| {
        Client::builder()
            .resolve(host, addr)
            .tls_cert_store(store.clone())
    };
    let port = addr.port();
    let response = send(named("wreq.test"), &format!("https://wreq.test:{port}/"))
        .await
        .unwrap();
    assert!(response.status().is_success());
    let wrong_host = format!("https://other.test:{port}/");
    assert_verification_failure(send(named("other.test"), &wrong_host).await);
    let response = send(named("other.test").tls_verify_hostname(false), &wrong_host)
        .await
        .unwrap();
    assert!(response.status().is_success());

    // Both certificates cover loopback, but the trust store contains only the first.
    let (other_cert, other_key) = tls_cert::self_signed("wreq.test", addr.ip());
    let other_addr = serve(&other_cert, &other_key).await;
    let other_url = format!("https://{other_addr}/");
    assert_verification_failure(send(Client::builder().tls_cert_store(store), &other_url).await);
}

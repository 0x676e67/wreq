#![cfg(feature = "tokio-rt")]

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use wreq::Client;

async fn handshake_error(reply: Option<&[u8]>) -> wreq::Error {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = Client::builder().no_proxy().build().unwrap();

    let serve = async {
        let (mut stream, _) = listener.accept().await.unwrap();

        // Read the first TLS record before replying or closing the connection.
        let mut header = [0; 5];
        stream.read_exact(&mut header).await.unwrap();

        let len = u16::from_be_bytes([header[3], header[4]]);
        let mut record = vec![0; usize::from(len)];
        stream.read_exact(&mut record).await.unwrap();

        if let Some(reply) = reply {
            stream.write_all(reply).await.unwrap();
        }
    };

    let request = client.get(format!("https://{addr}/")).send();
    let (response, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(request, serve)
    })
    .await
    .expect("TLS handshake timed out");

    response.unwrap_err()
}

#[tokio::test]
async fn handshake_protocol_error_is_tls_error() {
    const HANDSHAKE_FAILURE: &[u8] = b"\x15\x03\x03\x00\x02\x02\x28";
    const HTTP_RESPONSE: &[u8] = b"HTTP/1.1 400 Bad Request\r\n\r\n";

    for reply in [HANDSHAKE_FAILURE, HTTP_RESPONSE] {
        let err = handshake_error(Some(reply)).await;

        assert!(err.is_connect(), "{err:?}");
        assert!(err.is_tls(), "{err:?}");
    }
}

#[tokio::test]
async fn connection_lost_during_handshake_is_not_tls_error() {
    let err = handshake_error(None).await;

    assert!(err.is_connect(), "{err:?}");
    assert!(!err.is_tls(), "{err:?}");
}

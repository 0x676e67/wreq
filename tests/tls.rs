#![cfg(feature = "tokio-rt")]

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

async fn handshake_error(reply: &'static [u8]) -> wreq::Error {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut header = [0; 5];
            stream.read_exact(&mut header).await.unwrap();
            let mut hello = vec![0; u16::from_be_bytes([header[3], header[4]]).into()];
            stream.read_exact(&mut hello).await.unwrap();
            stream.write_all(reply).await.unwrap();
        }
    });

    wreq::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("https://{addr}/"))
        .send()
        .await
        .unwrap_err()
}

#[tokio::test]
async fn failed_handshake_is_tls_error() {
    let alert = b"\x15\x03\x03\x00\x02\x02\x28";
    for reply in [&alert[..], b"HTTP/1.1 400 Bad Request\r\n\r\n"] {
        let err = handshake_error(reply).await;
        assert!(err.is_tls() && err.is_connect(), "{err:?}");
    }
}

#[tokio::test]
async fn connection_lost_during_handshake_is_not_tls_error() {
    let err = handshake_error(b"").await;
    assert!(err.is_connect() && !err.is_tls(), "{err:?}");
}

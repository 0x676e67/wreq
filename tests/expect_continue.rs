use std::time::{Duration, Instant};

use http::{StatusCode, header::EXPECT};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use wreq::{Client, RequestBuilder};

const BODY: &str = "hello";
const LONG: Duration = Duration::from_secs(30);
const QUIET: Duration = Duration::from_millis(200);
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    (listener, url)
}

fn post(url: &str) -> RequestBuilder {
    Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(url)
        .body(BODY)
}

async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap().to_ascii_lowercase()
}

async fn read_body(stream: &mut TcpStream) {
    let mut body = [0; BODY.len()];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(body, BODY.as_bytes());
}

#[tokio::test]
async fn sends_body_after_continue() {
    let (listener, url) = listen().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let head = read_head(&mut stream).await;
        assert!(head.contains("content-length: 5\r\n"), "{head}");
        assert!(timeout(QUIET, stream.read_u8()).await.is_err());

        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .unwrap();
        read_body(&mut stream).await;
        stream.write_all(OK).await.unwrap();
    });

    let res = timeout(
        LONG / 3,
        post(&url)
            .header(EXPECT, "100-continue")
            .expect_continue_timeout(LONG)
            .send(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    server.await.unwrap();
}

#[tokio::test]
async fn sends_body_after_timeout() {
    let (listener, url) = listen().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_head(&mut stream).await;
        let start = Instant::now();
        read_body(&mut stream).await;
        assert!(start.elapsed() >= QUIET / 2);
        stream.write_all(OK).await.unwrap();
    });

    let client = Client::builder()
        .no_proxy()
        .expect_continue_timeout(QUIET)
        .build()
        .unwrap();
    let res = client
        .post(&url)
        .header(EXPECT, "100-continue")
        .body(BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    server.await.unwrap();
}

#[tokio::test]
async fn final_response_keeps_body_unsent() {
    let (listener, url) = listen().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 6\r\n\r\nsor")
            .await
            .unwrap();
        tokio::time::sleep(QUIET).await;
        stream.write_all(b"ry!").await.unwrap();

        let mut rest = Vec::new();
        timeout(LONG / 3, stream.read_to_end(&mut rest))
            .await
            .expect("connection should close")
            .unwrap();
        assert!(rest.is_empty());
    });

    let res = post(&url)
        .header(EXPECT, "100-continue")
        .expect_continue_timeout(LONG)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::EXPECTATION_FAILED);
    assert_eq!(res.text().await.unwrap(), "sorry!");
    server.await.unwrap();
}

#[tokio::test]
async fn ignored_without_expect_header() {
    let (listener, url) = listen().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_head(&mut stream).await;
        read_body(&mut stream).await;
        stream.write_all(OK).await.unwrap();
    });

    let res = timeout(LONG / 3, post(&url).expect_continue_timeout(LONG).send())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    server.await.unwrap();
}

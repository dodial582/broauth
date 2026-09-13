//! The coordinator's HTTP server must not let a client hold a connection - and
//! the task serving it - for free.
//!
//! Measured live before this test existed: against `broauth-server` on :8080,
//! a connection that sent a partial header block and stopped, and a keep-alive
//! connection left idle after one request, were both still open after 75 s.
//! `axum::serve` builds hyper's connection builder without a timer, and hyper's
//! `header_read_timeout` does nothing without one.
//!
//! Every probe here opens a real TCP connection to a real `serve::run` and
//! misbehaves the way a slowloris client does. The first test is a parity
//! guard: the server still answers, and still hands handlers the real peer
//! address the rate limiter keys on.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::extract::ConnectInfo;
use axum::routing::{get, post};
use axum::{Json, Router};
use broauth_server::serve::{BODY_READ_TIMEOUT, HEADER_READ_TIMEOUT, IDLE_CONNECTION_TIMEOUT};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Slack on top of each limit before a probe declares the connection held open.
const MARGIN: Duration = Duration::from_secs(5);

async fn start_server() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let app = Router::new()
        .route(
            "/peer",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
        )
        .route(
            "/echo",
            post(|Json(body): Json<serde_json::Value>| async move { Json(body) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(broauth_server::serve::run(listener, app, async move {
        let _ = stopped.await;
    }));
    (addr, stop)
}

/// Reads until the server closes the connection, or `limit` passes with it
/// still open. Response bytes (a 408, say) are read and discarded: only the
/// close counts.
async fn closed_within(stream: &mut TcpStream, limit: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut buf = [0u8; 4096];
    loop {
        let remaining = limit.checked_sub(started.elapsed())?;
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Err(_) => return None,
            Ok(Ok(0)) | Ok(Err(_)) => return Some(started.elapsed()),
            Ok(Ok(_)) => continue,
        }
    }
}

#[tokio::test]
async fn the_server_answers_and_passes_handlers_the_real_peer_address() {
    let (addr, _stop) = start_server().await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /peer HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.ends_with("127.0.0.1"),
        "handler must see the real peer: {response}"
    );
}

#[tokio::test]
async fn a_client_that_never_finishes_its_headers_is_disconnected() {
    let (addr, _stop) = start_server().await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /peer HTTP/1.1\r\nHost: test\r\nX-Slowloris: ")
        .await
        .unwrap();
    let closed = closed_within(&mut stream, HEADER_READ_TIMEOUT + MARGIN).await;
    let elapsed = closed.unwrap_or_else(|| {
        panic!(
            "a connection that never finished its headers was still open after {:?}",
            HEADER_READ_TIMEOUT + MARGIN
        )
    });
    assert!(
        elapsed + Duration::from_secs(1) >= HEADER_READ_TIMEOUT,
        "closed after {elapsed:?}, before the {HEADER_READ_TIMEOUT:?} header timeout - not the timeout at work"
    );
}

#[tokio::test]
async fn a_client_that_never_sends_its_declared_body_is_disconnected() {
    let (addr, _stop) = start_server().await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"POST /echo HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\n\
              Content-Length: 64\r\n\r\n{",
        )
        .await
        .unwrap();
    assert!(
        closed_within(&mut stream, BODY_READ_TIMEOUT + MARGIN)
            .await
            .is_some(),
        "a connection that declared a body and never sent it was still open after {:?}",
        BODY_READ_TIMEOUT + MARGIN
    );
}

#[tokio::test]
async fn an_idle_keep_alive_connection_is_eventually_closed() {
    let (addr, _stop) = start_server().await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /peer HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    assert!(
        closed_within(&mut stream, IDLE_CONNECTION_TIMEOUT + MARGIN)
            .await
            .is_some(),
        "an idle keep-alive connection was still open after {:?}",
        IDLE_CONNECTION_TIMEOUT + MARGIN
    );
}

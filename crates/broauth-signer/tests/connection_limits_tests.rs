//! A signer must not let anything on its network hold connections - and the
//! tasks serving them - for free.
//!
//! Signers are reachable only on the internal network, but a flood from there
//! is still a denial of service: while every signer is pinned, no FROST
//! ceremony completes, so nothing that needs a signature - registration,
//! recovery, token and ID-token issuance - works. Every probe here opens real
//! TCP connections to the real signer router served through
//! `broauth_signer::serve::run_with`, exactly as `main.rs` serves it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use broauth_frost::Identifier;
use broauth_signer::serve::{HEADER_READ_TIMEOUT, IDLE_CONNECTION_TIMEOUT, ServeConfig};
use broauth_signer::state::SignerState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const BEARER: &str = "connection-limits-bearer";
/// Slack on top of each limit before a probe declares the connection held open.
const MARGIN: Duration = Duration::from_secs(5);
const AUTHED_GET: &[u8] = b"GET /dkg/transport-key HTTP/1.1\r\nHost: signer\r\n\
    Authorization: Bearer connection-limits-bearer\r\n\r\n";
const AUTHED_GET_CLOSE: &[u8] = b"GET /dkg/transport-key HTTP/1.1\r\nHost: signer\r\n\
    Authorization: Bearer connection-limits-bearer\r\nConnection: close\r\n\r\n";

async fn start_signer(config: ServeConfig) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let dir = std::env::temp_dir().join(format!("broauth-signer-conn-{}", Uuid::new_v4()));
    let state = Arc::new(SignerState::new(
        Identifier::try_from(1u16).unwrap(),
        3,
        2,
        BEARER.to_string(),
        dir,
        None,
        None,
        age::x25519::Identity::generate(),
    ));
    let app = broauth_signer::routes::router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(broauth_signer::serve::run_with(
        listener,
        app,
        async move {
            let _ = stopped.await;
        },
        config,
    ));
    (addr, stop)
}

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

async fn one_request(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.write_all(AUTHED_GET_CLOSE).await;
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response)).await;
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn a_signer_still_answers_its_coordinator() {
    let (addr, _stop) = start_signer(ServeConfig::default()).await;
    let response = one_request(addr).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[tokio::test]
async fn a_client_that_never_finishes_its_headers_is_disconnected() {
    let (addr, _stop) = start_signer(ServeConfig::default()).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"POST /sign/round1 HTTP/1.1\r\nHost: signer\r\nX-Slowloris: ")
        .await
        .unwrap();
    let elapsed = closed_within(&mut stream, HEADER_READ_TIMEOUT + MARGIN)
        .await
        .unwrap_or_else(|| {
            panic!(
                "a connection that never finished its headers was still open after {:?}",
                HEADER_READ_TIMEOUT + MARGIN
            )
        });
    assert!(
        elapsed + Duration::from_secs(1) >= HEADER_READ_TIMEOUT,
        "closed after {elapsed:?}, before the header timeout - not the timeout at work"
    );
}

#[tokio::test]
async fn an_idle_keep_alive_connection_is_eventually_closed() {
    let (addr, _stop) = start_signer(ServeConfig::default()).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(AUTHED_GET).await.unwrap();
    assert!(
        closed_within(&mut stream, IDLE_CONNECTION_TIMEOUT + MARGIN)
            .await
            .is_some(),
        "an idle keep-alive connection was still open after {:?}",
        IDLE_CONNECTION_TIMEOUT + MARGIN
    );
}

/// A flood past the ceiling is shed at once with 503 and Retry-After - which
/// the coordinator already treats as "this signer is unavailable, use a spare"
/// - and capacity returns as soon as a held connection ends.
#[tokio::test]
async fn connections_beyond_the_ceiling_are_shed_with_503_until_one_closes() {
    const CEILING: usize = 2;
    let (addr, _stop) = start_signer(ServeConfig {
        max_connections: CEILING,
        ..ServeConfig::default()
    })
    .await;

    let mut held = Vec::new();
    for _ in 0..CEILING {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(AUTHED_GET).await.unwrap();
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .expect("a connection within the ceiling must be served")
            .unwrap();
        assert!(
            buf[..n].starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&buf[..n])
        );
        held.push(stream);
    }

    // A flood well past the ceiling: every excess connection is shed, none queued.
    for i in 0..20 {
        let refused = one_request(addr).await;
        assert!(
            refused.starts_with("HTTP/1.1 503"),
            "excess connection {i} past a ceiling of {CEILING} must be shed with 503: {refused:?}"
        );
        assert!(
            refused.to_ascii_lowercase().contains("retry-after"),
            "{refused:?}"
        );
    }

    drop(held.pop());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let response = one_request(addr).await;
        if response.starts_with("HTTP/1.1 200") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "capacity never came back: {response:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

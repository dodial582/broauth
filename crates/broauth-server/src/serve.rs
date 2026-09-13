//! The coordinator's HTTP accept loop, with the connection limits
//! `axum::serve` does not give.
//!
//! Measured live before this existed: against `broauth-server` on :8080, a
//! client that sent half a header block and stopped, and a keep-alive
//! connection left idle after one request, were both still connected after
//! 75 s. `axum::serve` builds hyper's connection builder without a timer, and
//! hyper's `header_read_timeout` - documented as defaulting to 30 s - does
//! nothing without one. Every such connection pinned a socket and a task
//! forever, for nothing more than an open TCP connection: a slowloris denial
//! of service needing no credentials.
//!
//! This loop enforces three bounds, each pinned by
//! `tests/connection_limits_tests.rs` against real sockets:
//!
//! - **Headers** must arrive within [`HEADER_READ_TIMEOUT`] - hyper's own
//!   timer, now given a clock.
//! - **A request body** must arrive in full within [`BODY_READ_TIMEOUT`] of
//!   the request starting. A total deadline, not a per-frame one: a client
//!   dripping one byte at a time cannot extend it. Requests without a body
//!   (every GET) skip the wrapper and pay nothing for it.
//! - **An idle keep-alive connection** is closed within
//!   [`IDLE_CONNECTION_TIMEOUT`]. Hyper re-arms its header-read timer the
//!   moment a kept-alive connection starts waiting for its next request, so
//!   idle time is bounded by the same clock.
//!
//! HTTP/1 only. `axum::serve` also accepted HTTP/2 with prior knowledge
//! (h2c), but hyper's HTTP/2 server has no header-read timeout at all, so
//! keeping it would reopen exactly this hole. Nothing here needs it: a TLS
//! reverse proxy speaks HTTP/1.1 to its upstream, and clients reaching this
//! port directly over plain `http://` use HTTP/1.1.
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use axum::{BoxError, Router};
use http_body::{Body as HttpBody, Frame, SizeHint};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::TcpListener;
use tower::ServiceExt;

/// Longest a client may take to deliver a complete set of request headers.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest a client may take to deliver a whole request body, measured from
/// when the request's headers arrived.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest an idle keep-alive connection is held waiting for its next request.
/// The same clock as [`HEADER_READ_TIMEOUT`] - see the module docs.
pub const IDLE_CONNECTION_TIMEOUT: Duration = HEADER_READ_TIMEOUT;

/// Serves `app` on `listener` until `shutdown` resolves, then stops accepting
/// and waits for in-flight connections to finish (each is bounded by the
/// limits above, so the wait is too).
///
/// Every request carries `ConnectInfo<SocketAddr>`: the rate limiter keys on
/// the real peer address and rejects requests without it.
pub async fn run<F>(listener: TcpListener, app: Router, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .keep_alive(true);

    let graceful = GracefulShutdown::new();
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(connection) => connection,
                    // The peer gave up before we accepted: nothing to serve.
                    Err(e) if is_per_connection_error(&e) => continue,
                    // Anything else (EMFILE, ENOBUFS) will recur immediately;
                    // back off rather than spin a core, as `axum::serve` does.
                    Err(e) => {
                        tracing::error!("accept failed, backing off 1s: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                let app = app.clone();
                let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                    let mut request = request.map(with_body_deadline);
                    request.extensions_mut().insert(ConnectInfo(peer));
                    app.clone().oneshot(request)
                });
                let connection = graceful.watch(builder.serve_connection(TokioIo::new(stream), service));
                tokio::spawn(async move {
                    if let Err(e) = connection.await {
                        tracing::debug!("connection from {peer} ended: {e}");
                    }
                });
            }
            () = &mut shutdown => break,
        }
    }

    drop(listener);
    graceful.shutdown().await;
    Ok(())
}

fn is_per_connection_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

/// Wraps a request body in the total [`BODY_READ_TIMEOUT`] deadline - unless
/// there is no body to wait for, in which case it is passed through untouched.
fn with_body_deadline(body: Incoming) -> Body {
    if body.is_end_stream() {
        Body::new(body)
    } else {
        Body::new(DeadlineBody {
            inner: body,
            deadline: Box::pin(tokio::time::sleep(BODY_READ_TIMEOUT)),
        })
    }
}

/// A request body that fails once its deadline passes. The deadline is set
/// once, when the body is wrapped, and never extended by arriving data.
struct DeadlineBody<B> {
    inner: B,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

#[derive(Debug)]
struct BodyDeadlineElapsed;

impl std::fmt::Display for BodyDeadlineElapsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request body not received within {BODY_READ_TIMEOUT:?}")
    }
}

impl std::error::Error for BodyDeadlineElapsed {}

impl<B> HttpBody for DeadlineBody<B>
where
    B: HttpBody + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = B::Data;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        // Data that has arrived is always delivered, even at the deadline.
        if let Poll::Ready(frame) = Pin::new(&mut this.inner).poll_frame(cx) {
            return Poll::Ready(frame.map(|result| result.map_err(Into::into)));
        }
        match this.deadline.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Some(Err(Box::new(BodyDeadlineElapsed)))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

// `hyper::service::service_fn` requires the future's error to be an error
// type; axum's router never fails, so pin that down at compile time.
const _: fn() = || {
    fn router_is_infallible<S: tower::Service<Request<Body>, Error = Infallible>>() {}
    router_is_infallible::<Router>();
};

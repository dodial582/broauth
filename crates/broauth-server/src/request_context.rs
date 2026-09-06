//! Per-request correlation, so an operator can follow one request across
//! every line it produced.
//!
//! # What is deliberately NOT in a log line
//!
//! Never emitted, anywhere, by anything in this module or the events it
//! contextualises:
//!
//! * passwords and any OPAQUE protocol material — the server never possesses
//!   a password to begin with, and OPAQUE messages are credential material;
//! * **`session_id` / access tokens / refresh tokens** — in BroAuth the access
//!   token *is* the session id (`Authorization: DPoP <session_id>`), so logging
//!   it would put a live bearer credential in the log file. `user_id` is logged
//!   instead: it identifies the account for an operator without being usable
//!   to authenticate as them;
//! * DPoP proofs, `jkt` values and any private key material;
//! * request and response bodies.
//!
//! Emitted on purpose: `request_id`, HTTP method, matched path, status code,
//! latency, and — in domain events — `user_id` and `client_id`, both of which
//! are opaque identifiers rather than credentials.
use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use tracing::Instrument;
use uuid::Uuid;

/// Response header carrying the correlation id back to the caller, so a user
/// reporting a problem can quote an id that appears verbatim in the logs.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Attaches a correlation id to every request and logs its completion.
///
/// An inbound `x-request-id` is honoured when it is well-formed, so a
/// correlation id assigned by a reverse proxy or an upstream service survives
/// into these logs. Anything else is replaced: the value ends up in log output,
/// so an attacker-supplied string must not be able to inject newlines, control
/// characters or unbounded length into it.
pub async fn request_context(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());

    let request_id = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            !v.is_empty()
                && v.len() <= 64
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let span = tracing::info_span!(
        "request",
        request_id = %request_id,
        method = %method,
        path = %path,
    );

    let started = std::time::Instant::now();
    let mut response = async move { next.run(request).await }
        .instrument(span.clone())
        .await;
    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
    let status = response.status();

    // One line per request. A 5xx is logged at ERROR with the same
    // `request_id` the caller was handed, so "it broke, here is my id" is
    // enough for an operator to find the cause.
    span.in_scope(|| {
        if status.is_server_error() {
            tracing::error!(
                event = "http_request",
                status = status.as_u16(),
                latency_ms,
                "request failed with a server error"
            );
        } else if status.is_client_error() {
            tracing::info!(
                event = "http_request",
                status = status.as_u16(),
                latency_ms,
                "request rejected"
            );
        } else {
            tracing::info!(
                event = "http_request",
                status = status.as_u16(),
                latency_ms,
                "request completed"
            );
        }
    });

    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    response
}

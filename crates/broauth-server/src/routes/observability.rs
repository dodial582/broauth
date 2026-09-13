//! `GET /health` and `GET /metrics` - release blocker B2. See
//! `docs/RUNBOOK.md` for what each `/health` unhealthy reason means
//! operationally and how to resolve it, and what each `/metrics`
//! counter/histogram/gauge means and what to alert on.
//!
//! Both routes sit behind `rate_limit::telemetry_tier`: 120 requests per
//! client per minute, plus a global bucket of their own (burst 100, 10 a
//! second).
//!
//! They used to be deliberately unthrottled, on the reasoning that this is
//! operational tooling on a fixed interval, and that counting it against the
//! *shared* service bucket would risk a monitoring outage during an incident.
//! That reasoning held for the shared bucket and is kept: telemetry's bucket
//! is its own, so no telemetry traffic can spend the budget authentication
//! depends on, and no authentication flood can starve monitoring. What it
//! missed is that `/health` fans out one request to every signer per call, so
//! unthrottled it was an unauthenticated amplifier.
//!
//! The remaining trade-off, stated plainly: a flood from many clients can
//! exhaust telemetry's global bucket, and monitors then see `429` for the
//! duration. The container's own `HEALTHCHECK` is a TCP connect, not an HTTP
//! call, so it is unaffected.
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use prometheus::{Encoder, TextEncoder};
use serde_json::json;

use crate::metrics;
use crate::repository::SessionRepository;
use crate::state::AppState;

/// How long `/health` waits for one signer's response before treating it as
/// unreachable. Short on purpose: this is a liveness probe hitting
/// processes on the same operator-controlled deployment (typically the same
/// host or a low-latency private network, `docs/OPERATIONS.md`), not a
/// public network call - a real signer should answer in single-digit
/// milliseconds, and a monitoring system polling `/health` needs this
/// endpoint to return promptly even when every signer is down.
const SIGNER_HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// `GET /health`. Returns `200 {"status":"healthy"}` only when:
/// - Postgres answers a real `SELECT 1` against the real pool in `AppState`;
/// - enough signers are configured to ever reach `issuer.min_signers` again
///   (see the comment below for why this, not "DKG output exists at all", is
///   the observable proxy for "FROST/DKG setup complete" on an already-running
///   process);
/// - every one of those configured signers answers a real HTTP request.
///
/// On any failure, returns `503 {"status":"unhealthy","reason":"..."}`
/// naming exactly which component(s) failed, joined with `"; "` when more
/// than one fails at once - never a generic message. Response body is JSON
/// in both cases.
pub async fn health(State(state): State<AppState>) -> Response {
    let mut failures: Vec<String> = Vec::new();

    if let Err(e) = sqlx::query("SELECT 1").execute(&state.pool).await {
        failures.push(format!("database unreachable: {e}"));
    }

    // The coordinator cannot even start without `secrets/issuer-frost.json`
    // and `secrets/signers.json` already present and valid - `config::load`
    // hard-fails `main()` before a port is ever bound (see that function's
    // own doc comment: "Deliberately has no generation fallback for the
    // FROST half"). So a *running* process can never observe "no DKG output
    // at all" - by the time `/health` can be reached, `AppState.issuer` is
    // always a fully-loaded `IssuerConfig`. What it *can* still observe
    // post-boot is fewer configured signers than the ceremony needs to ever
    // reach `min_signers` again - e.g. an operator edited `signers.json`
    // down, or restored a partial one, without also re-running `dkg-setup`.
    // That is the real, observable, testable proxy for "FROST/DKG setup
    // incomplete" this check uses (see docs/DESIGN_DELTA_DRAFT_B2.md).
    if state.issuer.signers.len() < state.issuer.min_signers as usize {
        failures.push(format!(
            "DKG/FROST setup incomplete: {} of {} required signers configured",
            state.issuer.signers.len(),
            state.issuer.min_signers
        ));
    }

    // Each configured signer is checked concurrently (`tokio::spawn`, no
    // extra crate needed beyond the `tokio` this crate already depends on
    // with the "full" feature set) rather than one after another, so
    // `/health` doesn't accumulate `SIGNER_HEALTH_CHECK_TIMEOUT` once per
    // configured signer when several are down at once. A plain `GET` to
    // each signer's `base_url` - not `/sign/round1` - on purpose: it proves
    // the process is up and answering HTTP without starting a real signing
    // ceremony (which would mint single-use nonces this health check would
    // then abandon, and requires the bearer token this endpoint has no
    // business using for a liveness probe). Any HTTP response at all,
    // including the signer's own 404 for an unmatched route, counts as
    // reachable; only a connection error or timeout counts as unreachable.
    let mut checks = Vec::with_capacity(state.issuer.signers.len());
    for (index, signer) in state.issuer.signers.iter().enumerate() {
        let client = state.http_client.clone();
        let base_url = signer.base_url.clone();
        checks.push(tokio::spawn(async move {
            let reachable = client
                .get(&base_url)
                .timeout(SIGNER_HEALTH_CHECK_TIMEOUT)
                .send()
                .await
                .is_ok();
            (index + 1, base_url, reachable)
        }));
    }
    for check in checks {
        match check.await {
            Ok((_, _, true)) => {}
            Ok((position, base_url, false)) => {
                failures.push(format!("signer {position} ({base_url}) unreachable"));
            }
            Err(_) => failures.push("a signer health check task panicked".to_string()),
        }
    }

    if failures.is_empty() {
        (StatusCode::OK, Json(json!({ "status": "healthy" }))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "unhealthy",
                "reason": failures.join("; "),
            })),
        )
            .into_response()
    }
}

/// `GET /metrics`. Prometheus text exposition format, produced by
/// `prometheus::TextEncoder` directly from the real process-wide
/// `metrics::REGISTRY` so this can never hand-format a line that drifts
/// from what the crate itself considers valid.
///
/// `active_sessions_total` is set from a live `SELECT count(*)`
/// immediately before encoding (see `metrics::ACTIVE_SESSIONS_TOTAL`'s own
/// doc comment for why it is computed here rather than incremented at
/// session-creation call sites); every other metric already holds its
/// real, request-driven value from wherever it was incremented/observed
/// (`dpop.rs`, `rate_limit.rs`, `routes/login.rs`, `credential.rs`).
pub async fn metrics_handler(State(state): State<AppState>) -> Response {
    let active_sessions = SessionRepository::new(&state.pool)
        .count_active()
        .await
        .unwrap_or(0);
    metrics::ACTIVE_SESSIONS_TOTAL.set(active_sessions);

    let metric_families = metrics::REGISTRY.gather();
    let encoder = TextEncoder::new();
    let mut buffer = Vec::new();
    if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to encode metrics: {e}"),
        )
            .into_response();
    }

    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, encoder.format_type())],
        buffer,
    )
        .into_response()
}

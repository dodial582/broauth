//! Per-route rate limiting, applied in three named tiers, backed by
//! `rate_limit_counters` (Postgres) rather than in-process state.
//!
//! This module previously used real `tower::ServiceBuilder` primitives
//! (`RateLimitLayer` + `load_shed` + `buffer` + `HandleErrorLayer` -
//! docs/DESIGN_DELTA.md has the full account of that design, including
//! the two real bugs caught building it). That design is gone. It kept
//! its budget entirely in `tower::limit::RateLimitLayer`'s own private
//! `RateLimit<T>` struct - confirmed by direct source inspection
//! (`tower-0.5.3/src/limit/rate/service.rs`) to be a plain, synchronous,
//! in-process `State` enum keyed on `std::time::Instant`, with no trait
//! abstraction over storage and no async I/O anywhere in its `poll_ready`
//! path. There is no pluggable backend to point at Postgres - the whole
//! struct would need to be reimplemented to get one, at which point it is
//! no longer "the tower rate limiter" in any meaningful sense. That
//! reimplementation is exactly this module: `axum::middleware::from_fn_with_state`
//! plus `repository::RateLimitRepository`, which needs no `Buffer`/`LoadShed`/
//! `HandleErrorLayer` composition at all, since the middleware function can
//! just build a `429` response directly.
//!
//! `RateLimitRepository::increment_and_get` does the real work: an atomic
//! `INSERT ... ON CONFLICT DO UPDATE ... RETURNING count` against a fixed
//! window aligned to the Unix epoch, computed in SQL so every
//! `broauth-server` instance agrees on the same window boundary for the
//! same real moment without coordinating with each other directly - they
//! only need to agree with the one shared `rate_limit_counters` table.
//! This is the same fixed-window algorithm `tower::limit::RateLimitLayer`
//! itself uses internally (confirmed via its `call()` source: `if now >=
//! until { until = now + per; rem = num }`), just backed by a shared store
//! instead of one process's memory - closing the multi-instance gap
//! `docs/AUDIT_NOTES.md`'s consolidated list named explicitly.
//!
//! The bucket key is `"{tier}:{matched route pattern}"`, using
//! `axum::extract::MatchedPath` rather than the literal request path -
//! confirmed reachable here because both `Router::layer` and
//! `Router::route_layer` "run after routing" (axum's own doc comments,
//! `src/docs/routing/layer.md`/`route_layer.md`), so `MatchedPath` is
//! already in the request's extensions by the time this middleware runs.
//! This is a deliberate correctness improvement over the old design: the
//! old tower stack keyed nothing at all (`RateLimitLayer` has no concept
//! of a key; each `.layer()` call it's part of just is one counter), which
//! is what caused this module's own previously-documented finding that
//! `PathRouter::layer` applies the layer independently per registered
//! route - every route in a tier already got its own independent budget,
//! never one shared budget for the whole tier, entirely by accident of
//! how `Router::layer` is implemented. `MatchedPath` keying makes that
//! same per-route-independent-budget behavior deliberate and correct
//! instead of incidental: two different literal URLs matching the *same*
//! route pattern (e.g. `/v1/admin/users/{user_id}/disable` for two
//! different `user_id`s) now share one budget, as they should, while
//! different route patterns still don't share a budget with each other.
use axum::extract::{MatchedPath, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::error::ServerError;
use crate::repository::RateLimitRepository;
use crate::state::AppState;

/// **Tightest limit, per this task's own instruction.** Covers every
/// unauthenticated-or-credential-adjacent endpoint an online attacker
/// could target: registration, login, account recovery, and TOTP
/// confirmation. 5 requests per 60 seconds - deliberately reusing the
/// exact number `routes::login::MAX_FAILED_LOGIN_ATTEMPTS` and
/// `repository::recovery_secrets::MAX_RECOVERY_ATTEMPTS` already
/// established as this codebase's own threshold for "this many attempts
/// is where lockout-worthy behavior starts," not a fresh, arbitrary
/// number - `docs/THREAT_MODEL.md` #7 notes OPAQUE turns password
/// guessing into an "online-only" attack specifically *because* the
/// server can rate-limit it; this is what actually makes that claim true
/// in practice, now enforced identically no matter which instance a
/// request lands on.
pub const LOGIN_RATE_LIMIT: i64 = 5;
pub const LOGIN_RATE_WINDOW_SECONDS: i64 = 60;

/// **A separate, stricter-than-default limit** - stricter than the
/// default tier, looser than login's, per this task's own instruction.
/// Real admin sessions are low-volume, deliberate operator action
/// sequences (list accounts, disable one, check the audit log - a
/// handful of calls). 20 requests per 60 seconds gives comfortable
/// headroom for that real workflow shape while still bounding what a
/// compromised-but-still-DPoP-bound admin credential could do in bulk
/// (e.g., mass account disablement) before the limit engages - the same
/// "credential alone isn't enough, but a real compromise of both the
/// credential and the key is still a real risk" framing
/// `docs/THREAT_MODEL.md` #14 already gives for admin credentials.
pub const ADMIN_RATE_LIMIT: i64 = 20;
pub const ADMIN_RATE_WINDOW_SECONDS: i64 = 60;

/// **Default tier - every remaining endpoint**, per this task's own
/// instruction ("every endpoint"): `/v1/me`, `/v1/token/revoke`, the
/// OIDC provider surface (`authorize`, `token`, `userinfo`, discovery,
/// JWKS, dynamic client registration). 100 requests per 60 seconds -
/// looser than login/admin because these are legitimate
/// higher-frequency-by-nature endpoints (a browser polling `/v1/me`, a
/// relying party's real OIDC token exchange during an ordinary login,
/// JWKS/discovery fetches), not brute-force-guessable secrets.
pub const DEFAULT_RATE_LIMIT: i64 = 100;
pub const DEFAULT_RATE_WINDOW_SECONDS: i64 = 60;

fn rate_limited_response() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        axum::Json(json!({
            "error_code": "rate_limited",
            "message": "too many requests"
        })),
    )
        .into_response()
}

/// Shared by every tier's middleware function below so they can never
/// drift apart on what "rate limited" actually means beyond their own
/// tier name/limit/window. Returns `Ok(true)` when the request is within
/// budget, `Ok(false)` when it must be rejected - a plain `bool` rather
/// than folding the 429 `Response` itself into the `Err` case, since
/// `clippy::result_large_err` correctly flags `axum::http::Response` (at
/// least 128 bytes) as too large to carry around in a `Result`.
async fn enforce(
    state: &AppState,
    tier: &str,
    matched_path: &str,
    limit: i64,
    window_seconds: i64,
) -> Result<bool, ServerError> {
    let bucket = format!("{tier}:{matched_path}");
    let count = RateLimitRepository::new(&state.pool)
        .increment_and_get(&bucket, window_seconds)
        .await?;
    let allowed = count <= limit;
    if !allowed {
        // `rate_limit_rejected_total{tier=...}` (docs/RUNBOOK.md) - the one
        // choke point all three tiers' middleware functions below share, so
        // instrumenting here covers every rate-limited route at once.
        crate::metrics::RATE_LIMIT_REJECTED_TOTAL
            .with_label_values(&[tier])
            .inc();
    }
    Ok(allowed)
}

pub async fn login_tier(
    State(state): State<AppState>,
    matched_path: MatchedPath,
    request: Request,
    next: Next,
) -> Response {
    match enforce(
        &state,
        "login",
        matched_path.as_str(),
        LOGIN_RATE_LIMIT,
        LOGIN_RATE_WINDOW_SECONDS,
    )
    .await
    {
        Ok(true) => next.run(request).await,
        Ok(false) => rate_limited_response(),
        Err(e) => e.into_response(),
    }
}

pub async fn admin_tier(
    State(state): State<AppState>,
    matched_path: MatchedPath,
    request: Request,
    next: Next,
) -> Response {
    match enforce(
        &state,
        "admin",
        matched_path.as_str(),
        ADMIN_RATE_LIMIT,
        ADMIN_RATE_WINDOW_SECONDS,
    )
    .await
    {
        Ok(true) => next.run(request).await,
        Ok(false) => rate_limited_response(),
        Err(e) => e.into_response(),
    }
}

pub async fn default_tier(
    State(state): State<AppState>,
    matched_path: MatchedPath,
    request: Request,
    next: Next,
) -> Response {
    match enforce(
        &state,
        "default",
        matched_path.as_str(),
        DEFAULT_RATE_LIMIT,
        DEFAULT_RATE_WINDOW_SECONDS,
    )
    .await
    {
        Ok(true) => next.run(request).await,
        Ok(false) => rate_limited_response(),
        Err(e) => e.into_response(),
    }
}

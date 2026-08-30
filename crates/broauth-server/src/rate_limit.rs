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
//!
//! **`"{tier}:{matched_path}"` alone was still wrong** - a real finding
//! from the production-readiness audit (docs/PRODUCTION_READINESS.md area
//! T, downgraded PASS -> BROKEN), live-reproduced: every caller hitting the
//! same route shared that one bucket, so one anonymous attacker sending 5
//! garbage requests to `/v1/auth/login/start` got an unrelated well-formed
//! request from a *different* caller rejected with 429 right after -
//! login/registration/recovery/TOTP lockable for every user of the
//! deployment, for free. Two buckets now exist per (tier, route):
//! `"{tier}:{matched_path}:{client_ip}"`, checked against the existing
//! tight per-client limit (`LOGIN_RATE_LIMIT` etc. - unchanged, still the
//! same numbers this codebase's own lockout thresholds already used), and
//! `"{tier}:{matched_path}:global"`, checked against a much higher
//! `*_RATE_LIMIT_GLOBAL` ceiling. `resolve_client_ip` derives the IP from
//! the real TCP peer (`ConnectInfo<SocketAddr>`, populated by
//! `into_make_service_with_connect_info` in `main.rs`) by default; a
//! `X-Forwarded-For` header is honored only when the peer itself is in
//! `AppState::trusted_proxy_ips` (empty by default, since no reverse-proxy
//! deployment exists for this project yet) - an arbitrary client cannot
//! forge that header to land in someone else's bucket or dodge its own,
//! unless this deployment explicitly names its own proxy's address.
//!
//! Per-client dimensioning alone would trade one problem for another: many
//! legitimate users can share one IP behind NAT/mobile/corporate networks,
//! and per-account dimensioning (so a distributed attacker can't lock out
//! one victim's account from many IPs either) is a real further
//! improvement but a materially bigger change - it needs body parsing at
//! this middleware layer, which differs per route shape, with its own
//! correctness risk. Deliberately out of scope for this pass; tracked as a
//! follow-up, not silently dropped.
//!
//! The global ceiling's actual number (`*_RATE_LIMIT_GLOBAL` below, 50x
//! each tier's per-client limit) is a conservative placeholder, not
//! empirically derived from a measured production traffic shape - this
//! codebase has no real load-test numbers yet for "how much *legitimate*
//! simultaneous login-tier traffic should a real deployment expect in 60
//! seconds." It exists as a backstop against a truly distributed flood
//! (many IPs, none individually over its own budget) consuming Argon2/OPRF
//! CPU platform-wide, not as a precisely-tuned capacity limit - revisit
//! once real concurrency/capacity numbers exist.
use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{HeaderMap, StatusCode};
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
/// Emergency backstop for this tier, shared across every client - see this
/// module's doc comment for why this exists and why 50x is a placeholder,
/// not a measured number.
pub const LOGIN_RATE_LIMIT_GLOBAL: i64 = LOGIN_RATE_LIMIT * 50;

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
pub const ADMIN_RATE_LIMIT_GLOBAL: i64 = ADMIN_RATE_LIMIT * 50;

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
pub const DEFAULT_RATE_LIMIT_GLOBAL: i64 = DEFAULT_RATE_LIMIT * 50;

/// Resolves the address a rate-limit bucket should be keyed on. Uses the
/// real TCP peer by default; only honors `X-Forwarded-For` when `peer`
/// itself is a configured trusted proxy, and then only takes the
/// leftmost/first entry (the original client, in the standard single-hop
/// `client, proxy1` convention) - deliberately doesn't attempt to walk a
/// multi-proxy chain, since no reverse-proxy deployment exists for this
/// project yet to validate that against (docs/PRODUCTION_READINESS.md area
/// S). An untrusted peer's forwarded header is ignored outright, which is
/// what actually closes the spoofing bypass: without this check, any
/// client could set `X-Forwarded-For` to someone else's IP and either
/// dodge its own budget or exhaust a victim's.
pub fn resolve_client_ip(peer: IpAddr, headers: &HeaderMap, trusted_proxies: &[IpAddr]) -> IpAddr {
    if trusted_proxies.contains(&peer)
        && let Some(client) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|forwarded| forwarded.split(',').next())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return client;
    }
    peer
}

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
///
/// Checks two independent buckets - the per-client one (what actually
/// stops one caller from exhausting everyone else's budget - the real
/// fix) and the global one (the emergency backstop against a distributed
/// flood - see this module's doc comment for both). Both counters are
/// incremented regardless of the outcome, same as the single bucket
/// always was: the limiter sits outside request validation and consumes
/// budget for a request whether or not it would otherwise be rejected.
#[allow(clippy::too_many_arguments)]
async fn enforce(
    state: &AppState,
    tier: &str,
    matched_path: &str,
    client_ip: IpAddr,
    limit: i64,
    global_limit: i64,
    window_seconds: i64,
) -> Result<bool, ServerError> {
    let repo = RateLimitRepository::new(&state.pool);
    let client_bucket = format!("{tier}:{matched_path}:{client_ip}");
    let global_bucket = format!("{tier}:{matched_path}:global");
    let client_count = repo
        .increment_and_get(&client_bucket, window_seconds)
        .await?;
    let global_count = repo
        .increment_and_get(&global_bucket, window_seconds)
        .await?;
    let allowed = client_count <= limit && global_count <= global_limit;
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
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let client_ip = resolve_client_ip(peer.ip(), &headers, &state.trusted_proxy_ips);
    match enforce(
        &state,
        "login",
        matched_path.as_str(),
        client_ip,
        LOGIN_RATE_LIMIT,
        LOGIN_RATE_LIMIT_GLOBAL,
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
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let client_ip = resolve_client_ip(peer.ip(), &headers, &state.trusted_proxy_ips);
    match enforce(
        &state,
        "admin",
        matched_path.as_str(),
        client_ip,
        ADMIN_RATE_LIMIT,
        ADMIN_RATE_LIMIT_GLOBAL,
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
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let client_ip = resolve_client_ip(peer.ip(), &headers, &state.trusted_proxy_ips);
    match enforce(
        &state,
        "default",
        matched_path.as_str(),
        client_ip,
        DEFAULT_RATE_LIMIT,
        DEFAULT_RATE_LIMIT_GLOBAL,
        DEFAULT_RATE_WINDOW_SECONDS,
    )
    .await
    {
        Ok(true) => next.run(request).await,
        Ok(false) => rate_limited_response(),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use axum::http::HeaderValue;

    use super::*;

    // Infallible by construction - avoids this workspace's
    // `unwrap_used`/`expect_used` lints (Cargo.toml, warn-promoted to
    // deny under `-D warnings`) without needing a fallible `.parse()`.
    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// The actual security property this whole mechanism exists for: an
    /// untrusted peer cannot forge `X-Forwarded-For` to land a request in
    /// someone else's bucket (or dodge its own).
    #[test]
    fn untrusted_peer_forwarded_header_is_ignored() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("9.9.9.9"));
        let resolved = resolve_client_ip(ip(203, 0, 113, 1), &headers, &[]);
        assert_eq!(
            resolved,
            ip(203, 0, 113, 1),
            "an untrusted peer's forwarded header must never override the real peer IP"
        );
    }

    #[test]
    fn trusted_peer_forwarded_header_is_honored() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("9.9.9.9"));
        let resolved = resolve_client_ip(proxy, &headers, &[proxy]);
        assert_eq!(resolved, ip(9, 9, 9, 9));
    }

    #[test]
    fn trusted_peer_without_forwarded_header_falls_back_to_peer() {
        let proxy = ip(10, 0, 0, 1);
        let resolved = resolve_client_ip(proxy, &HeaderMap::new(), &[proxy]);
        assert_eq!(resolved, proxy);
    }

    #[test]
    fn trusted_peer_with_multiple_hops_takes_the_first_entry() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("9.9.9.9, 10.0.0.1"),
        );
        let resolved = resolve_client_ip(proxy, &headers, &[proxy]);
        assert_eq!(
            resolved,
            ip(9, 9, 9, 9),
            "the leftmost entry is the original client in the standard convention"
        );
    }

    #[test]
    fn trusted_peer_with_malformed_forwarded_header_falls_back_to_peer() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        let resolved = resolve_client_ip(proxy, &headers, &[proxy]);
        assert_eq!(
            resolved, proxy,
            "a malformed header must not panic or produce a bogus bucket key"
        );
    }

    #[test]
    fn ipv4_socket_addrs_with_different_ports_are_the_same_client_ip() {
        // The bucket key uses `.ip()`, not the full `SocketAddr` - two
        // connections from the same real machine (different ephemeral
        // source ports) must land in the same bucket, not two different
        // ones (which would silently defeat the whole per-client limit).
        let a = SocketAddr::new(ip(203, 0, 113, 5), 51000);
        let b = SocketAddr::new(ip(203, 0, 113, 5), 51999);
        assert_eq!(a.ip(), b.ip());
    }
}

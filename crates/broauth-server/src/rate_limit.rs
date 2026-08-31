//! Per-route rate limiting, applied in four named tiers, backed by
//! `rate_limit_counters` and `service_protection_buckets` (Postgres)
//! rather than in-process state.
//!
//! **Revision 2 of this module** (docs/RATE_LIMITING_SECURITY_MODEL.md,
//! docs/RATE_LIMITING_DECISIONS.md, both revision 2) - replaces the
//! single shared `"{tier}:{matched_path}:global"` fixed-window ceiling
//! this module used to check alongside the per-client bucket. That
//! ceiling conflated two different jobs into one mechanism: **actor
//! fairness** (one caller must never exhaust another's budget) and
//! **service protection** (the deployment has finite real capacity and
//! must shed load past it). A shared counter can only ever do the second
//! job - proven live by this project's own `distributed_clients_still_hit_the_global_ceiling`
//! test, which (read from an unrelated caller's perspective in the same
//! window) is a direct demonstration of the first job failing. See the
//! security model document's §1 for the full argument.
//!
//! This revision keeps both jobs, as two separate mechanisms:
//!
//! - **Actor fairness**: the per-client bucket below (`{tier}:{matched_path}:{client_ip}`,
//!   an IPv6 address masked to its /64 network prefix - see
//!   `ip_bucket_key`, and the security model §3 for why no prefix width
//!   is an identity *guarantee*, only a cost-raising heuristic), plus the
//!   per-account counters in `routes::login`/`routes::recovery`
//!   (IP-independent, the one dimension that actually catches
//!   distributed credential stuffing against a single target), plus the
//!   per-`client_id` counters in `routes::oidc::token`/`authorize`.
//! - **Service protection**: `repository::ServiceProtectionRepository`,
//!   a continuous-refill token bucket per *resource class* ("cheap":
//!   ordinary DB-bound work; "expensive": `expensive_tier`'s two
//!   FROST-ceremony-triggering routes), replacing the old discrete
//!   60-second window with something that sheds load briefly and
//!   recovers smoothly instead of denying every caller on a route for up
//!   to a full window - see the falsification results
//!   (`docs/RATE_LIMITING_FALSIFICATION_RESULTS.md`) for the measured
//!   recovery-latency difference.
//!
//! `RateLimitRepository::increment_and_get` does the per-client-bucket
//! work: an atomic `INSERT ... ON CONFLICT DO UPDATE ... RETURNING count`
//! against a fixed window aligned to the Unix epoch, computed in SQL so
//! every `broauth-server` instance agrees on the same window boundary for
//! the same real moment without coordinating with each other directly -
//! they only need to agree with the one shared `rate_limit_counters`
//! table. `ServiceProtectionRepository::try_consume` does the equivalent
//! for the service-protection layer, atomically in one statement (see
//! that repository's own doc comment).
//!
//! The bucket key is `"{tier}:{matched route pattern}"`, using
//! `axum::extract::MatchedPath` rather than the literal request path -
//! confirmed reachable here because both `Router::layer` and
//! `Router::route_layer` "run after routing" (axum's own doc comments,
//! `src/docs/routing/layer.md`/`route_layer.md`), so `MatchedPath` is
//! already in the request's extensions by the time this middleware runs.
//! Two different literal URLs matching the *same* route pattern (e.g.
//! `/v1/admin/users/{user_id}/disable` for two different `user_id`s)
//! share one budget, as they should, while different route patterns
//! don't share a budget with each other - proven by
//! `each_login_group_route_enforces_its_own_independent_budget`.
//!
//! `resolve_client_ip` derives the IP from the real TCP peer
//! (`ConnectInfo<SocketAddr>`, populated by `into_make_service_with_connect_info`
//! in `main.rs`) by default; a `X-Forwarded-For` header is honored only
//! when the peer itself is in `AppState::trusted_proxy_ips` (empty by
//! default, since no reverse-proxy deployment exists for this project
//! yet) - an arbitrary client cannot forge that header to land in someone
//! else's bucket or dodge its own, unless this deployment explicitly
//! names its own proxy's address.
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::error::ServerError;
use crate::repository::{RateLimitRepository, ServiceProtectionRepository};
use crate::state::AppState;

/// **Tightest limit, per this task's own instruction.** Covers every
/// unauthenticated-or-credential-adjacent endpoint an online attacker
/// could target: registration start, login, account recovery, and TOTP
/// confirmation. 5 requests per 60 seconds - deliberately reusing the
/// exact number `routes::login::MAX_FAILED_LOGIN_ATTEMPTS` and
/// `repository::recovery_secrets`'s own threshold already established as
/// this codebase's own threshold for "this many attempts is where
/// lockout-worthy behavior starts," not a fresh, arbitrary number -
/// `docs/THREAT_MODEL.md` #7 notes OPAQUE turns password guessing into an
/// "online-only" attack specifically *because* the server can rate-limit
/// it; this is what actually makes that claim true in practice, now
/// enforced identically no matter which instance a request lands on.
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

/// **The two FROST-ceremony-triggering routes** (`register/finish`,
/// `recovery/redeem`) - RL-004 (docs/RATE_LIMITING_SECURITY_MODEL.md):
/// each of these calls performs a real network round trip to the
/// separate signer processes and a genuine threshold Ed25519 signing
/// ceremony, a materially different resource cost than a cheap
/// OPAQUE-only call, and previously shared the same numeric budget as
/// one. Same per-client tightness as `login` (these are still
/// credential-adjacent, still worth the same per-caller scrutiny), but
/// checked against the "expensive" service-protection resource class
/// instead of "cheap".
pub const EXPENSIVE_RATE_LIMIT: i64 = 5;
pub const EXPENSIVE_RATE_WINDOW_SECONDS: i64 = 60;

/// Service-protection layer parameters (docs/RATE_LIMITING_DECISIONS.md
/// §2/§3) - conservative placeholders, same disclosed-not-measured status
/// every tier's numbers in this module have always had (this module's own
/// history: the original global ceiling's "50x placeholder" comment).
/// Revisit once real concurrency/capacity numbers exist for this
/// deployment - `docs/RATE_LIMITING_FALSIFICATION_RESULTS.md` validates
/// the *mechanism's* shape (continuous refill vs. a discrete window), not
/// these specific numbers.
pub const SERVICE_CHEAP_CAPACITY: f64 = 250.0;
pub const SERVICE_CHEAP_REFILL_PER_SECOND: f64 = 250.0 / 60.0;
pub const SERVICE_EXPENSIVE_CAPACITY: f64 = 20.0;
pub const SERVICE_EXPENSIVE_REFILL_PER_SECOND: f64 = 20.0 / 60.0;

/// RL-001 per-`client_id` dimension (docs/RATE_LIMITING_DECISIONS.md §3),
/// the same tightness as `DEFAULT_RATE_LIMIT` since these are the same
/// endpoints that tier already covers; this is a *supplementary*
/// dimension, not a replacement for it. Called directly from
/// `routes::oidc::token`/`authorize`/`authorize_complete` once `client_id`
/// is available from the already-parsed request, not from separate
/// middleware (see this constant's callers for why).
pub const CLIENT_RATE_LIMIT: i64 = 100;
pub const CLIENT_RATE_WINDOW_SECONDS: i64 = 60;

/// Increments and checks the per-`client_id` bucket for `route` - `true`
/// if the request may proceed. Reuses `RateLimitRepository` directly,
/// the same increment-and-check shape every other dimension in this
/// module already uses.
pub async fn client_dimension_admits(
    pool: &sqlx::PgPool,
    route: &str,
    client_id: &str,
) -> Result<bool, sqlx::Error> {
    let count = RateLimitRepository::new(pool)
        .increment_and_get(
            &format!("client:{route}:{client_id}"),
            CLIENT_RATE_WINDOW_SECONDS,
        )
        .await?;
    Ok(count <= CLIENT_RATE_LIMIT)
}

/// Resolves the address a rate-limit bucket should be keyed on. Uses the
/// real TCP peer by default; only honors `X-Forwarded-For` when `peer`
/// itself is a configured trusted proxy, and then only takes the
/// leftmost/first entry (the original client, in the standard single-hop
/// `client, proxy1` convention) - deliberately doesn't attempt to walk a
/// multi-proxy chain, since no reverse-proxy deployment exists for this
/// project yet to validate that against (docs/PRODUCTION_READINESS.md
/// area S). An untrusted peer's forwarded header is ignored outright,
/// which is what actually closes the spoofing bypass: without this
/// check, any client could set `X-Forwarded-For` to someone else's IP and
/// either dodge its own budget or exhaust a victim's.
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

/// The per-client bucket's actual key material for `ip` - IPv4 addresses
/// are used verbatim; IPv6 addresses are masked to their /64 network
/// prefix. **This is not an actor-identity guarantee** - proven in
/// docs/RATE_LIMITING_SECURITY_MODEL.md §3: RFC 6177 allocations commonly
/// give one real customer many `/64`s (under-bucketing an attacker's
/// rotation cost by only a constant factor, not eliminating it), and some
/// CGNAT/shared-hosting configurations legitimately place many unrelated
/// users behind one `/64` (over-bucketing, a real false-positive risk).
/// It exists purely to raise the zero-cost, per-request address-rotation
/// evasion named in that same section from "free" to "requires choosing
/// a different network prefix," nothing stronger - the account and
/// `client_id` dimensions, not this one, are what `docs/RATE_LIMITING_DECISIONS.md`
/// relies on for any actor-targeted guarantee.
pub fn ip_bucket_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            let prefix = Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                0,
                0,
                0,
                0,
            );
            format!("{prefix}/64")
        }
    }
}

fn rate_limited_response(retry_after_seconds: u64) -> Response {
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        axum::Json(json!({
            "error_code": "rate_limited",
            "message": "too many requests"
        })),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert("retry-after", value);
    }
    response
}

/// Shared by every tier's middleware function below. Returns `Ok(true)`
/// when the request is within budget on *both* the per-client bucket
/// (actor fairness) and the resource class's service-protection bucket
/// (service protection), `Ok(false)` otherwise - a plain `bool` rather
/// than folding the 429 `Response` itself into the `Err` case, since
/// `clippy::result_large_err` correctly flags `axum::http::Response` (at
/// least 128 bytes) as too large to carry around in a `Result`.
///
/// Both checks always run and both consume their own budget regardless of
/// the other's outcome, same as this module's previous revision: the
/// limiter sits outside request validation and consumes budget for a
/// request whether or not it would otherwise be rejected.
#[allow(clippy::too_many_arguments)]
async fn enforce(
    state: &AppState,
    tier: &str,
    matched_path: &str,
    client_ip: IpAddr,
    limit: i64,
    window_seconds: i64,
    resource_class: &str,
    service_capacity: f64,
    service_refill_per_second: f64,
) -> Result<(bool, u64), ServerError> {
    let repo = RateLimitRepository::new(&state.pool);
    let client_bucket = format!("{tier}:{matched_path}:{}", ip_bucket_key(client_ip));
    let client_count = repo
        .increment_and_get(&client_bucket, window_seconds)
        .await?;
    let client_ok = client_count <= limit;

    let service_ok = ServiceProtectionRepository::new(&state.pool)
        .try_consume(resource_class, service_capacity, service_refill_per_second)
        .await?;

    let allowed = client_ok && service_ok;
    if !allowed {
        // `rate_limit_rejected_total{tier=...}` (docs/RUNBOOK.md) - the one
        // choke point all four tiers' middleware functions below share, so
        // instrumenting here covers every rate-limited route at once.
        crate::metrics::RATE_LIMIT_REJECTED_TOTAL
            .with_label_values(&[tier])
            .inc();
    }
    // Best-effort `Retry-After`: for a per-client rejection, the
    // remaining time in the current fixed window; for a service-
    // protection rejection, roughly the time until one token refills.
    // Approximate by design - a real client should treat this as
    // guidance, not a guarantee, same as the underlying mechanisms
    // themselves are approximate at their edges.
    let retry_after = if !client_ok {
        window_seconds.max(1) as u64
    } else {
        (1.0 / service_refill_per_second).ceil().max(1.0) as u64
    };
    Ok((allowed, retry_after))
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
        LOGIN_RATE_WINDOW_SECONDS,
        "cheap",
        SERVICE_CHEAP_CAPACITY,
        SERVICE_CHEAP_REFILL_PER_SECOND,
    )
    .await
    {
        Ok((true, _)) => next.run(request).await,
        Ok((false, retry_after)) => rate_limited_response(retry_after),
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
        ADMIN_RATE_WINDOW_SECONDS,
        "cheap",
        SERVICE_CHEAP_CAPACITY,
        SERVICE_CHEAP_REFILL_PER_SECOND,
    )
    .await
    {
        Ok((true, _)) => next.run(request).await,
        Ok((false, retry_after)) => rate_limited_response(retry_after),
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
        DEFAULT_RATE_WINDOW_SECONDS,
        "cheap",
        SERVICE_CHEAP_CAPACITY,
        SERVICE_CHEAP_REFILL_PER_SECOND,
    )
    .await
    {
        Ok((true, _)) => next.run(request).await,
        Ok((false, retry_after)) => rate_limited_response(retry_after),
        Err(e) => e.into_response(),
    }
}

/// RL-004: the two FROST-ceremony-triggering routes
/// (`register/finish`, `recovery/redeem`) - see `routes::mod::expensive_routes`.
pub async fn expensive_tier(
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
        "expensive",
        matched_path.as_str(),
        client_ip,
        EXPENSIVE_RATE_LIMIT,
        EXPENSIVE_RATE_WINDOW_SECONDS,
        "expensive",
        SERVICE_EXPENSIVE_CAPACITY,
        SERVICE_EXPENSIVE_REFILL_PER_SECOND,
    )
    .await
    {
        Ok((true, _)) => next.run(request).await,
        Ok((false, retry_after)) => rate_limited_response(retry_after),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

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

    #[test]
    fn ipv4_bucket_key_is_the_address_itself() {
        assert_eq!(ip_bucket_key(ip(203, 0, 113, 5)), "203.0.113.5");
    }

    #[test]
    fn ipv6_addresses_sharing_a_64_prefix_share_a_bucket_key() {
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 0x5678, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0x1234, 0x5678, 0xffff, 0xffff, 0xffff, 0xffff,
        ));
        assert_eq!(
            ip_bucket_key(a),
            ip_bucket_key(b),
            "two addresses differing only in the interface-identifier half \
             of a /64 must land in the same bucket"
        );
    }

    #[test]
    fn ipv6_addresses_in_different_64_prefixes_have_different_bucket_keys() {
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 0x5678, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 0x5679, 0, 0, 0, 1));
        assert_ne!(
            ip_bucket_key(a),
            ip_bucket_key(b),
            "two addresses in different /64 network prefixes must not share a bucket"
        );
    }

    #[test]
    fn ipv6_bucket_key_is_stable_regardless_of_which_address_in_the_prefix_is_used() {
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 9, 9, 9, 9));
        assert_eq!(ip_bucket_key(a), ip_bucket_key(b));
    }
}

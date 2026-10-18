//! Per-route rate limiting, applied in five named tiers, backed by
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
//! when the direct peer is in `AppState::trusted_proxy_ips` (addresses or
//! CIDR networks, empty by default). The client is then the entry
//! `AppState::trusted_proxy_hops` places from the right (default 1): each
//! appending proxy adds exactly one entry, so position - not whether an
//! address happens to fall inside a trusted network - identifies the
//! client, and whatever the client wrote further left never chooses its
//! bucket. Every proxy must append the address it observed (or overwrite
//! the header); one that forwards a client-supplied header unchanged is not
//! a trustworthy proxy for this purpose.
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

/// **Machine-to-machine tier** - `/v1/oidc/introspect` and
/// `/v1/oidc/revocations`, the two routes a *resource server* calls on its
/// own behalf rather than on behalf of a browser.
///
/// **Why these cannot sit on the default tier.** A resource server validating
/// a DPoP-bound access token must introspect it (RFC 9449 §6.2) because
/// BroAuth's access token is opaque, so its introspection rate *is* its
/// inbound protected-request rate. On `DEFAULT_RATE_LIMIT` that resource
/// server gets 100 per 60 seconds from its single IP - **1.67 req/s** - which
/// makes the integration path this project documents and ships worked
/// examples for unusable above toy traffic. Measured: a 300-sample latency
/// run against `/v1/oidc/introspect` failed with HTTP 429 before it could
/// collect a single sample.
///
/// **Why raising `DEFAULT_RATE_LIMIT` instead would be wrong.** That tier
/// also covers `/v1/me`, `/v1/oidc/token`, `/v1/oidc/userinfo` and dynamic
/// client registration - browser-facing routes where 100/60s per IP is the
/// correct actor-fairness budget. Loosening all of them to fix one
/// machine-to-machine route would trade a real control for an unrelated
/// problem.
///
/// **Why a loose per-IP budget is defensible *here specifically*.** The
/// per-client bucket encodes attack cost (see §1 of the security model). The
/// attack this route invites is token scanning, and the control that defeats
/// scanning is not the rate limit: a session id is a v4 UUID (122 bits of
/// entropy) and every negative answer is byte-identical, so an attacker
/// learns nothing at any rate. Tightening this number does not buy security
/// against the threat that actually exists on this route; it only breaks the
/// legitimate caller. Resource exhaustion - the concern that *is* real for an
/// unauthenticated endpoint - is handled by the service-protection layer,
/// which stays fully engaged on the "cheap" class below.
///
/// **This does not contradict the deployment hazard documented on
/// `RateLimitConfig`.** That warning is about *misconfiguration*: a missing
/// `TRUSTED_PROXY_IPS` silently collapsing every user's traffic into one
/// bucket, so per-IP fairness stops working without anyone noticing. Here,
/// one bucket per resource server is the *correct* granularity, because a
/// resource server genuinely is one actor. One says "per-IP fairness broke
/// silently"; this says "per-IP fairness is not the control that matters on
/// this route". Both are true.
///
/// **The number.** 9,000 per 60 seconds = **150 req/s** per resource server,
/// chosen to sit just under the default `service_cheap_refill_per_second`
/// (160/s) so that a single resource server can reach the deployment's real
/// sustained capacity while the global token bucket - not this counter -
/// remains the mechanism that resolves contention between several of them.
/// This follows the same principle the login tier's comment states: one
/// caller can reach documented peak, and the shared headroom stays shared.
///
/// **What this does NOT fix, stated here so the number is not misread.**
/// 150 req/s per resource server removes the per-IP cap, but the global
/// "cheap" bucket refills at 160/s, and that is the next binding constraint.
/// A 100,000-session deployment whose users each make one API call a minute
/// implies ~1,667 protected req/s, an order of magnitude past it. Per-request
/// introspection does not scale to that on this hardware no matter what this
/// constant says - which is precisely why `/v1/oidc/revocations` exists and
/// why the shipped verifiers can cache against it
/// (docs/ACCESS_TOKEN_FORMAT.md).
pub const MACHINE_RATE_LIMIT: i64 = 9_000;
pub const MACHINE_RATE_WINDOW_SECONDS: i64 = 60;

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

pub const CLIENT_RATE_WINDOW_SECONDS: i64 = 60;

/// `/health` and `/metrics`: requests per client per window.
///
/// These were outside every tier, and `/health` fans out one request to every
/// signer per call - an unauthenticated amplifier. 120 a minute is two a
/// second per client: far above any monitor or scraper (the container's own
/// `HEALTHCHECK` is a TCP connect, not an HTTP call, so it is unaffected) and
/// far below a flood.
pub const TELEMETRY_RATE_LIMIT: i64 = 120;
pub const TELEMETRY_RATE_WINDOW_SECONDS: i64 = 60;

/// Telemetry's own global service bucket - deliberately not `"cheap"`. Sharing
/// the bucket login, registration and token routes draw from would let a
/// telemetry flood starve authentication. Ten a second sustained across all
/// clients (a burst of 100) bounds the signer fan-out `/health` can be driven
/// to, while leaving room for many monitors. Constants rather than
/// `RateLimitConfig` fields: nothing sizes telemetry by user count.
pub const TELEMETRY_SERVICE_CAPACITY: f64 = 100.0;
pub const TELEMETRY_SERVICE_REFILL_PER_SECOND: f64 = 10.0;

/// How long a rate-limit counter row is kept after its window started, before
/// `prune::spawn_ephemeral_state_prune_task` deletes it. It must outlive every
/// window above, or a counter still in use could be swept mid-window and a
/// client's budget silently reset (`retention_outlives_every_window` pins
/// this). Ten minutes is ten times the longest window, and short enough that
/// the table tracks recent traffic rather than all traffic ever.
pub const RATE_LIMIT_COUNTER_RETENTION_SECONDS: i64 = 600;

/// **Deployment-scale parameters**: the service-protection layer's two
/// resource-class buckets (docs/RATE_LIMITING_DECISIONS.md §2/§3) and the
/// RL-001 per-`client_id` ceiling (§3).
///
/// These are the only rate-limit numbers in this module that scale with
/// *how many users a deployment serves*, which is why they are
/// configuration and the per-actor thresholds above are not. The tiers'
/// own per-IP limits (`LOGIN_RATE_LIMIT`, `ADMIN_RATE_LIMIT`,
/// `DEFAULT_RATE_LIMIT`, `EXPENSIVE_RATE_LIMIT`) encode *attack cost* for
/// one caller - how many password guesses or admin actions a single actor
/// may attempt - which does not change because the deployment grew, so
/// they stay compile-time constants.
///
/// Until `docs/FROST_SCALE_REPORT.md` these were, in this module's own
/// words, "conservative placeholders" with no measurement behind them.
/// That report supplied both halves of the missing arithmetic - the real
/// demand a 100k-user deployment generates, and the real capacity this
/// server has - so the defaults below are derived, not guessed:
///
/// **Cheap-class peak demand at 100,000 active users** (every non-FROST
/// route shares this bucket):
///
/// | Source | Arithmetic | req/s |
/// |---|---|---|
/// | Refresh floor (3600s access tokens) | 100_000 / 3_600 | 27.8 |
/// | Fresh logins, 5 cheap calls each | (100_000 / 86_400) x 4 peak x 5 | 23.1 |
/// | Session reads (`userinfo`, `/v1/me`), one per token lifetime | 100_000 / 3_600 | 27.8 |
/// | Discovery/JWKS (RP-cached) | - | ~1.0 |
/// | **Total peak** | | **~80** |
///
/// `service_cheap_refill_per_second` is that peak x2 headroom = **160/s**
/// (the same 2x multiple the FROST report used for its own Level B
/// target). Sanity check against measured capacity, which is the other
/// half of a service-protection number: the coordinator ran clean to 2000
/// req/s and first broke at 2200, so 160/s sheds an order of magnitude
/// before the server itself degrades - still real protection, not a
/// formality.
///
/// `service_cheap_capacity` = **800**, five seconds of that refill (ten
/// seconds of actual peak demand). Capacity is the size of the
/// instantaneous flood a bucket releases after idling at full, so it is
/// bounded from *both* sides: large enough to absorb a genuine
/// multi-second retry storm when an RP recovers from a blip, small enough
/// that dumping it all at once stays under the 2000 req/s the server is
/// measured to handle cleanly.
///
/// **Expensive class** (`register/finish`, `recovery/redeem` - each a real
/// FROST ceremony). Steady-state registration for a mature 100k service
/// is negligible (~0.002/s at 1%/week churn); the binding case is
/// onboarding. Sizing for a launch that brings 10% of the base in a
/// 4-hour window: 10_000 / 14_400 = 0.69/s, x2 headroom = **1.5/s**, with
/// capacity **30** (20s of refill) because signup traffic is genuinely
/// bursty - a link shared at once - and each ceremony measured ~2.5ms, so
/// 1.5/s is a fraction of a percent of demonstrated signer throughput.
/// The shipped 0.33/s could not onboard a large user base at all.
///
/// **Per-`client_id`** = **4800 per 60s** (80/s). A single-RP deployment -
/// the realistic shape for a dedicated identity provider - carries the
/// entire cheap-class peak under one `client_id`, so this must admit the
/// full 80/s or the global bucket's headroom is unreachable. It stops
/// short of the global sustained rate on purpose: one RP can reach
/// documented peak, but the 2x headroom stays shared service protection
/// rather than something a single relying party can monopolize.
///
/// **Deployment hazard, not fixed by any number here**: behind a reverse
/// proxy, `TRUSTED_PROXY_IPS` must name that proxy, or `resolve_client_ip`
/// correctly falls back to the TCP peer - the proxy - and every request in
/// the deployment lands in one per-IP bucket, capping the whole service at
/// `DEFAULT_RATE_LIMIT` (100/60s = 1.67 req/s) no matter what these
/// values say.
///
/// Not to be confused with `MACHINE_RATE_LIMIT`'s reasoning, which
/// *deliberately* gives one IP a large budget on two machine-to-machine
/// routes. This paragraph is about per-IP fairness breaking by accident for
/// everyone; that one is about per-IP fairness being the wrong control for a
/// route whose legitimate caller really is a single machine.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateLimitConfig {
    pub service_cheap_capacity: f64,
    pub service_cheap_refill_per_second: f64,
    pub service_expensive_capacity: f64,
    pub service_expensive_refill_per_second: f64,
    pub client_rate_limit: i64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            service_cheap_capacity: 800.0,
            service_cheap_refill_per_second: 160.0,
            service_expensive_capacity: 30.0,
            service_expensive_refill_per_second: 1.5,
            client_rate_limit: 4800,
        }
    }
}

impl RateLimitConfig {
    /// Reads each value from its own environment variable, falling back to
    /// the derived 100k-scale default when unset or unparseable. A
    /// deployment serving far fewer users should tighten these; the
    /// defaults are sized for the documented target, not for the smallest
    /// possible install. Non-positive values are rejected in favor of the
    /// default - a zero refill rate would wedge the bucket closed
    /// permanently, which is a worse failure than ignoring a typo.
    pub fn from_env() -> Self {
        let defaults = Self::default();
        fn positive_f64(name: &str, fallback: f64) -> f64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|v| *v > 0.0)
                .unwrap_or(fallback)
        }
        Self {
            service_cheap_capacity: positive_f64(
                "SERVICE_CHEAP_CAPACITY",
                defaults.service_cheap_capacity,
            ),
            service_cheap_refill_per_second: positive_f64(
                "SERVICE_CHEAP_REFILL_PER_SECOND",
                defaults.service_cheap_refill_per_second,
            ),
            service_expensive_capacity: positive_f64(
                "SERVICE_EXPENSIVE_CAPACITY",
                defaults.service_expensive_capacity,
            ),
            service_expensive_refill_per_second: positive_f64(
                "SERVICE_EXPENSIVE_REFILL_PER_SECOND",
                defaults.service_expensive_refill_per_second,
            ),
            client_rate_limit: std::env::var("CLIENT_RATE_LIMIT")
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(defaults.client_rate_limit),
        }
    }
}

/// Increments and checks the per-`client_id` bucket for `route` - `true`
/// if the request may proceed. Reuses `RateLimitRepository` directly,
/// the same increment-and-check shape every other dimension in this
/// module already uses.
pub async fn client_dimension_admits(
    pool: &sqlx::PgPool,
    route: &str,
    client_id: &str,
    limit: i64,
) -> Result<bool, sqlx::Error> {
    let count = RateLimitRepository::new(pool)
        .increment_and_get(
            &format!("client:{route}:{client_id}"),
            CLIENT_RATE_WINDOW_SECONDS,
        )
        .await?;
    Ok(count <= limit)
}

/// Parses `TRUSTED_PROXY_IPS`: comma-separated addresses or CIDR networks.
/// Every entry must parse. A malformed or empty entry, a network that
/// covers every address (`/0`), or a network with host bits set
/// (`10.0.0.1/8`) is an error rather than being dropped or widened: this
/// setting decides whose `X-Forwarded-For` may choose a rate-limit bucket,
/// and a typo must not silently narrow or widen that trust.
pub fn parse_trusted_proxy_networks(raw: &str) -> Result<Vec<ipnet::IpNet>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    raw.split(',')
        .map(str::trim)
        .map(|entry| {
            if entry.is_empty() {
                return Err("TRUSTED_PROXY_IPS contains an empty entry".to_string());
            }
            let network = if entry.contains('/') {
                entry
                    .parse::<ipnet::IpNet>()
                    .map_err(|_| format!("invalid TRUSTED_PROXY_IPS entry: {entry}"))?
            } else {
                ipnet::IpNet::from(
                    entry
                        .parse::<IpAddr>()
                        .map_err(|_| format!("invalid TRUSTED_PROXY_IPS entry: {entry}"))?,
                )
            };
            // A v4-mapped entry (`::ffff:10.0.0.1`, `::ffff:10.0.0.0/104`) names
            // IPv4 hosts; peers and hops are compared in canonical (IPv4) form,
            // so the entry must be too or it would silently never match.
            let network = match network {
                ipnet::IpNet::V6(v6) if v6.prefix_len() >= 96 => match v6.addr().to_ipv4_mapped() {
                    Some(v4) => ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96)
                        .map(ipnet::IpNet::V4)
                        .map_err(|_| format!("invalid TRUSTED_PROXY_IPS entry: {entry}"))?,
                    None => network,
                },
                other => other,
            };
            if network.prefix_len() == 0 {
                return Err(format!(
                    "TRUSTED_PROXY_IPS entry {entry} would trust every address"
                ));
            }
            // `10.0.0.1/8` would trust all of 10/8; it is ambiguous between
            // one host and the network, so say both and refuse.
            if network.addr() != network.network() {
                return Err(format!(
                    "TRUSTED_PROXY_IPS entry {entry} has host bits set: write {} for the \
                     whole network or {} for the single host",
                    network.trunc(),
                    network.addr()
                ));
            }
            Ok(network)
        })
        .collect()
}

/// The hop count held when no proxy is trusted. It is never used then:
/// `resolve_client_ip` does not read `X-Forwarded-For` from an untrusted peer.
pub const DEFAULT_TRUSTED_PROXY_HOPS: usize = 1;
/// Upper bound on `TRUSTED_PROXY_HOPS`. A longer chain is far more likely a
/// typo than a real topology, and a wrong count misattributes clients.
pub const MAX_TRUSTED_PROXY_HOPS: usize = 8;

/// Parses `TRUSTED_PROXY_HOPS`: how many appending proxies stand between
/// the client and the coordinator.
///
/// It is **required** whenever `TRUSTED_PROXY_IPS` is non-empty. There is no
/// safe default: assuming one proxy behind a two-proxy chain silently keys
/// every client on the inner proxy's address. A value that is not an
/// integer in `1..=MAX_TRUSTED_PROXY_HOPS`, a missing value while proxies
/// are trusted, or a value set while none are, is an error - a wrong count
/// hands the bucket to the wrong entry, so it must not be guessed at or
/// ignored.
pub fn parse_trusted_proxy_hops(
    raw: Option<&str>,
    trusted_proxies_configured: bool,
) -> Result<usize, String> {
    let Some(raw) = raw else {
        if trusted_proxies_configured {
            return Err(
                "TRUSTED_PROXY_IPS is set but TRUSTED_PROXY_HOPS is not: set it to the number of \
                 appending proxies in front of this coordinator (1 for a single proxy)"
                    .to_string(),
            );
        }
        return Ok(DEFAULT_TRUSTED_PROXY_HOPS);
    };
    if !trusted_proxies_configured {
        return Err(
            "TRUSTED_PROXY_HOPS is set but TRUSTED_PROXY_IPS is empty: no forwarded address \
             would ever be honored"
                .to_string(),
        );
    }
    match raw.trim().parse::<usize>() {
        Ok(hops) if (1..=MAX_TRUSTED_PROXY_HOPS).contains(&hops) => Ok(hops),
        _ => Err(format!(
            "invalid TRUSTED_PROXY_HOPS {raw:?}: must be an integer from 1 to {MAX_TRUSTED_PROXY_HOPS}"
        )),
    }
}

/// Resolves the address a rate-limit bucket should be keyed on.
///
/// Uses the real TCP peer unless that peer is a configured trusted proxy;
/// an untrusted peer's `X-Forwarded-For` is ignored outright.
///
/// For a trusted peer, the client is selected by position. Each of the
/// `trusted_hops` appending proxies adds exactly one entry - the address it
/// observed - so the client is the `trusted_hops`-th entry from the right,
/// and everything to its left was written by the client and never chooses
/// the bucket. Position, not network membership, picks the client: a client
/// whose own address falls inside a trusted network (a VPC where the load
/// balancer and internal callers share one CIDR) is still recognized as the
/// client rather than skipped over to the value it forged.
///
/// The `trusted_hops - 1` entries to the client's right were added by inner
/// proxies, so each must be a trusted address; if one is not, the request
/// did not arrive through the configured chain (for example it skipped an
/// outer proxy), and the peer is used instead.
///
/// Also falls back to the direct peer when the header is absent, repeated
/// (two headers cannot be ordered reliably), not valid UTF-8, shorter than
/// `trusted_hops`, or malformed at any position it reads.
///
/// Not closed here, by design: a client that can connect to the coordinator
/// directly from inside a trusted network is itself a trusted peer and can
/// write the header. Only network isolation between clients and the
/// coordinator closes that.
pub fn resolve_client_ip(
    peer: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &[ipnet::IpNet],
    trusted_hops: usize,
) -> IpAddr {
    // Compare and key in canonical form: a dual-stack `[::]` socket reports an
    // IPv4 peer as `::ffff:a.b.c.d`, and a proxy may write a hop either way.
    let peer = peer.to_canonical();
    let is_trusted = |ip: IpAddr| trusted_proxies.iter().any(|network| network.contains(&ip));
    if trusted_hops == 0 || !is_trusted(peer) {
        return peer;
    }
    let mut values = headers.get_all("x-forwarded-for").iter();
    let Some(value) = values.next() else {
        return peer;
    };
    if values.next().is_some() {
        return peer;
    }
    let Ok(value) = value.to_str() else {
        return peer;
    };
    let mut from_right = value.split(',').rev();
    for _ in 1..trusted_hops {
        match from_right.next().and_then(parse_forwarded_hop) {
            Some(inner_proxy) if is_trusted(inner_proxy) => {}
            _ => return peer,
        }
    }
    from_right
        .next()
        .and_then(parse_forwarded_hop)
        .unwrap_or(peer)
}

/// One `X-Forwarded-For` entry, as the canonical client address.
///
/// Accepted forms, decided in this order:
/// 1. a bare address - IPv4, or IPv6 written unbracketed (it contains
///    colons, so it is tried first and never read as address-plus-port);
/// 2. `[IPv6]:port` - bracketed, as AWS ALB writes it with
///    `routing.http.xff_client_port.enabled`;
/// 3. `IPv4:port` - exactly one colon, as ALB writes IPv4 with a port.
///
/// The port is the client's ephemeral source port: it is discarded and
/// never keyed. Anything else is malformed (`None`), and the caller falls
/// back to the direct peer.
fn parse_forwarded_hop(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim();
    let ip = if let Ok(ip) = hop.parse::<IpAddr>() {
        ip
    } else if hop.starts_with('[') {
        hop.parse::<std::net::SocketAddrV6>()
            .ok()?
            .ip()
            .to_owned()
            .into()
    } else if hop.matches(':').count() == 1 {
        hop.parse::<std::net::SocketAddrV4>()
            .ok()?
            .ip()
            .to_owned()
            .into()
    } else {
        return None;
    };
    Some(ip.to_canonical())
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
    // A v4-mapped address (`::ffff:a.b.c.d`, how a dual-stack `[::]` socket
    // reports IPv4 peers) is an IPv4 client. Masked as IPv6 it would land in
    // `::/64` together with every other IPv4 client.
    match ip.to_canonical() {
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
    // The tripped bucket's identity (IP, client_id) is NOT logged: it is
    // attacker-controlled input and, for the per-IP tier, personal data. The
    // matched path is already on the surrounding request span.
    tracing::warn!(
        event = "rate_limit_trip",
        retry_after_seconds,
        "request rejected by a rate limiter"
    );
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
    let client_ip = resolve_client_ip(
        peer.ip(),
        &headers,
        &state.trusted_proxy_ips,
        state.trusted_proxy_hops,
    );
    match enforce(
        &state,
        "login",
        matched_path.as_str(),
        client_ip,
        LOGIN_RATE_LIMIT,
        LOGIN_RATE_WINDOW_SECONDS,
        "cheap",
        state.rate_limits.service_cheap_capacity,
        state.rate_limits.service_cheap_refill_per_second,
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
    let client_ip = resolve_client_ip(
        peer.ip(),
        &headers,
        &state.trusted_proxy_ips,
        state.trusted_proxy_hops,
    );
    match enforce(
        &state,
        "admin",
        matched_path.as_str(),
        client_ip,
        ADMIN_RATE_LIMIT,
        ADMIN_RATE_WINDOW_SECONDS,
        "cheap",
        state.rate_limits.service_cheap_capacity,
        state.rate_limits.service_cheap_refill_per_second,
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
    let client_ip = resolve_client_ip(
        peer.ip(),
        &headers,
        &state.trusted_proxy_ips,
        state.trusted_proxy_hops,
    );
    match enforce(
        &state,
        "default",
        matched_path.as_str(),
        client_ip,
        DEFAULT_RATE_LIMIT,
        DEFAULT_RATE_WINDOW_SECONDS,
        "cheap",
        state.rate_limits.service_cheap_capacity,
        state.rate_limits.service_cheap_refill_per_second,
    )
    .await
    {
        Ok((true, _)) => next.run(request).await,
        Ok((false, retry_after)) => rate_limited_response(retry_after),
        Err(e) => e.into_response(),
    }
}

/// Machine-to-machine routes - see `MACHINE_RATE_LIMIT` for why these do not
/// belong on the default tier. Service class is "cheap": both are a single
/// indexed SELECT.
pub async fn machine_tier(
    State(state): State<AppState>,
    matched_path: MatchedPath,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let client_ip = resolve_client_ip(
        peer.ip(),
        &headers,
        &state.trusted_proxy_ips,
        state.trusted_proxy_hops,
    );
    match enforce(
        &state,
        "machine",
        matched_path.as_str(),
        client_ip,
        MACHINE_RATE_LIMIT,
        MACHINE_RATE_WINDOW_SECONDS,
        "cheap",
        state.rate_limits.service_cheap_capacity,
        state.rate_limits.service_cheap_refill_per_second,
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
/// `/health` and `/metrics`: a per-client limit plus telemetry's own global
/// bucket, isolated from every authentication route's budget.
pub async fn telemetry_tier(
    State(state): State<AppState>,
    matched_path: MatchedPath,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let client_ip = resolve_client_ip(
        peer.ip(),
        &headers,
        &state.trusted_proxy_ips,
        state.trusted_proxy_hops,
    );
    match enforce(
        &state,
        "telemetry",
        matched_path.as_str(),
        client_ip,
        TELEMETRY_RATE_LIMIT,
        TELEMETRY_RATE_WINDOW_SECONDS,
        "telemetry",
        TELEMETRY_SERVICE_CAPACITY,
        TELEMETRY_SERVICE_REFILL_PER_SECOND,
    )
    .await
    {
        Ok((true, _)) => next.run(request).await,
        Ok((false, retry_after)) => rate_limited_response(retry_after),
        Err(e) => e.into_response(),
    }
}

pub async fn expensive_tier(
    State(state): State<AppState>,
    matched_path: MatchedPath,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let client_ip = resolve_client_ip(
        peer.ip(),
        &headers,
        &state.trusted_proxy_ips,
        state.trusted_proxy_hops,
    );
    match enforce(
        &state,
        "expensive",
        matched_path.as_str(),
        client_ip,
        EXPENSIVE_RATE_LIMIT,
        EXPENSIVE_RATE_WINDOW_SECONDS,
        "expensive",
        state.rate_limits.service_expensive_capacity,
        state.rate_limits.service_expensive_refill_per_second,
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
        let resolved = resolve_client_ip(ip(203, 0, 113, 1), &headers, &[], 1);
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
        let resolved = resolve_client_ip(proxy, &headers, &[proxy.into()], 1);
        assert_eq!(resolved, ip(9, 9, 9, 9));
    }

    #[test]
    fn trusted_peer_without_forwarded_header_falls_back_to_peer() {
        let proxy = ip(10, 0, 0, 1);
        let resolved = resolve_client_ip(proxy, &HeaderMap::new(), &[proxy.into()], 1);
        assert_eq!(resolved, proxy);
    }

    /// Two appending proxies (an edge at 10.0.0.1 in front of the direct
    /// peer): the client is the second entry from the right.
    #[test]
    fn two_trusted_hops_take_the_second_entry_from_the_right() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.77, 9.9.9.9, 10.0.0.1"),
        );
        let resolved = resolve_client_ip(proxy, &headers, &[proxy.into()], 2);
        assert_eq!(
            resolved,
            ip(9, 9, 9, 9),
            "the edge proxy appended 9.9.9.9; the forged 198.51.100.77 must not choose the bucket"
        );
    }

    /// Configured for two proxies, but the request skipped the outer one and
    /// reached the inner proxy directly: the entry where an inner proxy's
    /// address should be is the client's own. Counting two from the right
    /// would hand the bucket to the forged prefix; the chain is not the
    /// configured one, so the direct peer is used instead.
    #[test]
    fn a_request_that_bypassed_an_outer_proxy_falls_back_to_the_peer() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.77, 203.0.113.9"),
        );
        assert_eq!(
            resolve_client_ip(proxy, &headers, &[proxy.into()], 2),
            proxy
        );
    }

    #[test]
    fn a_chain_shorter_than_the_hop_count_falls_back_to_the_peer() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(
            resolve_client_ip(proxy, &headers, &[proxy.into()], 2),
            proxy
        );
    }

    #[test]
    fn trusted_proxy_hops_parsing() {
        // No trusted proxy: forwarded headers are never read, the count is moot.
        assert_eq!(parse_trusted_proxy_hops(None, false), Ok(1));
        // Trusted proxies but no count: guessing 1 silently collapses every
        // client behind a two-proxy chain into the inner proxy's bucket.
        assert!(
            parse_trusted_proxy_hops(None, true).is_err(),
            "TRUSTED_PROXY_HOPS must be explicit whenever TRUSTED_PROXY_IPS is set"
        );
        assert_eq!(parse_trusted_proxy_hops(Some("2"), true), Ok(2));
        assert_eq!(parse_trusted_proxy_hops(Some(" 8 "), true), Ok(8));
        for bad in ["0", "9", "-1", "", "two", "1.5"] {
            assert!(
                parse_trusted_proxy_hops(Some(bad), true).is_err(),
                "{bad:?}"
            );
        }
        assert!(parse_trusted_proxy_hops(Some("1"), false).is_err());
    }

    /// Ingress controllers rarely keep one address; a network must cover
    /// whichever address the direct peer currently has, and only that range.
    #[test]
    fn proxy_cidr_covers_changing_direct_peer_addresses() {
        let Ok(networks) = parse_trusted_proxy_networks("10.20.0.0/16, 2001:db8::/64") else {
            panic!("valid IPv4 and IPv6 CIDRs must parse")
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(
            resolve_client_ip(ip(10, 20, 8, 7), &headers, &networks, 1),
            ip(203, 0, 113, 9),
            "a peer inside the trusted network may supply the client address"
        );
        assert_eq!(
            resolve_client_ip(ip(10, 21, 8, 7), &headers, &networks, 1),
            ip(10, 21, 8, 7),
            "a peer outside the trusted network must not"
        );
    }

    /// Review finding (PR #14): a trusted CIDR wide enough to contain real
    /// clients - a VPC where the load balancer and internal callers share
    /// 10.0.0.0/8 - must not let a client's own trusted-looking address be
    /// skipped so that the value it forged to its left decides the bucket.
    #[test]
    fn client_inside_trusted_cidr_cannot_hand_the_bucket_to_its_forged_prefix() {
        let Ok(networks) = parse_trusted_proxy_networks("10.0.0.0/8") else {
            panic!("valid CIDR must parse")
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.77, 10.1.2.3"),
        );
        assert_eq!(
            resolve_client_ip(ip(10, 0, 0, 1), &headers, &networks, 1),
            ip(10, 1, 2, 3),
            "the proxy appended 10.1.2.3; the forged 198.51.100.77 must not choose the bucket"
        );
    }

    #[test]
    fn malformed_empty_or_universal_proxy_entries_are_rejected() {
        assert!(parse_trusted_proxy_networks("10.0.0.0/33").is_err());
        assert!(parse_trusted_proxy_networks("0.0.0.0/0").is_err());
        assert!(parse_trusted_proxy_networks("::/0").is_err());
        assert!(parse_trusted_proxy_networks("10.0.0.1,not-an-ip").is_err());
        assert!(parse_trusted_proxy_networks("10.0.0.1,,10.0.0.2").is_err());
        assert_eq!(parse_trusted_proxy_networks("  "), Ok(Vec::new()));
        assert_eq!(
            parse_trusted_proxy_networks("10.0.0.1").map(|n| n.len()),
            Ok(1)
        );
    }

    /// `10.0.0.1/8` is almost certainly a typo for one host or for the
    /// network, and taken literally it trusts every address in 10/8 at the
    /// peer gate. A network with host bits set is ambiguous, so it is refused
    /// instead of silently widened.
    #[test]
    fn proxy_networks_with_host_bits_set_are_rejected() {
        for ambiguous in ["10.0.0.1/8", "192.168.1.7/24", "2001:db8::1/64"] {
            assert!(
                parse_trusted_proxy_networks(ambiguous).is_err(),
                "{ambiguous} has host bits set and must not be accepted"
            );
        }
        for exact in [
            "10.0.0.0/8",
            "10.0.0.1/32",
            "10.0.0.1",
            "2001:db8::/64",
            "2001:db8::1",
        ] {
            assert!(
                parse_trusted_proxy_networks(exact).is_ok(),
                "{exact} is unambiguous and must be accepted"
            );
        }
    }

    /// The proxy appends the address it observed to whatever the client
    /// sent. The leftmost entry is therefore client-controlled: honoring it
    /// lets any client pick (or spread across) rate-limit buckets at will.
    #[test]
    fn appended_client_supplied_forwarded_address_cannot_choose_bucket() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.77, 203.0.113.9"),
        );
        let resolved = resolve_client_ip(proxy, &headers, &[proxy.into()], 1);
        assert_eq!(
            resolved,
            ip(203, 0, 113, 9),
            "the client-supplied leftmost value must not override the hop the proxy observed"
        );
    }

    /// Two `X-Forwarded-For` headers cannot be ordered against each other
    /// reliably, so neither may choose the bucket.
    #[test]
    fn ambiguous_duplicate_forwarded_headers_fall_back_to_direct_peer() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.77"));
        headers.append("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(
            resolve_client_ip(proxy, &headers, &[proxy.into()], 1),
            proxy
        );
    }

    /// A malformed hop on the trusted right-hand path means the chain
    /// cannot be trusted at all; skipping it would hand the bucket to
    /// whatever the client wrote further left.
    #[test]
    fn malformed_nearest_hop_falls_back_to_direct_peer() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.77, not-an-ip"),
        );
        assert_eq!(
            resolve_client_ip(proxy, &headers, &[proxy.into()], 1),
            proxy
        );
    }

    #[test]
    fn trusted_peer_with_malformed_forwarded_header_falls_back_to_peer() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        let resolved = resolve_client_ip(proxy, &headers, &[proxy.into()], 1);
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

    fn mapped(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V6(Ipv4Addr::new(a, b, c, d).to_ipv6_mapped())
    }

    /// A coordinator bound to `[::]` on a dual-stack Linux socket (the kernel
    /// default) sees IPv4 clients as `::ffff:a.b.c.d`. Every such address
    /// shares its first 64 bits (`::`), so masking it like native IPv6
    /// would put every IPv4 client in the world into one bucket.
    #[test]
    fn ipv4_mapped_clients_are_bucketed_as_ipv4() {
        assert_eq!(ip_bucket_key(mapped(203, 0, 113, 5)), "203.0.113.5");
        assert_ne!(
            ip_bucket_key(mapped(203, 0, 113, 5)),
            ip_bucket_key(mapped(198, 51, 100, 9)),
            "two different IPv4 clients arriving as v4-mapped IPv6 must not share a bucket"
        );
    }

    /// The trusted proxy at 10.0.0.1 arrives as ::ffff:10.0.0.1 on a
    /// dual-stack socket; it is the same peer and must pass the peer gate.
    #[test]
    fn ipv4_mapped_peer_matches_its_ipv4_trust_entry() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        let Ok(networks) = parse_trusted_proxy_networks("10.0.0.1") else {
            panic!("valid entry")
        };
        assert_eq!(
            resolve_client_ip(mapped(10, 0, 0, 1), &headers, &networks, 1),
            ip(203, 0, 113, 9)
        );
    }

    /// A forwarded hop written in v4-mapped form is the same client as its
    /// IPv4 form, and must key the same bucket.
    #[test]
    fn ipv4_mapped_forwarded_hop_resolves_to_ipv4() {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("::ffff:203.0.113.9"),
        );
        assert_eq!(
            resolve_client_ip(proxy, &headers, &[proxy.into()], 1),
            ip(203, 0, 113, 9)
        );
    }

    /// An operator may write the proxy in the form their tooling showed them.
    /// `::ffff:10.0.0.1` names the same host as `10.0.0.1` and must match it.
    #[test]
    fn ipv4_mapped_trust_entry_matches_the_ipv4_peer() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        let Ok(networks) = parse_trusted_proxy_networks("::ffff:10.0.0.1") else {
            panic!("valid entry")
        };
        assert_eq!(
            resolve_client_ip(ip(10, 0, 0, 1), &headers, &networks, 1),
            ip(203, 0, 113, 9)
        );
    }

    fn resolve_one_hop(value: &'static str) -> IpAddr {
        let proxy = ip(10, 0, 0, 1);
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static(value));
        resolve_client_ip(proxy, &headers, &[proxy.into()], 1)
    }

    /// AWS ALB with `routing.http.xff_client_port.enabled` appends
    /// `ip:port` (IPv4) or `[ip]:port` (IPv6). The port is the client's
    /// ephemeral source port: discarded, never part of the bucket.
    #[test]
    fn alb_client_port_form_resolves_to_the_address() {
        assert_eq!(
            resolve_one_hop("198.51.100.77, 203.0.113.7:51234"),
            ip(203, 0, 113, 7)
        );
        assert_eq!(
            resolve_one_hop("203.0.113.7:51234"),
            resolve_one_hop("203.0.113.7:443"),
            "two connections from one client differ only in source port: one bucket"
        );
        let v6: IpAddr = "2001:db8::7".parse().unwrap_or(ip(0, 0, 0, 0));
        assert_eq!(resolve_one_hop("[2001:db8::7]:443"), v6);
        assert_eq!(
            resolve_one_hop("[::ffff:203.0.113.7]:443"),
            ip(203, 0, 113, 7),
            "a bracketed v4-mapped address with a port is still the IPv4 client"
        );
    }

    /// The disambiguation rule's edges: a bare (unbracketed) IPv6 address is
    /// an address, never address-plus-port; anything that is neither a bare
    /// address, `[v6]:port` nor `v4:port` with a valid port is malformed and
    /// falls back to the direct peer.
    #[test]
    fn client_port_form_edges() {
        let v6: IpAddr = "2001:db8::7".parse().unwrap_or(ip(0, 0, 0, 0));
        assert_eq!(resolve_one_hop("2001:db8::7"), v6);
        let proxy = ip(10, 0, 0, 1);
        for malformed in [
            "203.0.113.7:",
            "203.0.113.7:99999",
            "203.0.113.7:80:80",
            "[2001:db8::7]",
            "[2001:db8::7]:",
            "2001:db8::7]:443",
            "[203.0.113.7]:443",
            "[2001:db8::7]:443x",
        ] {
            assert_eq!(
                resolve_one_hop(malformed),
                proxy,
                "{malformed:?} must be malformed"
            );
        }
    }

    #[test]
    fn retention_outlives_every_window() {
        for window in [
            super::LOGIN_RATE_WINDOW_SECONDS,
            super::ADMIN_RATE_WINDOW_SECONDS,
            super::DEFAULT_RATE_WINDOW_SECONDS,
            super::MACHINE_RATE_WINDOW_SECONDS,
            super::EXPENSIVE_RATE_WINDOW_SECONDS,
            super::CLIENT_RATE_WINDOW_SECONDS,
            super::TELEMETRY_RATE_WINDOW_SECONDS,
        ] {
            assert!(
                super::RATE_LIMIT_COUNTER_RETENTION_SECONDS > window,
                "counter retention must exceed the {window}s window, or a live window \
                 could be pruned and a client's budget reset"
            );
        }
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

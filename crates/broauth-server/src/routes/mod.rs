mod admin;
mod login;
mod observability;
pub mod oidc;
mod recovery;
mod register;
mod session;
mod totp;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, Method, header};
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::{delete, get, post};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};

use crate::rate_limit;
use crate::state::AppState;

/// Ceiling on any request body this API reads. axum's per-extractor default
/// was 2 MiB, so with `serve::DEFAULT_MAX_CONNECTIONS` (8192) connections open
/// one client could hold ~16 GiB of buffered bodies. The largest legitimate
/// request is far smaller: OPAQUE messages are a few hundred bytes, and a
/// client registration is bounded by `oidc::register`'s own limits to ~21 KiB.
/// A larger body is refused with 413 before it is parsed
/// (`tests/request_limits_tests.rs`).
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;

/// The Phase 4 browser login page (`broauth-web`'s wasm-bindgen output +
/// its `index.html`) - a sibling crate directory, resolved relative to
/// this crate's own manifest at compile time rather than assuming a
/// specific process working directory at runtime.
///
/// This compile-time default is only valid when the build tree is still
/// present at runtime (a native `cargo run`/`cargo test`, where
/// `broauth-web` genuinely sits next to `broauth-server` on disk). It is
/// NOT valid in the Docker multi-stage build: the runtime image is a
/// fresh filesystem containing only what `broauth-server.Dockerfile`
/// explicitly `COPY`s, which does not include the *builder* stage's
/// `crates/broauth-server` directory - so the embedded
/// `.../broauth-server/../broauth-web/static` path ENOENTs on that
/// missing intermediate component before it ever reaches `..`, even
/// though `crates/broauth-web/static` genuinely exists right next to it.
/// (Confirmed directly: `ls` on the canonical path succeeds inside the
/// running container; `ls` on this exact compiled path fails.) Docker
/// sets `LOGIN_PAGE_DIR` to the real, `COPY`-verified runtime path to
/// override this default - see that Dockerfile's own comment.
pub(crate) fn login_page_dir() -> String {
    std::env::var("LOGIN_PAGE_DIR").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../broauth-web/static").to_string()
    })
}

fn login_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/register/start", post(register::register_start))
        .route("/v1/auth/login/start", post(login::login_start))
        .route("/v1/auth/login/finish", post(login::login_finish))
        .route("/v1/auth/recovery/register", post(recovery::register))
        .route("/v1/auth/totp/enroll", post(totp::enroll))
        .route("/v1/auth/totp/confirm", post(totp::confirm))
}

/// RL-004 (docs/RATE_LIMITING_SECURITY_MODEL.md §4,
/// docs/RATE_LIMITING_DECISIONS.md §3): the two routes that trigger a
/// real FROST signing ceremony - a genuine network round trip to the
/// separate signer processes, not just a database write - split out of
/// `login_routes()` into their own group so `rate_limit::expensive_tier`
/// can check them against the "expensive" service-protection resource
/// class instead of "cheap", independent of every other login-tier
/// route's budget.
fn expensive_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/register/finish", post(register::register_finish))
        .route("/v1/auth/recovery/redeem", post(recovery::redeem))
}

fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/users", get(admin::list_users))
        .route(
            "/v1/admin/users/{user_id}/disable",
            post(admin::disable_user),
        )
        // Same AdminSession auth as every other admin route - re-enabling is
        // not a new privilege surface, it is the inverse of disable.
        .route("/v1/admin/users/{user_id}/enable", post(admin::enable_user))
        .route("/v1/admin/audit-log", get(admin::list_audit_log))
        .route(
            "/v1/admin/credentials/{admin_id}/revoke",
            post(admin::revoke_credential),
        )
}

/// `/health` and `/metrics` (release blocker B2, docs/RUNBOOK.md) -
/// deliberately its own group, merged into both `router` and
/// `router_without_rate_limits` without ever being wrapped by any of the
/// three `rate_limit` tiers - see `observability`'s own module doc comment
/// for why.
///
/// **Changed:** `router` now wraps this group in `rate_limit::telemetry_tier` -
/// a per-client limit plus telemetry's own global bucket, isolated from every
/// authentication route's budget. `/health` fans out to every signer per
/// call, so leaving it unthrottled made it an unauthenticated amplifier. Only
/// `router_without_rate_limits` (tests) still serves it unthrottled.
fn observability_routes() -> Router<AppState> {
    Router::new()
        .route("/health", get(observability::health))
        .route("/metrics", get(observability::metrics_handler))
}

/// The two cookie-authenticated endpoints (`browser_sessions` cookie, see
/// `authorize.rs`'s own doc comment) - deliberately excluded from
/// `cors_layer` below. A real SPA relying party navigates the browser here
/// with a top-level redirect (`window.location = ...`), never a
/// `fetch`/XHR call, so CORS headers are irrelevant to how these are
/// actually used; adding them would only widen this cookie's exposure for
/// no real interoperability gain.
fn session_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/oidc/authorize", get(oidc::authorize))
        .route(
            "/v1/oidc/authorize/complete",
            post(oidc::authorize_complete),
        )
}

/// The bearer/DPoP-authenticated (or unauthenticated-public-metadata) part
/// of the OIDC API surface - real, mainstream SPA relying parties running
/// authorization_code+PKCE entirely in the browser call `token` and
/// `userinfo` directly via `fetch` from their own origin, which fails the
/// browser's CORS preflight before broauth-server ever sees the request
/// unless this group publishes matching `Access-Control-Allow-*` headers
/// (`cors_layer`, wired onto this exact group in `router`/
/// `router_without_rate_limits` below). None of these rely on a cookie, so
/// exposing them cross-origin (to only the operator-configured
/// `AppState::cors_allowed_origins`, never a wildcard) carries none of
/// `session_routes`'s risk.
fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/token/revoke", post(session::revoke_token))
        .route("/v1/logout-all", post(session::logout_all))
        .route("/v1/oidc/revoke", post(oidc::revoke))
        .route("/v1/me", get(session::get_me))
        .route("/v1/me", delete(session::delete_me))
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route("/.well-known/jwks.json", get(oidc::jwks))
        .route("/v1/oidc/token", post(oidc::token))
        .route("/v1/oidc/userinfo", get(oidc::userinfo))
        .route("/v1/oidc/register", post(oidc::register_client))
}

/// The machine-to-machine surface: routes a *resource server* calls on its
/// own behalf, at its own inbound request rate, rather than on behalf of a
/// browser. Both are unauthenticated by necessity - every client this server
/// registers is public, so there is no secret to demand - and both are
/// deliberately outside `cors_layer`, because nothing here is called from a
/// browser and advertising them cross-origin would only widen their reach.
///
/// They get `rate_limit::machine_tier` rather than the default tier: see
/// `rate_limit::MACHINE_RATE_LIMIT` for why 100/60s per IP makes the
/// documented integration path unusable, and why a loose per-IP budget is
/// defensible on these two specifically.
fn machine_routes() -> Router<AppState> {
    Router::new()
        // RFC 7662. You must already hold the token to ask about it, and
        // every negative answer is byte-identical. See the module docs for
        // the disclosure this does and does not represent.
        .route("/v1/oidc/introspect", post(oidc::introspect))
        // The revocation feed. Gated on BROAUTH_REVOCATION_FEED_TOKEN and
        // 404 when unset - it is a bulk disclosure of who was revoked and
        // when, not a per-token lookup. See routes::oidc::revocations.
        .route("/v1/oidc/revocations", get(oidc::revocations))
}

/// Builds the `CorsLayer` applied to `api_routes` alone. Safe-by-default:
/// an empty `cors_allowed_origins` (`AppState`'s own default, `main.rs`'s
/// `CORS_ALLOWED_ORIGINS` unset) produces `AllowOrigin::list([])`, which
/// never matches any real `Origin` header a browser sends - equivalent to
/// no cross-origin access at all, not a wildcard. `DPoP` is listed
/// explicitly alongside the standard headers because it is this API's own
/// bearer-equivalent credential (`AuthenticatedSession`,
/// `dpop::verify_fresh_dpop_proof`) - a browser preflight rejects the real
/// request before it is ever sent if this API's own auth header is not in
/// `Access-Control-Allow-Headers`.
fn cors_layer(state: &AppState) -> CorsLayer {
    let origins = state
        .cors_allowed_origins
        .iter()
        .filter_map(|origin| origin.parse().ok())
        .collect::<Vec<header::HeaderValue>>();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            HeaderName::from_static("dpop"),
        ])
}

/// Endpoints wired in the exact order docs/API_DESIGN.md lists them,
/// grouped into four tiers (`rate_limit` module) - login, admin,
/// expensive (FROST-ceremony-triggering), and everything else - real
/// production behavior, rate limiting always applied. Static asset
/// serving (the WASM login page, `nest_service` below) is deliberately
/// outside all four tiers: it's unauthenticated file serving, not an API
/// endpoint in the sense this rate limiting targets, and a real
/// deployment would typically front this with a CDN/reverse proxy
/// handling that concern (docs/OPERATIONS.md already assumes a real
/// deployment exists around this service, not a bare, internet-facing
/// process).
pub fn router(state: AppState) -> Router {
    let login =
        login_routes().route_layer(from_fn_with_state(state.clone(), rate_limit::login_tier));
    let expensive = expensive_routes().route_layer(from_fn_with_state(
        state.clone(),
        rate_limit::expensive_tier,
    ));
    let admin =
        admin_routes().route_layer(from_fn_with_state(state.clone(), rate_limit::admin_tier));
    let session =
        session_routes().route_layer(from_fn_with_state(state.clone(), rate_limit::default_tier));
    // `cors_layer` must be the outermost layer (added last) on this
    // sub-router specifically - tower-http's CORS middleware answers a
    // preflight `OPTIONS` request itself, without ever calling the inner
    // service (confirmed by reading tower-http 0.7.0's own
    // `Cors::call` - the `Method::OPTIONS` branch returns
    // `Kind::PreflightCall` and never invokes `self.inner.call`), so
    // wrapping it around `route_layer`'s rate limiting means a preflight
    // never consumes a request from a real client's rate-limit budget.
    let api = api_routes()
        .route_layer(from_fn_with_state(state.clone(), rate_limit::default_tier))
        .layer(cors_layer(&state));
    // No `cors_layer`: these are called server-to-server, never from a
    // browser, so CORS headers would widen reach for no interoperability gain.
    let machine =
        machine_routes().route_layer(from_fn_with_state(state.clone(), rate_limit::machine_tier));
    let telemetry = observability_routes().route_layer(from_fn_with_state(
        state.clone(),
        rate_limit::telemetry_tier,
    ));
    login
        .merge(expensive)
        .merge(admin)
        .merge(session)
        .merge(api)
        .merge(machine)
        .merge(telemetry)
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .nest_service(
            "/v1/oidc/login",
            ServeDir::new(login_page_dir()).append_index_html_on_directories(true),
        )
        // The admin console. Served unauthenticated exactly like the login
        // page: it holds no secrets, and every action it offers is refused by
        // `AdminSession` without a valid FROST-signed admin credential. It
        // loads its wasm from the login page's own ServeDir rather than
        // duplicating the bundle.
        .route_service(
            "/v1/admin/console",
            ServeFile::new(login_page_dir() + "/admin.html"),
        )
        // Outermost: every request, including static assets and anything
        // rejected by an inner layer, gets a correlation id and one completion
        // line. Applied last so `MatchedPath` is already populated and the
        // logged `path` is the route template rather than a concrete URL with
        // identifiers in it.
        .layer(from_fn(crate::request_context::request_context))
        // Outermost: security headers on every response, static assets and
        // error responses included (crate::security).
        .layer(from_fn(crate::security::security_headers))
}

/// The exact same routes as `router`, **without** any rate limiting -
/// exists only for this crate's own test suite. Real per-account/
/// per-credential business logic this codebase already had before rate
/// limiting existed (`correct_password_succeeds_even_after_max_failed_attempts_trip_the_lock`,
/// TOTP's replay cache, recovery's lock threshold) intentionally drives
/// many rapid, sequential requests at the *same* login-group endpoints to
/// prove that *unrelated* logic - the tight, real site-wide rate limit
/// (`rate_limit::LOGIN_RATE_LIMIT` is deliberately as low as this
/// codebase's own lockout thresholds, see `rate_limit`'s doc comments)
/// would otherwise fire first and mask what those tests are actually
/// checking. Rate limiting's own behavior is proved separately, against
/// the real `router` above, in `tests/rate_limit_tests.rs`. This function
/// must never be reachable from `main.rs` or any other production code
/// path - only `#[cfg(test)]`-gated... in practice, `pub(crate)` plus
/// "only ever called from `tests/`" would need the `tests/` directory to
/// reach into crate-private items, which integration tests cannot do, so
/// this is `pub`, not `pub(crate)`, exactly the same visibility every
/// other test-consumed item (`repository::*`,
/// `credential::issue_credential_with_lifetime`) in this crate's public
/// API already has.
pub fn router_without_rate_limits(state: AppState) -> Router {
    let api = api_routes().layer(cors_layer(&state));
    login_routes()
        .merge(expensive_routes())
        .merge(admin_routes())
        .merge(session_routes())
        .merge(api)
        .merge(machine_routes())
        .merge(observability_routes())
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .nest_service(
            "/v1/oidc/login",
            ServeDir::new(login_page_dir()).append_index_html_on_directories(true),
        )
        .layer(from_fn(crate::security::security_headers))
}

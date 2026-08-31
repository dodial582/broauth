mod admin;
mod login;
mod observability;
pub mod oidc;
mod recovery;
mod register;
mod session;
mod totp;

use axum::Router;
use axum::middleware::from_fn_with_state;
use axum::routing::{delete, get, post};
use tower_http::services::ServeDir;

use crate::rate_limit;
use crate::state::AppState;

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
fn login_page_dir() -> String {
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
fn observability_routes() -> Router<AppState> {
    Router::new()
        .route("/health", get(observability::health))
        .route("/metrics", get(observability::metrics_handler))
}

fn default_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/token/revoke", post(session::revoke_token))
        .route("/v1/me", get(session::get_me))
        .route("/v1/me", delete(session::delete_me))
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route("/.well-known/jwks.json", get(oidc::jwks))
        .route("/v1/oidc/authorize", get(oidc::authorize))
        .route(
            "/v1/oidc/authorize/complete",
            post(oidc::authorize_complete),
        )
        .route("/v1/oidc/token", post(oidc::token))
        .route("/v1/oidc/userinfo", get(oidc::userinfo))
        .route("/v1/oidc/register", post(oidc::register_client))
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
    let default =
        default_routes().route_layer(from_fn_with_state(state.clone(), rate_limit::default_tier));
    login
        .merge(expensive)
        .merge(admin)
        .merge(default)
        .merge(observability_routes())
        .with_state(state)
        .nest_service(
            "/v1/oidc/login",
            ServeDir::new(login_page_dir()).append_index_html_on_directories(true),
        )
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
    login_routes()
        .merge(expensive_routes())
        .merge(admin_routes())
        .merge(default_routes())
        .merge(observability_routes())
        .with_state(state)
        .nest_service(
            "/v1/oidc/login",
            ServeDir::new(login_page_dir()).append_index_html_on_directories(true),
        )
}

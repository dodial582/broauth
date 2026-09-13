use std::env;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use broauth_server::routes::router;
use broauth_server::state::AppState;
use broauth_server::{ServerError, config};
use sqlx::postgres::PgPoolOptions;

/// Configuration is read directly from the process environment, not from a
/// `.env` file - `.env` is a `sqlx` CLI/macro-time convenience only
/// (docs/DESIGN_DELTA.md), not something a running production binary should
/// depend on; a real deployment injects env vars through its own mechanism.
/// For local runs, export the values in `crates/broauth-server/.env`
/// into the shell first (e.g. `set -a; source .env; set +a`).
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Needed for `prune::spawn_dpop_jti_prune_task`'s debug/info logging to
    // actually be visible anywhere - `tracing` events are real no-ops
    // without a subscriber installed. `RUST_LOG` controls verbosity (e.g.
    // `RUST_LOG=broauth_server=debug`); defaults to `info` if unset.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let database_url = env::var("DATABASE_URL").map_err(|_| "DATABASE_URL must be set")?;
    let secrets_dir = env::var("SECRETS_DIR").unwrap_or_else(|_| "secrets".to_string());
    let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    // Real finding (`docs/OPERATIONS_VERIFICATION.md`), Phase 11's fix:
    // `DATABASE_URL` is the only env var that previously failed startup
    // when missing - `ISSUER_URL` silently fell back to the dev default,
    // so an operator who forgot to set it for a real deployment got no
    // error at all, just a coordinator quietly advertising
    // `http://localhost:8080` as its own issuer identity. Not upgraded to
    // a hard failure (a genuine local/dev run using the real default is
    // legitimate and shouldn't be blocked) - a loud, impossible-to-miss
    // warning at the one place every operator already looks first
    // (startup output) instead.
    let issuer_url = match env::var("ISSUER_URL") {
        Ok(v) => v,
        Err(_) => {
            tracing::warn!(
                "ISSUER_URL not set - defaulting to http://localhost:8080. \
                 If this is a real deployment, set ISSUER_URL explicitly \
                 (docs/DEPLOYMENT.md) or every issued id_token/discovery \
                 document will advertise the wrong issuer identity."
            );
            "http://localhost:8080".to_string()
        }
    };
    // Default matches the value `dpop.rs` hardcoded before this became
    // config-driven (docs/DESIGN_DELTA.md's pruning entry) - unchanged
    // real-world behavior unless an operator opts into a different window.
    let dpop_validity_seconds: i64 = env::var("DPOP_VALIDITY_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    // 5 minutes: frequent enough that `dpop_jti_replay` never grows large
    // relative to real request volume, infrequent enough that the prune
    // query's own overhead (a `DELETE` against an indexed column, see
    // `migrations/0019_dpop_jti_replay_seen_at_index.sql`) stays negligible.
    let dpop_prune_interval_seconds: u64 = env::var("DPOP_PRUNE_INTERVAL_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    // Comma-separated proxy IPs this deployment's own reverse proxy is
    // reachable from - empty by default, meaning `rate_limit::resolve_client_ip`
    // never trusts `X-Forwarded-For` and always uses the real TCP peer
    // address. Malformed entries are dropped rather than failing startup -
    // a typo here should degrade to "ignore this one address", not take the
    // whole process down.
    let trusted_proxy_ips: Vec<IpAddr> = env::var("TRUSTED_PROXY_IPS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse().ok())
        .collect();
    // Comma-separated full origins (`https://app.example.com`) a real SPA
    // relying party's browser-side `fetch` is allowed to call the OIDC API
    // surface from cross-origin - empty by default, meaning no cross-origin
    // browser request succeeds until a deployment names its own RPs here.
    // Malformed/empty entries are dropped rather than failing startup, same
    // reasoning as `trusted_proxy_ips` above.
    let cors_allowed_origins: Vec<String> = env::var("CORS_ALLOWED_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await
        .map_err(ServerError::from)?;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| ServerError::Internal(format!("migration failed: {e}")))?;

    let at_rest_identity = broauth_server::age_identity::load_identity()?;
    let issuer = config::load(&PathBuf::from(secrets_dir), &at_rest_identity)?;

    // Sandboxed authorization policy (crates/broauth-policy-host).
    //
    // Compiled ONCE here, never per request. Fail-closed on configuration: if
    // POLICY_WASM_PATH names a file that cannot be read or compiled, the
    // process refuses to start rather than coming up without the authorization
    // layer a deployment asked for. Unset means no policy layer at all, which
    // is the behaviour of every release before this existed - warned about
    // loudly so it cannot be the case by accident and go unnoticed.
    let policy = match env::var("POLICY_WASM_PATH") {
        Ok(path) if !path.is_empty() => {
            let bytes = std::fs::read(&path).map_err(|e| {
                ServerError::Internal(format!("POLICY_WASM_PATH {path} is unreadable: {e}"))
            })?;
            let host = broauth_policy_host::PolicyHost::from_bytes(&bytes).map_err(|e| {
                ServerError::Internal(format!(
                    "POLICY_WASM_PATH {path} is not a loadable policy: {e}"
                ))
            })?;
            tracing::info!(
                path = %path,
                bytes = bytes.len(),
                "authorization policy loaded into the Wasm sandbox"
            );
            broauth_server::policy::PolicyEngine::new(host)
        }
        _ => {
            tracing::warn!(
                "POLICY_WASM_PATH is not set - running with NO Wasm authorization \
                 policy; authenticated callers are authorized by the core alone"
            );
            broauth_server::policy::PolicyEngine::disabled()
        }
    };

    // Absent by default: the revocation feed stays 404 unless an operator
    // deliberately turns it on (routes::oidc::revocations explains why).
    let revocation_feed_token = std::env::var("BROAUTH_REVOCATION_FEED_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty());
    if revocation_feed_token.is_some() {
        tracing::info!("revocation feed enabled at GET /v1/oidc/revocations");
    }

    // Every signer request is bounded - see `credential::SIGNER_REQUEST_TIMEOUT`.
    let http_client = broauth_server::credential::signer_http_client()?;

    let state = AppState {
        pool,
        policy,
        issuer: Arc::new(issuer),
        issuer_url,
        revocation_feed_token,
        http_client,
        at_rest_identity: Arc::new(at_rest_identity),
        dpop_validity_seconds,
        dpop_prune_interval_seconds,
        trusted_proxy_ips: Arc::new(trusted_proxy_ips),
        cors_allowed_origins: Arc::new(cors_allowed_origins),
        rate_limits: broauth_server::rate_limit::RateLimitConfig::from_env(),
    };

    broauth_server::prune::spawn_dpop_jti_prune_task(
        state.pool.clone(),
        state.dpop_prune_interval_seconds,
        state.dpop_validity_seconds,
    );

    // How long a revocation-feed consumer may be offline and still catch up
    // by cursor. Past this it is told to rebuild rather than silently handed
    // a page that skips what it missed. 24h by default: a consumer polling
    // every few seconds that has been down a full day should rebuild anyway,
    // and it bounds `session_superseded` at roughly one day's rotations.
    // Only that event type is pruned - see the repository method.
    let revocation_retention_seconds: i64 = std::env::var("REVOCATION_EVENT_RETENTION_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(86_400);
    broauth_server::prune::spawn_revocation_event_prune_task(
        state.pool.clone(),
        state.dpop_prune_interval_seconds,
        revocation_retention_seconds,
    );
    broauth_server::prune::spawn_ephemeral_state_prune_task(
        state.pool.clone(),
        state.dpop_prune_interval_seconds,
    );
    broauth_server::prune::spawn_expired_token_prune_task(
        state.pool.clone(),
        state.dpop_prune_interval_seconds,
    );

    let app = router(state);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    println!("broauth-server listening on {bind_addr}");
    // Attaches `ConnectInfo<SocketAddr>` (the rate limiter needs the real peer
    // address) and drains in-flight requests on shutdown - see `serve::run`.
    // Ceiling on simultaneously open client connections - see
    // `serve::DEFAULT_MAX_CONNECTIONS` for how the default is sized.
    let max_connections = env::var("MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(broauth_server::serve::DEFAULT_MAX_CONNECTIONS);
    tracing::info!("serving at most {max_connections} concurrent connections");
    broauth_server::serve::run_with(
        listener,
        app,
        shutdown_signal(),
        broauth_server::serve::ServeConfig { max_connections },
    )
    .await?;

    Ok(())
}

/// Real finding (`docs/DEPLOYMENT_VERIFICATION.md`), Phase 11's fix: before
/// this, `axum::serve` was never given a shutdown future at all, so SIGTERM
/// (correctly delivered by the exec-form Docker entrypoint, but never
/// acted on) left every in-flight request cut off and every restart or
/// redeploy paying the full Docker stop-timeout as dead time before a
/// forced `SIGKILL` (confirmed live: `docker stop -t 15` took the full 15s,
/// exit code 137). Standard axum shutdown-signal pattern: race SIGTERM
/// (the real signal a container orchestrator sends) against Ctrl+C/SIGINT
/// (a local `cargo run`), whichever comes first triggers `serve::run`'s
/// graceful drain of in-flight requests before it returns.
// Infallible-in-practice idiom this codebase already uses elsewhere
// (`metrics.rs`'s own doc comment names the same pattern): installing a
// signal handler can only fail from a genuine OS-level resource
// exhaustion, at process startup, never from anything attacker/request-
// influenced - not the banned `.unwrap()` on real request input.
#[allow(clippy::expect_used)]
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    println!("shutdown signal received, draining in-flight requests");
}

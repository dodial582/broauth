use std::env;
use std::net::{IpAddr, SocketAddr};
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
    let issuer_url = env::var("ISSUER_URL").unwrap_or_else(|_| "http://localhost:8080".to_string());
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

    let state = AppState {
        pool,
        issuer: Arc::new(issuer),
        issuer_url,
        http_client: reqwest::Client::new(),
        at_rest_identity: Arc::new(at_rest_identity),
        dpop_validity_seconds,
        dpop_prune_interval_seconds,
        trusted_proxy_ips: Arc::new(trusted_proxy_ips),
    };

    broauth_server::prune::spawn_dpop_jti_prune_task(
        state.pool.clone(),
        state.dpop_prune_interval_seconds,
        state.dpop_validity_seconds,
    );

    let app = router(state);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    println!("broauth-server listening on {bind_addr}");
    // `with_connect_info` is what makes `ConnectInfo<SocketAddr>` extractable
    // in `rate_limit`'s middleware at all - without it the real peer address
    // is never in a request's extensions and that extractor rejects every
    // request with a 500 (`docs/DESIGN_DELTA.md`'s rate-limiting entry).
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

use std::env;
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
    // Required and validated (`config::resolve_issuer_url`). It used to fall
    // back to `http://localhost:8080` with only a warning, so a deployment that
    // forgot it advertised a wrong issuer identity to every client and failed
    // every DPoP proof built for its real URL. Now it refuses to start.
    let issuer_url = config::resolve_issuer_url(env::var("ISSUER_URL").ok().as_deref())?;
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
    // Comma-separated addresses or CIDR networks this deployment's own
    // reverse proxies connect from - empty by default, meaning
    // `rate_limit::resolve_client_ip` never reads `X-Forwarded-For` and
    // always uses the real TCP peer address. A malformed or empty entry, or
    // a `/0` network, refuses startup: this decides whose header may choose
    // a client's rate-limit bucket, so a typo must not silently narrow or
    // widen that trust.
    let trusted_proxy_ips = broauth_server::rate_limit::parse_trusted_proxy_networks(
        &env::var("TRUSTED_PROXY_IPS").unwrap_or_default(),
    )?;
    // How many appending proxies stand in front of this coordinator - the
    // client is that many entries from the right of `X-Forwarded-For`.
    // Required whenever TRUSTED_PROXY_IPS is set; a value that is not an
    // integer from 1 to 8, or one set while TRUSTED_PROXY_IPS is empty, also
    // refuses startup: a wrong count hands the rate-limit bucket to the
    // wrong entry, so it is never guessed.
    let trusted_proxy_hops = broauth_server::rate_limit::parse_trusted_proxy_hops(
        env::var_os("TRUSTED_PROXY_HOPS")
            .map(|v| v.to_string_lossy().into_owned())
            .as_deref(),
        !trusted_proxy_ips.is_empty(),
    )?;
    // Logged once, before anything else can fail, so an operator sees what
    // the coordinator will believe about client addresses. Only networks, the
    // hop count and the bind address: nothing here is secret.
    if trusted_proxy_ips.is_empty() {
        tracing::info!(
            bind_addr = %bind_addr,
            "trusted proxy configuration: none - X-Forwarded-For is ignored; the TCP peer is the client"
        );
    } else {
        let networks: Vec<String> = trusted_proxy_ips.iter().map(ToString::to_string).collect();
        tracing::info!(
            trusted_proxy_networks = %networks.join(", "),
            trusted_proxy_hops,
            bind_addr = %bind_addr,
            "trusted proxy configuration"
        );
    }
    // Comma-separated full origins (`https://app.example.com`) a real SPA
    // relying party's browser-side `fetch` is allowed to call the OIDC API
    // surface from cross-origin - empty by default, meaning no cross-origin
    // browser request succeeds until a deployment names its own RPs here.
    // Malformed/empty entries are dropped rather than failing startup: an
    // unusable origin only fails closed (that origin is not allowed).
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
    let issuer = config::load(&PathBuf::from(&secrets_dir), &at_rest_identity)?;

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
    // Set when the feed is on: (where the durable high-water mark lives, what
    // it holds now). Both are needed after `AppState` exists - to seed the
    // in-memory mark and to start the task that keeps the file current.
    let mut feed_watermark_state: Option<(std::path::PathBuf, i64)> = None;
    if revocation_feed_token.is_some() {
        // New required operator configuration when caching is enabled. This
        // public generation UUID must not be restored from the DB backup.
        let path = env::var("BROAUTH_REVOCATION_GENERATION_FILE").map_err(|_| {
            ServerError::Internal(
                "feed enabled but BROAUTH_REVOCATION_GENERATION_FILE is unset".into(),
            )
        })?;
        let generation = std::fs::read_to_string(path)
            .map_err(|_| ServerError::Internal("feed generation file is unreadable".into()))?;
        let generation = uuid::Uuid::parse_str(generation.trim()).map_err(|_| {
            ServerError::Internal("feed generation file must contain a UUID".into())
        })?;
        let rotated =
            broauth_server::repository::grants::ensure_feed_generation(&pool, generation).await?;
        // A restore that happened while this process was down is invisible to
        // the generation check whenever the operator did not rotate the file,
        // so compare the feed's maximum against the highest this deployment
        // has ever served. The mark lives on SECRETS_DIR, which no database
        // backup carries.
        let watermark = std::path::Path::new(&secrets_dir).join("revocation-feed-watermark");
        let served =
            broauth_server::repository::grants::ensure_feed_not_rewound(&pool, &watermark, rotated)
                .await
                .map_err(ServerError::Internal)?;
        feed_watermark_state = Some((watermark, served));
        tracing::info!("revocation feed enabled at GET /v1/oidc/revocations");
    }

    // RFC 7662 §4: only registered, authenticated protected resources may
    // introspect. No file => empty registry => every call refused (fail
    // closed); a file that does not parse stops startup here.
    let resource_servers_path = env::var("BROAUTH_RESOURCE_SERVERS_FILE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| format!("{secrets_dir}/resource-servers.json"));
    let resource_servers = match broauth_server::resource_servers::ResourceServerRegistry::load(
        std::path::Path::new(&resource_servers_path),
    )
    .map_err(|e| ServerError::Internal(format!("resource-server registry: {e}")))?
    {
        Some(r) => {
            tracing::info!(path = %resource_servers_path, count = r.len(), "introspection enabled for registered resource servers");
            r
        }
        None => {
            tracing::warn!(path = %resource_servers_path, "no resource-server registry - POST /v1/oidc/introspect refuses every caller");
            broauth_server::resource_servers::ResourceServerRegistry::default()
        }
    };

    // Every signer request is bounded - see `credential::SIGNER_REQUEST_TIMEOUT`.
    let http_client = broauth_server::credential::signer_http_client()?;

    let state = AppState {
        pool,
        policy,
        issuer: Arc::new(issuer),
        issuer_url,
        revocation_feed_token,
        // Seeded with the feed's maximum as of startup so the mark is honest
        // before the first request, not only after one.
        feed_watermark: Arc::new(broauth_server::state::FeedMark {
            highest: std::sync::atomic::AtomicI64::new(
                feed_watermark_state.as_ref().map(|(_, s)| *s).unwrap_or(0),
            ),
            // With a path, every feed response makes its own maximum durable
            // before serving it; without one (feed disabled) nothing is
            // written at all.
            durable: std::sync::Mutex::new(feed_watermark_state.as_ref().map(|(path, s)| {
                broauth_server::state::DurableMark {
                    path: path.clone(),
                    written: *s,
                }
            })),
            ..Default::default()
        }),
        resource_servers: Arc::new(resource_servers),
        http_client,
        at_rest_identity: Arc::new(at_rest_identity),
        dpop_validity_seconds,
        dpop_prune_interval_seconds,
        trusted_proxy_ips: Arc::new(trusted_proxy_ips),
        trusted_proxy_hops,
        cors_allowed_origins: Arc::new(cors_allowed_origins),
        rate_limits: broauth_server::rate_limit::RateLimitConfig::from_env(),
    };

    // Without this the durable mark would only ever describe the feed as of
    // the last boot, and an ordinary restore - a backup taken while the
    // coordinator was running - would sail past the startup check.
    if let Some((path, start)) = feed_watermark_state {
        broauth_server::routes::oidc::spawn_watermark_persist_task(state.clone(), path, start);
    }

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
        broauth_server::serve::ServeConfig {
            max_connections,
            on_refused: || broauth_server::metrics::CONNECTIONS_REFUSED_TOTAL.inc(),
        },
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

//! Shared test-only helper: spins up real, separate `broauth-signer` HTTP
//! servers (each its own Tokio task, own `SignerState`, own secrets dir -
//! the closest thing to real separate OS processes achievable inside one
//! test binary) and drives a real DKG ceremony against them via
//! `broauth_server::dkg_setup::run_ceremony` - the exact orchestration path
//! the real `dkg-setup` operator binary uses. Every test built on this talks
//! to the resulting `IssuerConfig` over real HTTP for every signature, the
//! same as production, never an in-process/mocked signer.
//!
//! `#![allow(dead_code)]` because not every test binary that includes this
//! module (`mod common;`) uses every item in it.
#![allow(dead_code)]

use std::sync::Arc;

use broauth_frost::Identifier;
use broauth_server::config::IssuerConfig;
use broauth_server::frost_config::SignerPeer;
use broauth_signer::state::SignerState;
use tokio::task::JoinHandle;

pub const MAX_SIGNERS: u16 = 3;
pub const MIN_SIGNERS: u16 = 2;
const SIGNER_BEARER_TOKEN: &str = "test-signer-bearer-token";

struct RunningSigner {
    dir: std::path::PathBuf,
    handle: JoinHandle<()>,
}

/// Keeps the real signer HTTP servers a test's `IssuerConfig` points at
/// alive for as long as the test runs, and tears them down (aborts each
/// task, deletes each signer's secrets dir) on drop - the same role
/// `TempSecrets` played back when `config::load_or_generate` generated
/// everything locally.
pub struct SignerGuard(Vec<RunningSigner>);

impl Drop for SignerGuard {
    fn drop(&mut self) {
        for signer in &self.0 {
            signer.handle.abort();
            std::fs::remove_dir_all(&signer.dir).ok();
        }
    }
}

/// Real, separate signer processes -> real DKG ceremony -> a working
/// `IssuerConfig`, the same three steps a real operator performs, just
/// scoped to one test.
pub async fn spawn_test_issuer() -> (IssuerConfig, reqwest::Client, SignerGuard) {
    spawn_issuer_with(MAX_SIGNERS, MIN_SIGNERS).await
}

/// Same as `spawn_test_issuer`, but with a caller-chosen signer count/
/// threshold - used by tests that need precise control over exactly how
/// many real signers exist (e.g. `byzantine_signer_tests.rs`'s 2-of-2
/// setup, where substituting one signer for a malicious stand-in must
/// always affect the ceremony, never just one of several redundant ones).
pub async fn spawn_issuer_with(
    max_signers: u16,
    min_signers: u16,
) -> (IssuerConfig, reqwest::Client, SignerGuard) {
    let mut peers = Vec::new();
    let mut running = Vec::new();

    for i in 1..=max_signers {
        let identifier = Identifier::try_from(i).expect("valid identifier");
        let dir = std::env::temp_dir().join(format!(
            "broauth-coordinator-test-signer-{i}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("create signer secrets dir");

        let state = Arc::new(SignerState::new(
            identifier,
            max_signers,
            min_signers,
            SIGNER_BEARER_TOKEN.to_string(),
            dir.clone(),
            None,
            None,
            age::x25519::Identity::generate(),
        ));
        let app = broauth_signer::routes::router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral signer port");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        peers.push(SignerPeer {
            identifier,
            base_url: format!("http://{addr}"),
            bearer_token: SIGNER_BEARER_TOKEN.to_string(),
        });
        running.push(RunningSigner { dir, handle });
    }

    let http_client = reqwest::Client::new();
    let frost_public_key_package = broauth_server::dkg_setup::run_ceremony(&http_client, &peers)
        .await
        .expect("real DKG ceremony against real signer processes");

    let opaque_server_config = broauth_opaque::ServerConfig::generate(&mut rand::rngs::OsRng);

    let config = IssuerConfig {
        opaque_server_config,
        frost_public_key_package,
        issuer_key_version: 1,
        min_signers,
        signers: peers,
        rsa_signing_key: None,
    };

    (config, http_client, SignerGuard(running))
}

/// Per-client rate-limit budgets are FIXED windows aligned to the Unix epoch,
/// computed from the database's `now()` (`RateLimitRepository::increment_and_get`).
/// A test that spends a whole budget and then expects the next request refused
/// is only a valid sample if every request lands in ONE window: straddling a
/// boundary resets the counter mid-sequence and the "refused" request is
/// admitted. Observed in CI 35677564491 (DESIGN_DELTA #176). This waits, on the
/// database's clock, until at least `needed_seconds` remain in the current
/// `window_seconds` window.
pub async fn wait_for_room_in_the_current_window(
    pool: &sqlx::PgPool,
    window_seconds: i64,
    needed_seconds: f64,
) {
    let window = window_seconds as f64;
    loop {
        let into: f64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM now())::float8 \
             - floor(extract(epoch FROM now())::float8 / $1::float8) * $1::float8",
        )
        .bind(window)
        .fetch_one(pool)
        .await
        .expect("database clock");
        if window - into >= needed_seconds {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs_f64(window - into + 0.05)).await;
    }
}

/// Which fixed `window_seconds` window the database's clock is in right now.
pub async fn current_window(pool: &sqlx::PgPool, window_seconds: i64) -> i64 {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM now()) / $1::float8)::bigint")
        .bind(window_seconds as f64)
        .fetch_one(pool)
        .await
        .expect("database clock")
}

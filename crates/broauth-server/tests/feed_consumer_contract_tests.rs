//! The revocation feed's consumer contract, tested end to end: the SHIPPED
//! consumers (`examples/protected-api/dpop-verifier.mjs` and `verify_dpop.py`,
//! unmodified) polling the REAL feed handler over real HTTP.
//!
//! The feed requires the `generation` it served whenever `since > 0`, and
//! answers `409 feed_generation_mismatch` otherwise
//! (`routes::oidc::revocations`). That 409 is the restore guard: after an
//! operator rotates the generation, a consumer echoing the old one is told to
//! rebuild. A consumer that never echoes it cannot be told apart from a stale
//! one, so it is refused on every poll after its first.
//!
//! Neither existing suite could see that. The server tests' `feed_get` helper
//! appends `generation` itself (`oidc_tests.rs`), and the consumers' own tests
//! run against `examples/protected-api/test/stub-issuer.mjs`, which has no
//! notion of a generation. Hence this file, against the real server.
//!
//! Shape: the feed holds more than one page (the page cap is 1000) before the
//! consumer starts; the consumer seeks to the head; more than another page is
//! published; the consumer must drain to the new head - past a page boundary -
//! without ever being told the feed moved backwards, because it did not.
//!
//! Needs `node` (>= 18, for global `fetch`) and `python3` on PATH. A missing
//! interpreter fails the test rather than skipping it: a skipped contract test
//! is the gap this file exists to close.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use broauth_server::state::AppState;
use serde_json::Value;
use sqlx::PgPool;

const FEED_TOKEN: &str = "feed-consumer-contract-test-token";
/// More than one full page (the feed's page cap is 1000) before the consumer
/// starts, and more than one again after it has seeked to the head.
const BEFORE: i64 = 1500;
const AFTER: i64 = 1200;

async fn state(pool: PgPool) -> (AppState, common::SignerGuard) {
    let (issuer, http_client, guard) = common::spawn_test_issuer().await;
    (
        AppState {
            policy: Default::default(),
            pool,
            issuer: Arc::new(issuer),
            issuer_url: "https://broauth.test".into(),
            revocation_feed_token: Some(FEED_TOKEN.into()),
            feed_watermark: Default::default(),
            resource_servers: Default::default(),
            http_client,
            at_rest_identity: Arc::new(age::x25519::Identity::generate()),
            dpop_validity_seconds: 60,
            dpop_prune_interval_seconds: 300,
            trusted_proxy_ips: Arc::new(Vec::new()),
            trusted_proxy_hops: 1,
            cors_allowed_origins: Arc::new(Vec::new()),
            rate_limits: Default::default(),
        },
        guard,
    )
}

/// Appends `n` ordinary `logout` events and returns the new feed head.
async fn publish(pool: &PgPool, n: i64) -> i64 {
    sqlx::query(
        "INSERT INTO revocation_events (event_type, subject_id, set_payload)
         SELECT 'logout', gen_random_uuid(), '{}'::jsonb FROM generate_series(1, $1)",
    )
    .bind(n)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query_scalar("SELECT max(sequence_number) FROM revocation_events")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn driver(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/protected-api/real-issuer")
        .join(name)
}

/// Runs one shipped consumer against the real feed and returns its report.
///
/// The driver prints `ready` once the consumer has bootstrapped, then reads a
/// target sequence number on stdin and prints one JSON line: every feed
/// request the consumer made (its `since`, whether it sent `generation`, the
/// status, and `next_since`/`error`), and whether it reached the target.
async fn run_consumer(pool: PgPool, program: &str, script: &str) -> (Value, i64) {
    let (state, _guard) = state(pool.clone()).await;
    publish(&pool, BEFORE).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let app = broauth_server::routes::router_without_rate_limits(state);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut child = Command::new(program)
        .arg(driver(script))
        .env("ISSUER", &issuer)
        .env("FEED_TOKEN", FEED_TOKEN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run `{program}`: {e} - this test needs it on PATH"));
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();

    // Blocking line reads run on a blocking thread so the server keeps serving.
    let (lines_tx, mut lines_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if lines_tx.send(line).is_err() {
                break;
            }
        }
    });
    assert_eq!(next_line(&mut lines_rx).await, "ready", "driver handshake");
    let target = publish(&pool, AFTER).await;
    writeln!(stdin, "{target}").unwrap();
    stdin.flush().unwrap();
    let report: Value = serde_json::from_str(&next_line(&mut lines_rx).await).unwrap();

    let _ = child.wait();
    server.abort();
    (report, target)
}

async fn next_line(rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>) -> String {
    tokio::time::timeout(Duration::from_secs(60), rx.recv())
        .await
        .expect("consumer driver went silent")
        .expect("consumer driver exited early")
}

/// What must hold for a consumer polling the real feed, which never moved
/// backwards during the test: it is never told to rebuild, and it reaches
/// the head past a page boundary.
fn assert_contract_holds(consumer: &str, report: &Value, target: i64) {
    let requests = report["requests"].as_array().unwrap();
    let conflicts: Vec<&Value> = requests.iter().filter(|r| r["status"] == 409).collect();
    assert!(
        conflicts.is_empty(),
        "{consumer}: the feed never moved backwards, yet it answered {} poll(s) with 409 \
         (first: {}). A shipped consumer polling as it ships is being told to rebuild \
         on every poll - it never advances past page one. Requests: {}",
        conflicts.len(),
        conflicts[0],
        serde_json::to_string(&requests.iter().take(12).collect::<Vec<_>>()).unwrap(),
    );
    assert_eq!(
        report["reached"],
        true,
        "{consumer}: did not reach the feed head {target} (last cursor {}). Requests: {}",
        report["cursor"],
        serde_json::to_string(&requests.iter().take(12).collect::<Vec<_>>()).unwrap(),
    );
}

#[sqlx::test]
async fn shipped_node_consumer_advances_past_page_one_against_the_real_feed(pool: PgPool) {
    let (report, target) = run_consumer(pool, "node", "feed-consumer-driver.mjs").await;
    assert_contract_holds("dpop-verifier.mjs", &report, target);
}

#[sqlx::test]
async fn shipped_python_consumer_advances_past_page_one_against_the_real_feed(pool: PgPool) {
    let (report, target) = run_consumer(pool, "python3", "feed_consumer_driver.py").await;
    assert_contract_holds("verify_dpop.py", &report, target);
}

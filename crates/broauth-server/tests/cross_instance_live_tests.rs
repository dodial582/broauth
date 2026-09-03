//! LIVE two-container horizontal-scaling evidence.
//!
//! `cross_instance_tests.rs` already proves the same invariants, but it
//! builds two `AppState`s inside one test process sharing one `PgPool`.
//! That is TEST EVIDENCE for the shared-state design; it is not evidence
//! that two genuinely separate `broauth-server` *containers*, each with its
//! own process memory, own connection pool and own Prometheus registry,
//! stay consistent. `docs/PRODUCTION_CONTRACT.md` §3 carried
//! "horizontally-scaled coordinator" as UNKNOWN for exactly that reason.
//!
//! This file closes that gap with live evidence against two real
//! containers behind one Postgres:
//!
//!   docker compose -f docker-compose.yml -f docker-compose.ha.yml up -d --wait
//!   BROAUTH_A=http://localhost:8080 BROAUTH_B=http://localhost:8081 \
//!     cargo test --test cross_instance_live_tests -- --ignored --nocapture \
//!       --test-threads=1
//!
//! `--test-threads=1` is REQUIRED. These tests assert exact deltas on a
//! process-global Prometheus counter on shared live instances; run in
//! parallel they race each other and report deltas of 2, which looks like
//! a product failure and is not one.
//!
//! **Why no OPAQUE session is needed.** `dpop::AuthenticatedSession`'s
//! extractor calls `verify_fresh_dpop_proof` - which is what records the
//! `jti` - *before* it reads `Authorization` (see `dpop.rs`). So a request
//! carrying a valid fresh proof and no access token still consumes the
//! `jti`, then fails `DpopInvalid`. That isolates the replay mechanism from
//! session handling entirely.
//!
//! **Why the HTTP status is not the evidence.** A replayed proof and a
//! merely-malformed one both return `DpopInvalid`. The distinguishing
//! signal is `dpop_replay_rejected_total`, which `dpop.rs` increments on
//! the replay branch specifically. Each assertion below reads that counter
//! from the instance under test, and every test carries a control that
//! must NOT move it - so a counter that increments on any rejection, or a
//! server that rejects everything, fails these tests rather than passing
//! them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::RngCore;

fn a() -> String {
    std::env::var("BROAUTH_A").unwrap_or_else(|_| "http://localhost:8080".to_string())
}

fn b() -> String {
    std::env::var("BROAUTH_B").unwrap_or_else(|_| "http://localhost:8081".to_string())
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

fn random_jti() -> String {
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A valid, fresh RFC 9449 proof. `htu` is a bare path, which `dpop.rs`
/// accepts deliberately - that is what lets one proof address two
/// instances published on different ports without tripping the
/// host-confusion check instead of the replay check.
fn build_proof(key: &SigningKey, htm: &str, htu: &str) -> String {
    let header = serde_json::json!({
        "alg": "EdDSA", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64(key.verifying_key().as_bytes())},
    });
    let payload = serde_json::json!({
        "htm": htm, "htu": htu, "iat": now(), "jti": random_jti(),
    });
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let signature = key.sign(format!("{header_b64}.{payload_b64}").as_bytes());
    format!("{header_b64}.{payload_b64}.{}", b64(&signature.to_bytes()))
}

async fn replay_counter(client: &reqwest::Client, base: &str) -> f64 {
    let body = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .expect("metrics endpoint reachable")
        .text()
        .await
        .unwrap();
    body.lines()
        .find(|line| line.starts_with("dpop_replay_rejected_total "))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0)
}

async fn send_proof(client: &reqwest::Client, base: &str, proof: &str) -> u16 {
    client
        .get(format!("{base}/v1/me"))
        .header("DPoP", proof)
        .send()
        .await
        .expect("instance reachable")
        .status()
        .as_u16()
}

/// Proves the two base URLs are genuinely different processes rather than
/// the same container reached twice - otherwise every assertion below
/// would pass trivially against a single instance.
#[tokio::test]
#[ignore = "live: requires docker-compose.ha.yml two-coordinator stack"]
async fn instances_are_two_distinct_processes() {
    let client = reqwest::Client::new();
    let (base_a, base_b) = (a(), b());
    assert_ne!(base_a, base_b, "A and B must be different endpoints");

    // A counter incremented on A must not appear on B's own registry.
    let before_a = replay_counter(&client, &base_a).await;
    let before_b = replay_counter(&client, &base_b).await;
    let key = random_key();
    let proof = build_proof(&key, "GET", "/v1/me");
    send_proof(&client, &base_a, &proof).await;
    send_proof(&client, &base_a, &proof).await; // replay, on A only

    let after_a = replay_counter(&client, &base_a).await;
    let after_b = replay_counter(&client, &base_b).await;
    assert_eq!(
        after_a - before_a,
        1.0,
        "A should have recorded exactly one replay rejection"
    );
    assert_eq!(
        after_b - before_b,
        0.0,
        "B has its own in-process registry; a replay served by A must not \
         appear on B's counter. If this fails, both URLs are the same process \
         and every other test in this file is meaningless."
    );
    println!("[ok] A and B are distinct processes with independent registries");
}

/// THE GATE: a proof consumed on instance A must be rejected as a replay by
/// instance B, which never saw it in its own memory.
#[tokio::test]
#[ignore = "live: requires docker-compose.ha.yml two-coordinator stack"]
async fn dpop_proof_consumed_on_instance_a_is_rejected_as_replay_by_instance_b() {
    let client = reqwest::Client::new();
    let (base_a, base_b) = (a(), b());
    let key = random_key();
    let proof = build_proof(&key, "GET", "/v1/me");

    let before_b = replay_counter(&client, &base_b).await;

    // 1. First use, on A. The jti is consumed here.
    let status_a = send_proof(&client, &base_a, &proof).await;

    // 2. Control, on B: a *different* fresh proof. Also rejected (no access
    //    token), but it is not a replay, so B's replay counter must not move.
    let fresh = build_proof(&key, "GET", "/v1/me");
    let status_fresh_b = send_proof(&client, &base_b, &fresh).await;
    let after_control_b = replay_counter(&client, &base_b).await;
    assert_eq!(
        after_control_b - before_b,
        0.0,
        "control failed: B's replay counter moved for a proof that was never \
         replayed (status {status_fresh_b}). The counter is not replay-specific, \
         so it cannot be used as evidence below."
    );

    // 3. The actual test: the exact proof already consumed on A, now to B.
    let status_replay_b = send_proof(&client, &base_b, &proof).await;
    let after_replay_b = replay_counter(&client, &base_b).await;

    assert_eq!(
        after_replay_b - after_control_b,
        1.0,
        "REPLAY ACROSS INSTANCES NOT DETECTED: proof consumed on A (status \
         {status_a}) was not counted as a replay by B (status {status_replay_b}). \
         B's replay counter went {after_control_b} -> {after_replay_b}."
    );
    println!(
        "[ok] proof consumed on A (status {status_a}) rejected as replay by B \
         (status {status_replay_b}), B replay counter {after_control_b} -> {after_replay_b}"
    );
}

/// The reverse direction, so the result cannot be an artifact of which
/// instance happened to see the proof first.
#[tokio::test]
#[ignore = "live: requires docker-compose.ha.yml two-coordinator stack"]
async fn dpop_proof_consumed_on_instance_b_is_rejected_as_replay_by_instance_a() {
    let client = reqwest::Client::new();
    let (base_a, base_b) = (a(), b());
    let key = random_key();
    let proof = build_proof(&key, "GET", "/v1/me");

    let before_a = replay_counter(&client, &base_a).await;
    let status_b = send_proof(&client, &base_b, &proof).await;
    let status_replay_a = send_proof(&client, &base_a, &proof).await;
    let after_a = replay_counter(&client, &base_a).await;

    assert_eq!(
        after_a - before_a,
        1.0,
        "REPLAY ACROSS INSTANCES NOT DETECTED (B->A): proof consumed on B \
         (status {status_b}) was not counted as a replay by A (status \
         {status_replay_a}). A replay counter {before_a} -> {after_a}."
    );
    println!("[ok] reverse direction holds: B -> A replay rejected");
}

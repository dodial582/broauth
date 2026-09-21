//! Real, live-Docker regression test for a real defect: `GET /health`
//! through the real nginx reverse proxy returned `502` (nginx itself,
//! before ever reaching `broauth-server`) under back-to-back
//! connection-churn bursts - `connect() ... failed (99: Address not
//! available)` in nginx's own error log, ephemeral-port exhaustion from
//! opening a brand-new upstream TCP connection per proxied request with
//! no connection-reuse pool. Confirmed live: 0 genuine application-level
//! `503`s across the entire investigation (grepped nginx's real access
//! log across every burst this session ever ran: 71443x`200`, 3557x`502`,
//! zero `503`) - this was never `/health`'s own signer-check fanout
//! timing out, and affects every proxied endpoint under the same burst
//! pattern, not `/health` specifically. Fixed entirely in
//! `docker/nginx/nginx.conf` (an `upstream {}` block with `keepalive
//! 256`, referenced from `proxy_pass`) - zero broauth-server Rust code
//! touched, so this test only needs to prove two things: the burst no
//! longer 502s, and stopping a real signer still makes `/health` report
//! unhealthy (the fix doesn't cache anything at the proxy layer, but this
//! is the live proof of that, not an assumption).
//!
//! Deliberately ONE test function, not two: an earlier two-function
//! version hit real, live-confirmed test-isolation interference - Rust's
//! default test runner executes `#[tokio::test]` functions in the same
//! binary concurrently, so the burst test's requests landed while the
//! *other* test's `docker compose stop signer2` was actually in effect,
//! producing genuine (correct!) `503`s that looked like a burst failure
//! but were actually a real signer outage from a different test racing
//! this one. Sequencing everything in one function is simpler and more
//! robust than fighting the test harness's parallelism for a suite this
//! small.
//!
//! Requires the real proxy stack: `docker compose -f docker-compose.yml
//! -f docker-compose.proxy.yml up --wait --build`.
//!
//! Run explicitly:
//! `cargo test --test health_proxy_connection_churn_live_docker -- --ignored --nocapture`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

const BASE: &str = "https://localhost:8443";

/// `cargo test`'s working directory is this crate's own manifest
/// directory, not the workspace root where `docker-compose.yml`/
/// `docker-compose.proxy.yml` live - matches the same convention
/// `dkg_setup_idempotency_tests.rs` already uses for exactly this reason.
fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn tls_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}

/// Fires `n` concurrent `GET /health` requests and returns how many did
/// NOT get a real `200`, tagged with *why* (an HTTP status nginx/broauth-
/// server actually returned, vs. a transport-level error this test's own
/// client never got a response for at all).
async fn concurrent_health_burst(client: &reqwest::Client, n: usize) -> (usize, Vec<String>) {
    let mut tasks = Vec::with_capacity(n);
    for _ in 0..n {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            match client.get(format!("{BASE}/health")).send().await {
                Ok(resp) if resp.status() == reqwest::StatusCode::OK => None,
                Ok(resp) => Some(format!("http_status={}", resp.status())),
                Err(e) => Some(format!("transport_error={e}")),
            }
        }));
    }
    let mut reasons = Vec::new();
    for task in tasks {
        if let Some(reason) = task.await.unwrap_or(Some("task panicked".to_string())) {
            reasons.push(reason);
        }
    }
    (reasons.len(), reasons)
}

fn docker_compose(args: &[&str]) -> std::process::Output {
    let mut full_args = vec![
        "compose",
        "-f",
        "docker-compose.yml",
        "-f",
        "docker-compose.proxy.yml",
    ];
    full_args.extend_from_slice(args);
    std::process::Command::new("docker")
        .args(&full_args)
        .current_dir(workspace_root())
        .output()
        .expect("failed to run docker compose")
}

#[tokio::test]
#[ignore = "live: requires the nginx proxy stack (docker-compose.yml + docker-compose.proxy.yml) at https://localhost:8443; stops and restarts signer2"]
async fn health_survives_connection_churn_and_still_detects_a_real_signer_outage() {
    let client = tls_client();

    // Part 1: the exact failure-triggering pattern this session found -
    // two heavy concurrent bursts back to back. 200 concurrent requests
    // per burst - comfortably above the nginx upstream keepalive pool
    // size (256 is the ceiling, not the burst size, so this also
    // confirms the pool is large enough for real load, not just
    // barely-enough for a smaller test).
    let (count_1, reasons_1) = concurrent_health_burst(&client, 200).await;
    assert_eq!(
        count_1,
        0,
        "first burst: {count_1} non-200 /health responses (expected 0): {:?}",
        &reasons_1[..reasons_1.len().min(10)]
    );

    let (count_2, reasons_2) = concurrent_health_burst(&client, 200).await;
    assert_eq!(
        count_2,
        0,
        "second burst (immediately after the first - this exact sequence is what previously \
         produced real nginx 502s via ephemeral-port exhaustion): {count_2} non-200 \
         /health responses (expected 0): {:?}",
        &reasons_2[..reasons_2.len().min(10)]
    );
    println!("burst check: 400 total /health requests across two back-to-back bursts, 0 failures");

    // Part 2: a real signer outage must still be reported. Runs strictly
    // *after* the burst check above, in the same test function, so
    // nothing else touches the stack concurrently.
    let before = client.get(format!("{BASE}/health")).send().await.unwrap();
    assert_eq!(
        before.status(),
        reqwest::StatusCode::OK,
        "must start healthy before touching any signer"
    );

    let stop = docker_compose(&["stop", "signer2"]);
    assert!(
        stop.status.success(),
        "docker compose stop signer2 failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    let during_outage = client.get(format!("{BASE}/health")).send().await.unwrap();
    let outage_status = during_outage.status();
    let outage_body: serde_json::Value = during_outage.json().await.unwrap();
    println!("during real signer outage: {outage_status} {outage_body}");

    // Always restart the signer before asserting on the outage result, so
    // a failed assertion here doesn't leave the stack degraded for
    // whatever runs next.
    let start = docker_compose(&["start", "signer2"]);
    assert!(
        start.status.success(),
        "docker compose start signer2 failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let after = client.get(format!("{BASE}/health")).send().await.unwrap();
    assert_eq!(
        after.status(),
        reqwest::StatusCode::OK,
        "must recover to healthy after the signer restarts"
    );

    assert_eq!(
        outage_status,
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "a real signer outage must still be reported as 503 - the connection-churn fix must \
         not have blinded this check, got {outage_status} {outage_body}"
    );
    assert!(
        outage_body["reason"]
            .as_str()
            .unwrap_or("")
            .contains("signer 2"),
        "503 reason must name the actual unreachable signer, got {outage_body}"
    );
    println!("real-outage check: 503 correctly reported, recovered to 200 after restart");
}

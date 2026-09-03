//! LIVE load-balanced two-replica drill: nginx (real TLS) in front of two
//! `broauth-server` replicas sharing one Postgres and one signer set.
//!
//! `docs/PRODUCTION_CONTRACT.md` §3 listed this topology as UNKNOWN, and
//! `cross_instance_live_tests.rs` only narrowed it: that file addressed each
//! replica directly, so the client always chose which one served it. Here
//! the client cannot choose - nginx does - which is the actual production
//! shape and the only way to answer whether session affinity is required.
//!
//!   export BROAUTH_AGE_IDENTITY=$(awk '/^  [A-Za-z0-9_-]+:$/{s=$1} \
//!     s=="broauth-server:" && /BROAUTH_AGE_IDENTITY/{print $2; exit}' \
//!     docker-compose.yml | tr -d '"')
//!   docker compose -f docker-compose.yml -f docker-compose.lb.yml up -d --wait
//!   cargo test --test lb_rolling_upgrade_tests -- --ignored --nocapture \
//!     --test-threads=1
//!
//! `--test-threads=1` is REQUIRED: these assert deltas on process-global
//! counters on shared live instances, and one test restarts containers the
//! other is using.
//!
//! **Self-signed TLS is accepted deliberately** (`danger_accept_invalid_certs`).
//! `docker/nginx/certs/` holds a locally generated cert for exactly this
//! purpose. That is a statement about the test fixture, not about BroAuth:
//! nothing here verifies certificate validation, and nothing here should be
//! read as evidence about it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::RngCore;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Through the load balancer - the client cannot pick a replica.
const LB: &str = "https://localhost:8443";
/// Each replica's own metrics registry, for attributing what served what.
const A_METRICS: &str = "http://localhost:8080";
const B_METRICS: &str = "http://localhost:8082";

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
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

fn build_proof(key: &SigningKey, htm: &str, htu: &str) -> String {
    let header = serde_json::json!({
        "alg": "EdDSA", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64(key.verifying_key().as_bytes())},
    });
    let payload = serde_json::json!({"htm": htm, "htu": htu, "iat": now(), "jti": random_jti()});
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let sig = key.sign(format!("{header_b64}.{payload_b64}").as_bytes());
    format!("{header_b64}.{payload_b64}.{}", b64(&sig.to_bytes()))
}

async fn replay_counter(c: &reqwest::Client, base: &str) -> f64 {
    let body = c
        .get(format!("{base}/metrics"))
        .send()
        .await
        .expect("metrics reachable")
        .text()
        .await
        .unwrap();
    body.lines()
        .find(|l| l.starts_with("dpop_replay_rejected_total "))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0)
}

fn compose(args: &[&str]) -> String {
    let mut full = vec![
        "compose",
        "-f",
        "docker-compose.yml",
        "-f",
        "docker-compose.lb.yml",
    ];
    full.extend_from_slice(args);
    let out = Command::new("docker")
        .args(&full)
        .current_dir(env!("CARGO_MANIFEST_DIR").to_string() + "/../..")
        .output()
        .expect("docker compose runs");
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// Both questions at once, because one experiment answers them:
///
/// 1. Does nginx actually spread requests across both replicas (i.e. is the
///    application genuinely stateless for this path, with no affinity)?
/// 2. Is a replayed DPoP proof rejected even though the client cannot
///    control which replica sees the original and which sees the replay?
///
/// Each iteration sends the same proof twice through the LB. The second
/// send is a replay and increments `dpop_replay_rejected_total` on whichever
/// replica happened to serve it. If replay only worked within one process,
/// the totals would fall short of the number of replays sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live: requires docker-compose.lb.yml two-replica LB stack"]
async fn replay_is_rejected_through_the_lb_and_both_replicas_serve_traffic() {
    let c = client();
    let rounds = 40;

    let (a0, b0) = (
        replay_counter(&c, A_METRICS).await,
        replay_counter(&c, B_METRICS).await,
    );

    for round in 0..rounds {
        // Phase-breaker. nginx round-robin is strictly deterministic, so a
        // fixed 2 requests per round sends EVERY replay to the same replica
        // (observed: A=40, B=0 - which looks like "no load balancing" and is
        // actually perfect load balancing sampled on a fixed phase). One
        // extra request on alternating rounds shifts the phase so replays
        // land on both replicas.
        if round % 2 == 1 {
            let filler = build_proof(&random_key(), "GET", "/v1/me");
            let _ = c
                .get(format!("{LB}/v1/me"))
                .header("DPoP", filler)
                .send()
                .await;
        }
        let key = random_key();
        let proof = build_proof(&key, "GET", "/v1/me");
        for _ in 0..2 {
            let status = c
                .get(format!("{LB}/v1/me"))
                .header("DPoP", &proof)
                .send()
                .await
                .expect("LB reachable")
                .status()
                .as_u16();
            assert_ne!(
                status, 200,
                "AUTH BYPASS: /v1/me returned 200 with no access token"
            );
        }
    }

    let (a1, b1) = (
        replay_counter(&c, A_METRICS).await,
        replay_counter(&c, B_METRICS).await,
    );
    let (da, db) = (a1 - a0, b1 - b0);

    println!(
        "[lb] replays sent={rounds}  detected on A={da}  on B={db}  total={}",
        da + db
    );
    assert_eq!(
        da + db,
        rounds as f64,
        "REPLAY LOST ACROSS THE LB: sent {rounds} replays, replicas together \
         detected {}. A={da} B={db}. Replay state is not fully shared.",
        da + db
    );
    assert!(
        da > 0.0 && db > 0.0,
        "NO LOAD BALANCING OBSERVED: all {rounds} replays landed on one replica \
         (A={da}, B={db}). Note this assertion is only meaningful because the \
         loop above deliberately breaks nginx's deterministic round-robin \
         phase; without that, a one-sided split is expected and proves nothing."
    );
    println!(
        "[lb] both replicas served traffic and every replay was rejected - \
         no session affinity required for this path"
    );
}

/// Rolling restart of each replica in turn while traffic flows through the
/// LB. Reports what it costs; asserts only the security invariant, because
/// an availability threshold would be an invented requirement - no SLO
/// exists in this repository.
///
/// **Availability is measured on `/health`, deliberately.** A first version
/// of this drill hammered `/v1/me` at ~20 req/s and reported an 84.60%
/// "error rate". That was almost entirely `429`: nginx correctly overwrites
/// `X-Forwarded-For` with `$remote_addr`, so every request in the drill
/// shares ONE per-IP bucket, and `DEFAULT_RATE_LIMIT` is 100/60s = 1.67
/// req/s. The drill was measuring the rate limiter, not the rolling
/// restart. `/health` carries no rate limit (verified: 25/25 -> 200 at
/// burst) and is what a real load balancer probes, so it isolates
/// availability. A separate slow stream stays on the authenticated path,
/// under the per-IP budget, to keep watching the security invariant.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "live: requires docker-compose.lb.yml two-replica LB stack"]
async fn rolling_restart_of_both_replicas_under_continuous_traffic() {
    let c = Arc::new(client());
    let ok = Arc::new(AtomicU64::new(0));
    let gateway = Arc::new(AtomicU64::new(0));
    let transport = Arc::new(AtomicU64::new(0));
    let other = Arc::new(AtomicU64::new(0));
    let bypass = Arc::new(AtomicU64::new(0));

    // Slow authenticated probe: ~1 req/s, under the 1.67 req/s per-IP
    // budget, purely to confirm no request without an access token is ever
    // answered 200 while replicas are cycling.
    let bypass_probe = {
        let (c, bypass) = (c.clone(), bypass.clone());
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_millis(1000));
            for _ in 0..55 {
                t.tick().await;
                let proof = build_proof(&random_key(), "GET", "/v1/me");
                if let Ok(r) = c
                    .get(format!("{LB}/v1/me"))
                    .header("DPoP", proof)
                    .send()
                    .await
                    && r.status().as_u16() == 200
                {
                    bypass.fetch_add(1, Ordering::Relaxed);
                }
            }
        })
    };

    let restarts = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(12)).await;
        let t = Instant::now();
        compose(&["restart", "broauth-server"]);
        println!(
            "[drill] replica A restart issued, took {:.1}s",
            t.elapsed().as_secs_f64()
        );
        tokio::time::sleep(Duration::from_secs(18)).await;
        let t = Instant::now();
        compose(&["restart", "broauth-server-b"]);
        println!(
            "[drill] replica B restart issued, took {:.1}s",
            t.elapsed().as_secs_f64()
        );
    });

    let deadline = Instant::now() + Duration::from_secs(55);
    let mut ticker = tokio::time::interval(Duration::from_millis(50)); // ~20 req/s
    let mut handles = Vec::new();
    while Instant::now() < deadline {
        ticker.tick().await;
        let (c, ok, gateway, transport, other) = (
            c.clone(),
            ok.clone(),
            gateway.clone(),
            transport.clone(),
            other.clone(),
        );
        handles.push(tokio::spawn(async move {
            match c.get(format!("{LB}/health")).send().await {
                Ok(r) => match r.status().as_u16() {
                    200 => ok.fetch_add(1, Ordering::Relaxed),
                    502..=504 => gateway.fetch_add(1, Ordering::Relaxed),
                    _ => other.fetch_add(1, Ordering::Relaxed),
                },
                Err(_) => transport.fetch_add(1, Ordering::Relaxed),
            };
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    let _ = restarts.await;
    let _ = bypass_probe.await;

    let (ok, gw, tr, ot, byp) = (
        ok.load(Ordering::Relaxed),
        gateway.load(Ordering::Relaxed),
        transport.load(Ordering::Relaxed),
        other.load(Ordering::Relaxed),
        bypass.load(Ordering::Relaxed),
    );
    let total = ok + gw + tr + ot;
    println!(
        "\n=== ROLLING RESTART DRILL (two replicas, one at a time) ===\n\
         probe=/health via LB   total={total}\n\
         healthy(200)={ok}  gateway(502/503/504)={gw}  transport_errors={tr}  other={ot}\n\
         unavailability={:.2}%   auth-bypass responses={byp}",
        (gw + tr + ot) as f64 / total as f64 * 100.0,
    );

    assert_eq!(
        byp, 0,
        "AUTH BYPASS during rolling restart: {byp} requests with no access token \
         received 200"
    );
    assert!(
        ok > 0,
        "no successful requests at all - the drill measured nothing"
    );
}

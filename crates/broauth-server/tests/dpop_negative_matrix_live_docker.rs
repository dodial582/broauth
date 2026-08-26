//! Release-gate re-verification, P4: DPoP negative test matrix, run against
//! the REAL, currently-running Docker deployment (`docker compose up`) at
//! `http://localhost:8080` - not the in-process test router every other
//! test file in this crate uses. Each case must get a real `401` from the
//! real container; a `200` would be a security regression.
//!
//! Requires `docker compose up --wait` already running with a healthy
//! `broauth-server` reachable at `http://localhost:8080` - this is real,
//! external, stateful infrastructure this test does not manage itself, the
//! same reason `e2e_real_processes.rs`/`byzantine_signer_tests.rs` are
//! `#[ignore]`d. Run explicitly:
//! `cargo test --test dpop_negative_matrix_live_docker -- --ignored --nocapture`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::RngCore;

const BASE: &str = "http://localhost:8080";

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

/// Hand-builds an RFC 9449-shaped DPoP proof with fully caller-controlled
/// claims - `broauth_token::create_dpop_proof` generates `iat`/`jti`
/// internally and can't produce a stale `iat` or a fixed, replayable `jti`,
/// which several of this matrix's cases need. Real signing, real key, real
/// wire format (byte-for-byte the same construction
/// `broauth_token::dpop::create_dpop_proof` uses) - only the claim values
/// are deliberately wrong.
fn build_proof(key: &SigningKey, htm: &str, htu: &str, iat: u64, jti: &str) -> String {
    let x = b64(key.verifying_key().as_bytes());
    let header = serde_json::json!({
        "alg": "EdDSA",
        "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
    });
    let payload = serde_json::json!({"htm": htm, "htu": htu, "iat": iat, "jti": jti});
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64(&signature.to_bytes()))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn random_jti() -> String {
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Registers and logs in a real account against the live Docker server,
/// returning the real DPoP key the session is genuinely bound to - the
/// "valid session" every case in this matrix probes around the edges of.
async fn real_session(client: &reqwest::Client, email: &str) -> SigningKey {
    let mut rng = rand::rngs::OsRng;
    let password = b"a-fine-real-password-9!";

    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let start: serde_json::Value = client
        .post(format!("{BASE}/v1/auth/register/start"))
        .json(&serde_json::json!({ "email": email, "opaque_message1": b64(&msg1) }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let registration_id = start["registration_id"].as_str().unwrap();
    let msg2 = URL_SAFE_NO_PAD
        .decode(start["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, password, &msg2).unwrap();
    let mut device_pk_seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut device_pk_seed);
    let device_pk = SigningKey::from_bytes(&device_pk_seed)
        .verifying_key()
        .to_bytes();
    let register_finish = client
        .post(format!("{BASE}/v1/auth/register/finish"))
        .json(&serde_json::json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&device_pk),
            "claims": {},
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        register_finish.status(),
        reqwest::StatusCode::CREATED,
        "setup: register/finish must succeed against the live server"
    );

    let (login_msg1, login_state) = client_login_start(&mut rng, password).unwrap();
    let login_start: serde_json::Value = client
        .post(format!("{BASE}/v1/auth/login/start"))
        .json(&serde_json::json!({ "email": email, "opaque_message1": b64(&login_msg1) }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let login_id = login_start["login_id"].as_str().unwrap();
    let login_msg2 = URL_SAFE_NO_PAD
        .decode(login_start["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (login_msg3, _session_key, _export_key) =
        client_login_finish(&mut rng, login_state, password, &login_msg2).unwrap();

    let dpop_key = random_key();
    let proof = build_proof(
        &dpop_key,
        "POST",
        "/v1/auth/login/finish",
        now(),
        &random_jti(),
    );
    let login_finish = client
        .post(format!("{BASE}/v1/auth/login/finish"))
        .header("DPoP", proof)
        .json(&serde_json::json!({ "login_id": login_id, "opaque_message3": b64(&login_msg3) }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        login_finish.status(),
        reqwest::StatusCode::OK,
        "setup: login/finish must succeed against the live server"
    );

    dpop_key
}

async fn get_me_with_proof(client: &reqwest::Client, proof: &str) -> reqwest::StatusCode {
    client
        .get(format!("{BASE}/v1/me"))
        .header("DPoP", proof)
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test]
#[ignore = "requires a live `docker compose up` broauth-server at localhost:8080"]
async fn dpop_negative_matrix_against_live_docker_server() {
    let client = reqwest::Client::new();
    let email = format!("dpop-matrix-{}@broauth.local", uuid_like_suffix());
    let real_key = real_session(&client, &email).await;

    let mut results = Vec::new();

    // 1. Wrong htm: proof says POST, request is GET.
    let proof = build_proof(&real_key, "POST", "/v1/me", now(), &random_jti());
    results.push(("wrong_htm", get_me_with_proof(&client, &proof).await));

    // 2. Wrong htu: proof names a different path than the one requested.
    let proof = build_proof(&real_key, "GET", "/v1/oidc/userinfo", now(), &random_jti());
    results.push(("wrong_htu", get_me_with_proof(&client, &proof).await));

    // 3. Wrong key: correct htm/htu/iat/jti shape, but signed by a key that
    // was never bound to any session at login.
    let other_key = random_key();
    let proof = build_proof(&other_key, "GET", "/v1/me", now(), &random_jti());
    results.push(("wrong_key", get_me_with_proof(&client, &proof).await));

    // 4. Replayed jti: the exact same proof, sent twice.
    let fixed_jti = random_jti();
    let proof = build_proof(&real_key, "GET", "/v1/me", now(), &fixed_jti);
    let first = get_me_with_proof(&client, &proof).await;
    assert_eq!(
        first,
        reqwest::StatusCode::OK,
        "the first use of a fresh, valid proof must succeed - otherwise the replay case below \
         proves nothing"
    );
    let second = get_me_with_proof(&client, &proof).await;
    results.push(("replayed_jti", second));

    // 5. Stale iat: older than the server's freshness window (60s default,
    // `DPOP_VALIDITY_SECONDS` unset in docker-compose.yml) - 3600s old is
    // unambiguously stale regardless of the exact configured window.
    let stale_iat = now() - 3600;
    let proof = build_proof(&real_key, "GET", "/v1/me", stale_iat, &random_jti());
    results.push(("stale_iat", get_me_with_proof(&client, &proof).await));

    // 6. Malformed proof: truncated JWT (only two of three segments).
    let real_proof = build_proof(&real_key, "GET", "/v1/me", now(), &random_jti());
    let truncated = real_proof.rsplit_once('.').unwrap().0.to_string();
    results.push((
        "malformed_truncated",
        get_me_with_proof(&client, &truncated).await,
    ));

    // 7. Token/key mismatch: the active session's DPoP binding is `real_key`
    // (from login) - proving with a *different* key against that same
    // session's protected endpoint is the same underlying jkt-mismatch path
    // as case 3, exercised here as its own named case per the requested
    // matrix rather than assumed identical from case 3 alone.
    let mismatched_key = random_key();
    let proof = build_proof(&mismatched_key, "GET", "/v1/me", now(), &random_jti());
    results.push((
        "token_key_mismatch",
        get_me_with_proof(&client, &proof).await,
    ));

    println!("\n=== DPoP negative matrix results ===");
    let mut any_failed = false;
    for (name, status) in &results {
        let ok = *status == reqwest::StatusCode::UNAUTHORIZED;
        if !ok {
            any_failed = true;
        }
        println!(
            "{name:22} -> {status} {}",
            if ok {
                "VERIFIED (401)"
            } else {
                "SECURITY REGRESSION"
            }
        );
    }
    assert!(
        !any_failed,
        "every case in this matrix must return 401 - a 200 anywhere here is a security \
         regression: {results:?}"
    );
}

/// A short, collision-avoiding suffix without pulling in the `uuid` crate
/// as a dependency just for this one test file's account emails.
fn uuid_like_suffix() -> String {
    let mut bytes = [0u8; 8];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

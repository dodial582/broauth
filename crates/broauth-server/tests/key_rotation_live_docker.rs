//! Live verification for release blocker 3 (key lifecycle,
//! `docs/SECURITY_RELEASE_MATRIX.md`): FROST-issuer-key rotation has never
//! been independently executed and confirmed working. This file provides
//! the capture/verify pair used to prove it live, against the real
//! deployed Docker container, real Postgres, and a real DKG re-ceremony -
//! not a mock.
//!
//! The rotation itself (moving `issuer-frost.json` aside, re-running
//! `dkg-setup`, restarting `broauth-server`) happens *between* the two
//! test functions here, driven by real `docker compose` commands, not by
//! this test binary - a real rotation requires container restarts, which
//! can't happen inside one `cargo test` process. State is handed off via
//! a JSON file on disk.
//!
//! Run explicitly, in order, with the rotation procedure run manually
//! between them:
//! `cargo test --test key_rotation_live_docker capture_before_rotation -- --ignored --nocapture`
//! ... perform the real rotation procedure here (docs/OPERATIONS.md) ...
//! `cargo test --test key_rotation_live_docker verify_after_rotation -- --ignored --nocapture`
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const BASE: &str = "http://localhost:8080";

fn state_file() -> std::path::PathBuf {
    std::env::temp_dir().join("broauth-rotation-state.json")
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

fn random_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

fn random_jti() -> String {
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_suffix() -> String {
    let mut bytes = [0u8; 8];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn build_proof_inner(key: &SigningKey, htm: &str, htu: &str, ath: Option<String>) -> String {
    let x = b64(key.verifying_key().as_bytes());
    let header = serde_json::json!({
        "alg": "EdDSA", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
    });
    let mut payload =
        serde_json::json!({"htm": htm, "htu": htu, "iat": now(), "jti": random_jti()});
    if let Some(ath) = ath {
        payload["ath"] = serde_json::Value::String(ath);
    }
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let signature = key.sign(format!("{header_b64}.{payload_b64}").as_bytes());
    format!("{header_b64}.{payload_b64}.{}", b64(&signature.to_bytes()))
}
fn build_proof(key: &SigningKey, htm: &str, htu: &str) -> String {
    build_proof_inner(key, htm, htu, None)
}
fn build_proof_with_ath(key: &SigningKey, htm: &str, htu: &str, token: &str) -> String {
    let ath = b64(&Sha256::digest(token.as_bytes()));
    build_proof_inner(key, htm, htu, Some(ath))
}

#[derive(Serialize, Deserialize, Debug)]
struct Captured {
    label: String,
    user_id: String,
    client_id: String,
    id_token: String,
    access_token: String,
    id_token_kid: String,
    jwks_at_capture_time: serde_json::Value,
}

/// The full, real, honest flow: dynamic client registration, real OPAQUE
/// register+login, `/authorize/complete` (DPoP `ath`/`Authorization`-bound,
/// per `docs/DESIGN_DELTA.md` item 114), `/authorize` with the real
/// session, `/token`. Mirrors `full_oidc_e2e_live_docker.rs` step-for-step
/// but returns captured values instead of asserting inline, since this
/// file's job is comparing captures across a real rotation event, not
/// proving the flow itself works (that's already covered elsewhere).
async fn full_login_flow(client: &reqwest::Client, label: &str) -> Captured {
    let suffix = random_suffix();
    let redirect_uri = format!("http://localhost:9999/callback-{suffix}");
    let register_client: serde_json::Value = client
        .post(format!("{BASE}/v1/oidc/register"))
        .json(&serde_json::json!({
            "redirect_uris": [redirect_uri],
            "client_name": format!("rotation-test-{label}"),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = register_client["client_id"].as_str().unwrap().to_string();

    let email = format!("rotation-{label}-{suffix}@broauth.local");
    let password = format!("rotation test password {suffix}").into_bytes();
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, &password).unwrap();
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
    let msg2 = unb64(start["opaque_message2"].as_str().unwrap());
    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, &password, &msg2).unwrap();
    let mut device_pk_seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut device_pk_seed);
    let device_pk = SigningKey::from_bytes(&device_pk_seed)
        .verifying_key()
        .to_bytes();
    let register_finish: serde_json::Value = client
        .post(format!("{BASE}/v1/auth/register/finish"))
        .json(&serde_json::json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&device_pk),
            "claims": {},
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_id = register_finish["user_id"].as_str().unwrap().to_string();

    let (login_msg1, login_state) = client_login_start(&mut rng, &password).unwrap();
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
    let login_msg2 = unb64(login_start["opaque_message2"].as_str().unwrap());
    let (login_msg3, _session_key, _export_key) =
        client_login_finish(&mut rng, login_state, &password, &login_msg2).unwrap();

    let login_dpop_key = random_key();
    let login_proof = build_proof(&login_dpop_key, "POST", "/v1/auth/login/finish");
    let login_finish: serde_json::Value = client
        .post(format!("{BASE}/v1/auth/login/finish"))
        .header("DPoP", login_proof)
        .json(&serde_json::json!({ "login_id": login_id, "opaque_message3": b64(&login_msg3) }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session_id = login_finish["session_id"].as_str().unwrap().to_string();

    let (verifier, challenge) = {
        let mut v = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut v);
        let verifier = b64(&v);
        let challenge = b64(&Sha256::digest(verifier.as_bytes()));
        (verifier, challenge)
    };
    let state_param = format!("rotation-state-{suffix}");
    let authorize_query = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&scope=openid&code_challenge={challenge}&code_challenge_method=S256&state={state_param}",
        urlencoding_lite(&redirect_uri),
    );
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let complete_proof = build_proof_with_ath(
        &login_dpop_key,
        "POST",
        "/v1/oidc/authorize/complete",
        &session_id,
    );
    let complete = no_redirect
        .post(format!(
            "{BASE}/v1/oidc/authorize/complete?{authorize_query}"
        ))
        .header("DPoP", complete_proof)
        .header("Authorization", format!("DPoP {session_id}"))
        .send()
        .await
        .unwrap();
    let cookie_pair = complete
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("authorize/complete must set the browser_sessions cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let second_authorize = no_redirect
        .get(format!("{BASE}/v1/oidc/authorize?{authorize_query}"))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    let rp_location = second_authorize
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    let code = url::Url::parse(&rp_location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .unwrap();

    let token_dpop_key = random_key();
    let token_proof = build_proof(&token_dpop_key, "POST", "/v1/oidc/token");
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("client_id", &client_id)
        .append_pair("code_verifier", &verifier)
        .finish();
    let token_response: serde_json::Value = client
        .post(format!("{BASE}/v1/oidc/token"))
        .header("DPoP", token_proof)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id_token = token_response["id_token"].as_str().unwrap().to_string();
    let access_token = token_response["access_token"].as_str().unwrap().to_string();

    let header_b64 = id_token.split('.').next().unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
    let id_token_kid = header["kid"].as_str().unwrap().to_string();

    let jwks: serde_json::Value = client
        .get(format!("{BASE}/.well-known/jwks.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    Captured {
        label: label.to_string(),
        user_id,
        client_id,
        id_token,
        access_token,
        id_token_kid,
        jwks_at_capture_time: jwks,
    }
}

// Minimal, dependency-free query-param encoder (avoids pulling in a whole
// urlencoding crate for one call site).
fn urlencoding_lite(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn verify_id_token_against_jwks(id_token: &str, jwks: &serde_json::Value) -> Result<(), String> {
    let mut segments = id_token.split('.');
    let header_b64 = segments.next().ok_or("no header")?;
    let payload_b64 = segments.next().ok_or("no payload")?;
    let sig_b64 = segments.next().ok_or("no signature")?;
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
    let kid = header["kid"].as_str().ok_or("no kid in header")?;

    let key = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kty"] == "OKP" && k["crv"] == "Ed25519" && k["kid"] == kid)
        .ok_or_else(|| format!("no OKP/Ed25519 key with kid={kid} in current JWKS"))?;
    let pubkey_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(key["x"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes).map_err(|e| e.to_string())?;

    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig_bytes: [u8; 64] = URL_SAFE_NO_PAD.decode(sig_b64).unwrap().try_into().unwrap();
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|e| format!("signature verification failed: {e}"))
}

#[tokio::test]
#[ignore = "rotation drill, step 1 of 2: requires a live stack at localhost:8080; run before a manual FROST issuer-key rotation (see module docs)"]
async fn capture_before_rotation() {
    let client = reqwest::Client::new();
    let a = full_login_flow(&client, "pre-a").await;
    let b = full_login_flow(&client, "pre-b").await;

    // Both must self-verify against the current (pre-rotation) JWKS -
    // sanity check that capture itself is sound before using it as a
    // baseline.
    verify_id_token_against_jwks(&a.id_token, &a.jwks_at_capture_time)
        .expect("pre-rotation token a must verify against pre-rotation JWKS");
    verify_id_token_against_jwks(&b.id_token, &b.jwks_at_capture_time)
        .expect("pre-rotation token b must verify against pre-rotation JWKS");

    println!("captured a: user_id={} kid={}", a.user_id, a.id_token_kid);
    println!("captured b: user_id={} kid={}", b.user_id, b.id_token_kid);

    let payload = serde_json::json!({ "a": a, "b": b });
    std::fs::write(state_file(), serde_json::to_vec_pretty(&payload).unwrap()).unwrap();
    println!("state written to {}", state_file().display());
}

#[tokio::test]
#[ignore = "rotation drill, step 2 of 2: run only after capture_before_rotation and a manual FROST issuer-key rotation (see module docs)"]
async fn verify_after_rotation() {
    let raw = std::fs::read(state_file()).expect(
        "no captured pre-rotation state - run capture_before_rotation first, \
         then perform the real rotation procedure, then run this test",
    );
    let saved: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let a: Captured = serde_json::from_value(saved["a"].clone()).unwrap();
    let b: Captured = serde_json::from_value(saved["b"].clone()).unwrap();

    let client = reqwest::Client::new();
    let current_jwks: serde_json::Value = client
        .get(format!("{BASE}/.well-known/jwks.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    println!(
        "pre-rotation JWKS:  {}",
        serde_json::to_string(&a.jwks_at_capture_time).unwrap()
    );
    println!(
        "post-rotation JWKS: {}",
        serde_json::to_string(&current_jwks).unwrap()
    );

    let old_x = a.jwks_at_capture_time["keys"][0]["x"].as_str().unwrap();
    let new_x = current_jwks["keys"][0]["x"].as_str().unwrap();
    println!("old public key x: {old_x}");
    println!("new public key x: {new_x}");
    assert_ne!(
        old_x, new_x,
        "JWKS public key material must actually differ after a real rotation - \
         if this fails, the rotation either didn't run or DKG produced an \
         identical key, either of which is a real defect"
    );

    let old_kid = a.jwks_at_capture_time["keys"][0]["kid"].as_str().unwrap();
    let new_kid = current_jwks["keys"][0]["kid"].as_str().unwrap();
    println!(
        "old kid: {old_kid}, new kid: {new_kid}, token a's kid: {}",
        a.id_token_kid
    );
    // Live-reproduced before the fix: rotation changed the public key material (the
    // assert_ne! above) but left kid at "1" both times - a real collision. dkg-setup's
    // ISSUER_KEY_VERSION env var (unset before this rotation run, defaulting to the
    // pre-fix-equivalent "1") must be set to a new value for a real rotation from now
    // on; the operator-facing rotation procedure documents this. This assertion is the
    // regression check for that: a rotation run without a new ISSUER_KEY_VERSION is an
    // operator error the procedure now calls out, not a code defect to silently paper
    // over here.
    assert_ne!(
        old_kid, new_kid,
        "kid must not collide across a rotation that changed the key material - if this \
         fails, either ISSUER_KEY_VERSION wasn't set to a new value for this rotation run \
         (operator error, see docs/OPERATIONS.md's rotation procedure), or dkg-setup's \
         ISSUER_KEY_VERSION handling has regressed"
    );

    // The documented, hard-cutover policy (docs/OPERATIONS.md, docs/DEPLOYMENT.md):
    // "every previously-issued credential becomes unverifiable against the new key."
    // Prove that's what actually happens, not assumed.
    let old_token_result = verify_id_token_against_jwks(&a.id_token, &current_jwks);
    println!("old id_token (a) verification against POST-rotation JWKS: {old_token_result:?}");
    assert!(
        old_token_result.is_err(),
        "documented policy is a hard cutover with no overlap - an old id_token must NOT \
         verify against the post-rotation JWKS, but it did: {old_token_result:?}"
    );
    let old_token_result_b = verify_id_token_against_jwks(&b.id_token, &current_jwks);
    assert!(old_token_result_b.is_err());

    // A freshly issued token, post-rotation, must use and verify against
    // the NEW key.
    let fresh = full_login_flow(&client, "post").await;
    println!(
        "fresh post-rotation token: user_id={} kid={}",
        fresh.user_id, fresh.id_token_kid
    );
    verify_id_token_against_jwks(&fresh.id_token, &current_jwks)
        .expect("a freshly issued post-rotation id_token must verify against the current JWKS");

    std::fs::remove_file(state_file()).ok();
}

fn identity_rotation_state_file() -> std::path::PathBuf {
    std::env::temp_dir().join("broauth-identity-rotation-user.json")
}

/// Second half of release blocker 3's scope: age-identity rotation
/// (`docs/OPERATIONS.md`'s documented, separate procedure from FROST-key
/// rotation - re-encrypting `opaque-server-config.age` to a new at-rest
/// identity, never before independently executed). This registers a real
/// user via real OPAQUE registration *before* the identity rotation runs;
/// `login_same_user_after_identity_rotation` proves the same password
/// still authenticates afterward - the OPAQUE server config's actual
/// cryptographic content must be byte-identical, only its at-rest
/// encryption changed.
#[tokio::test]
#[ignore = "rotation drill, step 1 of 2: requires a live stack at localhost:8080; run before a manual age-identity rotation (docs/OPERATIONS.md)"]
async fn register_user_before_identity_rotation() {
    let client = reqwest::Client::new();
    let email = format!("identity-rotation-{}@broauth.local", random_suffix());
    let password = format!("identity rotation password {}", random_suffix()).into_bytes();

    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, &password).unwrap();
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
    let msg2 = unb64(start["opaque_message2"].as_str().unwrap());
    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, &password, &msg2).unwrap();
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
    assert_eq!(register_finish.status(), reqwest::StatusCode::CREATED);

    let payload = serde_json::json!({ "email": email, "password": b64(&password) });
    std::fs::write(
        identity_rotation_state_file(),
        serde_json::to_vec(&payload).unwrap(),
    )
    .unwrap();
    println!("registered {email}, state written for post-rotation login check");
}

#[tokio::test]
#[ignore = "rotation drill, step 2 of 2: run only after register_user_before_identity_rotation and a manual age-identity rotation"]
async fn login_same_user_after_identity_rotation() {
    let raw = std::fs::read(identity_rotation_state_file()).expect(
        "no captured pre-rotation user - run register_user_before_identity_rotation first, \
         then perform the real age-identity rotation procedure, then run this test",
    );
    let saved: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let email = saved["email"].as_str().unwrap();
    let password = unb64(saved["password"].as_str().unwrap());

    let client = reqwest::Client::new();
    let mut rng = rand::rngs::OsRng;
    let (login_msg1, login_state) = client_login_start(&mut rng, &password).unwrap();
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
    let login_msg2 = unb64(login_start["opaque_message2"].as_str().unwrap());
    let (login_msg3, _session_key, _export_key) =
        client_login_finish(&mut rng, login_state, &password, &login_msg2).unwrap();

    let dpop_key = random_key();
    let proof = build_proof(&dpop_key, "POST", "/v1/auth/login/finish");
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
        "the SAME password must still authenticate after the coordinator's at-rest identity \
         was rotated - the OPAQUE server config's actual cryptographic content must be \
         unchanged by the rotation, only its at-rest encryption"
    );
    println!(
        "login succeeded for {email} after age-identity rotation - OPAQUE config content preserved"
    );
    std::fs::remove_file(identity_rotation_state_file()).ok();
}

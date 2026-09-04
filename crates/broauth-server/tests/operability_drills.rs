//! Seed/verify harness for the operability drills in
//! `docs/OPERABILITY_DRILLS.md`.
//!
//! A restore drill is only worth anything if something real was created
//! BEFORE the destruction and still works AFTER it. These two tests are the
//! before and after halves:
//!
//!   BROAUTH_DRILL_FILE=/path/state.json \
//!     cargo test --test operability_drills drill_seed -- --ignored --nocapture
//!   ... destroy and restore something ...
//!   BROAUTH_DRILL_FILE=/path/state.json \
//!     cargo test --test operability_drills drill_verify -- --ignored --nocapture
//!
//! `drill_seed` stands up a real account through the real flows (OPAQUE
//! registration, OPAQUE login, dynamic client registration, authorize +
//! PKCE, authorization_code exchange) and records everything needed to
//! exercise it again later, including the private key material the DPoP
//! proofs are bound to.
//!
//! `drill_verify` then proves four independent things about the restored
//! system, each of which fails loudly on its own:
//!
//!   1. a FRESH OPAQUE login with the original password succeeds - the
//!      credential envelope survived, and it cannot be faked by a restored
//!      session row;
//!   2. the pre-existing session still authenticates on `/v1/me` with its
//!      original DPoP key - session state survived;
//!   3. the pre-existing refresh token still redeems - and that mints a new
//!      id_token, which requires the FROST signers and issuer key to be
//!      intact, not merely the database;
//!   4. the issuer `kid` is unchanged AND a token signed before the
//!      destruction still verifies against the current JWKS, checked with a
//!      real Ed25519 signature verification rather than a `kid` comparison.
//!
//! Point 4 is the one that distinguishes "the database came back" from "the
//! same issuer identity came back". A restored deployment that mints valid
//! new tokens but cannot verify old ones has silently broken every token
//! already in the field.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::RngCore;
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PASSWORD: &[u8] = b"drill-password-correct-horse-9!";

fn base() -> String {
    std::env::var("BROAUTH_DRILL_BASE").unwrap_or_else(|_| "http://localhost:8080".to_string())
}

fn state_path() -> String {
    std::env::var("BROAUTH_DRILL_FILE").expect("set BROAUTH_DRILL_FILE")
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

fn random_suffix() -> String {
    let mut b = [0u8; 8];
    rand_core::OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn access_token_hash(token: &str) -> String {
    b64(&Sha256::digest(token.as_bytes()))
}

fn build_proof(key: &SigningKey, htm: &str, htu: &str, ath: Option<&str>) -> String {
    let header = serde_json::json!({
        "alg": "EdDSA", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64(key.verifying_key().as_bytes())},
    });
    let mut jti = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut jti);
    let mut payload = serde_json::json!({
        "htm": htm, "htu": htu, "iat": now(),
        "jti": jti.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    });
    if let Some(a) = ath {
        payload["ath"] = serde_json::Value::String(a.to_string());
    }
    let h = b64(&serde_json::to_vec(&header).unwrap());
    let p = b64(&serde_json::to_vec(&payload).unwrap());
    let sig = key.sign(format!("{h}.{p}").as_bytes());
    format!("{h}.{p}.{}", b64(&sig.to_bytes()))
}

/// Same minimal encoder `frost_scale_load_gen.rs` uses - only `:` and `/`
/// need escaping in the redirect_uri this drill builds.
fn urlencoding_encode(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            ':' => "%3A".to_string(),
            '/' => "%2F".to_string(),
            other => other.to_string(),
        })
        .collect()
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap()
}

async fn jwks(c: &reqwest::Client) -> serde_json::Value {
    c.get(format!("{}/.well-known/jwks.json", base()))
        .send()
        .await
        .expect("JWKS reachable")
        .json()
        .await
        .unwrap()
}

/// Real Ed25519 verification of a compact JWS against a JWKS entry.
/// Returns (kid_matched, signature_valid).
fn verify_jws(token: &str, keys: &serde_json::Value) -> (bool, bool) {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "id_token must be a compact JWS");
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let kid = header["kid"].as_str().unwrap_or_default().to_string();

    let entry = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"].as_str() == Some(kid.as_str()));
    let Some(entry) = entry else {
        return (false, false);
    };
    let x = URL_SAFE_NO_PAD
        .decode(entry["x"].as_str().unwrap())
        .unwrap();
    let vk = VerifyingKey::from_bytes(&x.try_into().expect("32-byte Ed25519 key")).unwrap();
    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let sig = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
    let signed = format!("{}.{}", parts[0], parts[1]);
    (true, vk.verify(signed.as_bytes(), &sig).is_ok())
}

#[tokio::test]
#[ignore = "operability drill: run against the live stack, see docs/OPERABILITY_DRILLS.md"]
async fn drill_seed() {
    let c = client();
    let b = base();
    let mut rng = rand::rngs::OsRng;

    // --- dynamic client registration ---
    let redirect_uri = format!("http://localhost:9999/cb-{}", random_suffix());
    let reg: serde_json::Value = c
        .post(format!("{b}/v1/oidc/register"))
        .json(&serde_json::json!({
            "redirect_uris": [redirect_uri], "client_name": "operability-drill"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();

    // --- real OPAQUE registration ---
    let email = format!("drill-{}@broauth.local", random_suffix());
    let (msg1, cstate) = client_register_start(&mut rng, PASSWORD).unwrap();
    let s1: serde_json::Value = c
        .post(format!("{b}/v1/auth/register/start"))
        .json(&serde_json::json!({"email": email, "opaque_message1": b64(&msg1)}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg2 = URL_SAFE_NO_PAD
        .decode(s1["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (msg3, _ek) = client_register_finish(&mut rng, cstate, PASSWORD, &msg2).unwrap();
    let mut dseed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut dseed);
    let device_pk = SigningKey::from_bytes(&dseed).verifying_key().to_bytes();
    let rf = c
        .post(format!("{b}/v1/auth/register/finish"))
        .json(&serde_json::json!({
            "registration_id": s1["registration_id"].as_str().unwrap(),
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&device_pk),
            "claims": {},
        }))
        .send()
        .await
        .unwrap();
    assert!(
        rf.status().is_success(),
        "register/finish: {:?}",
        rf.text().await
    );

    // --- real OPAQUE login ---
    let (lm1, lstate) = client_login_start(&mut rng, PASSWORD).unwrap();
    let l1: serde_json::Value = c
        .post(format!("{b}/v1/auth/login/start"))
        .json(&serde_json::json!({"email": email, "opaque_message1": b64(&lm1)}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lm2 = URL_SAFE_NO_PAD
        .decode(l1["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (lm3, _sk, _ek) = client_login_finish(&mut rng, lstate, PASSWORD, &lm2).unwrap();

    let mut login_seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut login_seed);
    let login_key = SigningKey::from_bytes(&login_seed);
    let lf: serde_json::Value = c
        .post(format!("{b}/v1/auth/login/finish"))
        .header(
            "DPoP",
            build_proof(&login_key, "POST", "/v1/auth/login/finish", None),
        )
        .json(&serde_json::json!({
            "login_id": l1["login_id"].as_str().unwrap(), "opaque_message3": b64(&lm3)
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session_id = lf["session_id"].as_str().unwrap().to_string();

    // --- authorize + PKCE + code exchange -> refresh token & id_token ---
    let verifier = random_suffix() + &random_suffix() + &random_suffix() + &random_suffix();
    let challenge = b64(&Sha256::digest(verifier.as_bytes()));
    let q = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&scope=openid&state=drill\
         &code_challenge={challenge}&code_challenge_method=S256",
        urlencoding_encode(&redirect_uri)
    );
    let nr = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let complete = nr
        .post(format!("{b}/v1/oidc/authorize/complete?{q}"))
        .header(
            "DPoP",
            build_proof(
                &login_key,
                "POST",
                "/v1/oidc/authorize/complete",
                Some(&access_token_hash(&session_id)),
            ),
        )
        .header("Authorization", format!("DPoP {session_id}"))
        .send()
        .await
        .unwrap();
    let cookie = complete
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("authorize/complete sets a cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let loc = nr
        .get(format!("{b}/v1/oidc/authorize?{q}"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("authorize redirects to RP")
        .to_string();
    let code = url::Url::parse(&loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .expect("redirect carries a code");

    let mut tok_seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut tok_seed);
    let tok_key = SigningKey::from_bytes(&tok_seed);
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("client_id", &client_id)
        .append_pair("code_verifier", &verifier)
        .finish();
    let tr: serde_json::Value = c
        .post(format!("{b}/v1/oidc/token"))
        .header(
            "DPoP",
            build_proof(&tok_key, "POST", "/v1/oidc/token", None),
        )
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let refresh_token = tr["refresh_token"].as_str().unwrap().to_string();
    let id_token = tr["id_token"].as_str().unwrap().to_string();

    let keys = jwks(&c).await;
    let kid = keys["keys"][0]["kid"].as_str().unwrap().to_string();
    let (matched, valid) = verify_jws(&id_token, &keys);
    assert!(
        matched && valid,
        "seed id_token must verify before we break anything"
    );

    let state = serde_json::json!({
        "email": email,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "session_id": session_id,
        "login_key_seed": b64(&login_seed),
        "refresh_token": refresh_token,
        "token_key_seed": b64(&tok_seed),
        "id_token": id_token,
        "jwks_kid": kid,
        "seeded_at": now(),
    });
    std::fs::write(state_path(), serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    println!("[seed] account={email} session={session_id} kid={kid}");
    println!(
        "[seed] id_token verified against live JWKS; state written to {}",
        state_path()
    );
}

#[tokio::test]
#[ignore = "operability drill: run against the live stack, see docs/OPERABILITY_DRILLS.md"]
async fn drill_verify() {
    let c = client();
    let b = base();
    let mut rng = rand::rngs::OsRng;
    let st: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state_path()).unwrap()).unwrap();
    let email = st["email"].as_str().unwrap();

    // 1. FRESH OPAQUE login with the original password.
    let (lm1, lstate) = client_login_start(&mut rng, PASSWORD).unwrap();
    let l1: serde_json::Value = c
        .post(format!("{b}/v1/auth/login/start"))
        .json(&serde_json::json!({"email": email, "opaque_message1": b64(&lm1)}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lm2 = URL_SAFE_NO_PAD
        .decode(
            l1["opaque_message2"]
                .as_str()
                .expect("login/start must return message2"),
        )
        .unwrap();
    let (lm3, _sk, _ek) = client_login_finish(&mut rng, lstate, PASSWORD, &lm2)
        .expect("OPAQUE finish must succeed - credential envelope intact");
    let fresh_key = random_key();
    let lf = c
        .post(format!("{b}/v1/auth/login/finish"))
        .header(
            "DPoP",
            build_proof(&fresh_key, "POST", "/v1/auth/login/finish", None),
        )
        .json(&serde_json::json!({
            "login_id": l1["login_id"].as_str().unwrap(), "opaque_message3": b64(&lm3)
        }))
        .send()
        .await
        .unwrap();
    let fresh_login_ok = lf.status().as_u16();

    // 2. Pre-existing session still authenticates.
    let login_seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(st["login_key_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let login_key = SigningKey::from_bytes(&login_seed);
    let session_id = st["session_id"].as_str().unwrap();
    let me = c
        .get(format!("{b}/v1/me"))
        .header(
            "DPoP",
            build_proof(
                &login_key,
                "GET",
                "/v1/me",
                Some(&access_token_hash(session_id)),
            ),
        )
        .header("Authorization", format!("DPoP {session_id}"))
        .send()
        .await
        .unwrap();
    let old_session_ok = me.status().as_u16();

    // 3. Pre-existing refresh token still redeems (exercises signers + issuer key).
    let tok_seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(st["token_key_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let tok_key = SigningKey::from_bytes(&tok_seed);
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", st["refresh_token"].as_str().unwrap())
        .append_pair("client_id", st["client_id"].as_str().unwrap())
        .finish();
    let rr = c
        .post(format!("{b}/v1/oidc/token"))
        .header(
            "DPoP",
            build_proof(&tok_key, "POST", "/v1/oidc/token", None),
        )
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    let refresh_ok = rr.status().as_u16();
    let new_id_token = if refresh_ok == 200 {
        rr.json::<serde_json::Value>()
            .await
            .unwrap()
            .get("id_token")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    } else {
        None
    };

    // 4. Issuer identity: kid unchanged AND the OLD token still verifies.
    let keys = jwks(&c).await;
    let kid_now = keys["keys"][0]["kid"].as_str().unwrap().to_string();
    let kid_before = st["jwks_kid"].as_str().unwrap().to_string();
    let (old_kid_present, old_sig_valid) = verify_jws(st["id_token"].as_str().unwrap(), &keys);

    println!("\n=== DRILL VERIFY ===");
    println!("fresh OPAQUE login (credential envelope): HTTP {fresh_login_ok}");
    println!("pre-existing session on /v1/me:           HTTP {old_session_ok}");
    println!("pre-existing refresh token redeems:       HTTP {refresh_ok}");
    println!("issuer kid: before={kid_before} now={kid_now}");
    println!(
        "pre-existing id_token: kid_present={old_kid_present} signature_valid={old_sig_valid}"
    );
    if let Some(t) = &new_id_token {
        let (m, v) = verify_jws(t, &keys);
        println!("newly minted id_token: kid_present={m} signature_valid={v}");
    }

    assert_eq!(
        fresh_login_ok, 200,
        "FRESH OPAQUE LOGIN FAILED - credential envelope did not survive"
    );
    assert_eq!(
        old_session_ok, 200,
        "PRE-EXISTING SESSION FAILED - session state did not survive"
    );
    assert_eq!(
        refresh_ok, 200,
        "PRE-EXISTING REFRESH FAILED - token state or signing path did not survive"
    );
    assert_eq!(
        kid_now, kid_before,
        "ISSUER KID CHANGED - this is a different issuer identity"
    );
    assert!(
        old_sig_valid,
        "PRE-EXISTING TOKEN NO LONGER VERIFIES - every token in the field is now invalid"
    );
    println!("[verify] all four survived");
}

/// Post-rotation counterpart to `drill_verify`.
///
/// A FROST issuer-key rotation is a documented **hard cutover**
/// (`docs/OPERATIONS.md`, "Rotating the FROST issuer key"): tokens signed
/// under the old key deliberately stop verifying, with no overlap window.
/// So the assertions here are the mirror image of `drill_verify`'s, and
/// getting them backwards would hide a real failure:
///
///   * the `kid` MUST change - an unchanged `kid` after a rotation is the
///     collision bug item 116 fixed;
///   * the pre-rotation id_token MUST NOT verify - that is the cutover
///     working, not a defect;
///   * the pre-rotation REFRESH TOKEN must still redeem, because it is a
///     database row rather than something signed by the issuer key, and it
///     must be able to mint a fresh token under the NEW key;
///   * OPAQUE login must be unaffected - rotating the issuer key does not
///     touch the OPAQUE server config.
#[tokio::test]
#[ignore = "operability drill: run after a deliberate FROST issuer-key rotation"]
async fn drill_verify_after_rotation() {
    let c = client();
    let b = base();
    let mut rng = rand::rngs::OsRng;
    let st: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state_path()).unwrap()).unwrap();
    let email = st["email"].as_str().unwrap();

    let (lm1, lstate) = client_login_start(&mut rng, PASSWORD).unwrap();
    let l1: serde_json::Value = c
        .post(format!("{b}/v1/auth/login/start"))
        .json(&serde_json::json!({"email": email, "opaque_message1": b64(&lm1)}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lm2 = URL_SAFE_NO_PAD
        .decode(
            l1["opaque_message2"]
                .as_str()
                .expect("login/start returns message2"),
        )
        .unwrap();
    let opaque_ok = client_login_finish(&mut rng, lstate, PASSWORD, &lm2).is_ok();

    let tok_seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(st["token_key_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let tok_key = SigningKey::from_bytes(&tok_seed);
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", st["refresh_token"].as_str().unwrap())
        .append_pair("client_id", st["client_id"].as_str().unwrap())
        .finish();
    let rr = c
        .post(format!("{b}/v1/oidc/token"))
        .header(
            "DPoP",
            build_proof(&tok_key, "POST", "/v1/oidc/token", None),
        )
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    let refresh_status = rr.status().as_u16();
    let new_id_token = if refresh_status == 200 {
        rr.json::<serde_json::Value>()
            .await
            .unwrap()
            .get("id_token")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    } else {
        None
    };

    let keys = jwks(&c).await;
    let kid_now = keys["keys"][0]["kid"].as_str().unwrap().to_string();
    let kid_before = st["jwks_kid"].as_str().unwrap().to_string();
    let (old_kid_present, old_sig_valid) = verify_jws(st["id_token"].as_str().unwrap(), &keys);
    let new_ok = new_id_token
        .as_deref()
        .map(|t| verify_jws(t, &keys))
        .unwrap_or((false, false));

    println!("\n=== DRILL VERIFY (post-rotation) ===");
    println!("issuer kid: before={kid_before} now={kid_now}");
    println!("OPAQUE login unaffected by rotation:      {opaque_ok}");
    println!("pre-rotation refresh token redeems:       HTTP {refresh_status}");
    println!(
        "pre-rotation id_token: kid_published={old_kid_present} sig_valid={old_sig_valid} (both false = hard cutover working)"
    );
    println!(
        "post-rotation id_token: kid_published={} sig_valid={}",
        new_ok.0, new_ok.1
    );

    assert_ne!(
        kid_now, kid_before,
        "KID DID NOT CHANGE after rotation - this is the kid-collision bug"
    );
    assert!(
        opaque_ok,
        "OPAQUE login broke - rotation must not touch the OPAQUE server config"
    );
    assert_eq!(
        refresh_status, 200,
        "PRE-ROTATION REFRESH TOKEN NO LONGER REDEEMS after rotation"
    );
    assert!(
        !old_sig_valid,
        "OLD TOKEN STILL VERIFIES - the documented hard cutover did not happen"
    );
    assert!(
        new_ok.0 && new_ok.1,
        "newly minted id_token must verify under the new key"
    );
    println!("[rotation] cutover behaved exactly as documented");
}

/// Seeds a TOTP-ENROLLED account for the real-browser TOTP drill.
///
/// Enrolment needs a DPoP-authenticated session, and a session needs a real
/// OPAQUE login, which only exists in Rust here - so this half runs in Rust
/// and writes what the browser drill needs (the `otpauth://` URI carrying the
/// base32 secret, plus the session and its DPoP key so the browser drill can
/// finish confirmation over the API).
///
/// This exists to regression-prove item 137 in a real browser: the served
/// login page had NO TOTP support at all, silently locking out every enrolled
/// account. That fix has never been exercised by an automated browser test.
#[tokio::test]
#[ignore = "operability drill: seeds a TOTP account for the browser drill"]
async fn drill_seed_totp() {
    let c = client();
    let b = base();
    let mut rng = rand::rngs::OsRng;
    let email = format!("totp-{}@broauth.local", random_suffix());

    let (msg1, cstate) = client_register_start(&mut rng, PASSWORD).unwrap();
    let s1: serde_json::Value = c
        .post(format!("{b}/v1/auth/register/start"))
        .json(&serde_json::json!({"email": email, "opaque_message1": b64(&msg1)}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg2 = URL_SAFE_NO_PAD
        .decode(s1["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (msg3, _ek) = client_register_finish(&mut rng, cstate, PASSWORD, &msg2).unwrap();
    let mut dseed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut dseed);
    let device_pk = SigningKey::from_bytes(&dseed).verifying_key().to_bytes();
    let rf = c
        .post(format!("{b}/v1/auth/register/finish"))
        .json(&serde_json::json!({
            "registration_id": s1["registration_id"].as_str().unwrap(),
            "opaque_message3": b64(&msg3), "device_pk": b64(&device_pk), "claims": {},
        }))
        .send()
        .await
        .unwrap();
    assert!(
        rf.status().is_success(),
        "register/finish: {:?}",
        rf.text().await
    );

    let (lm1, lstate) = client_login_start(&mut rng, PASSWORD).unwrap();
    let l1: serde_json::Value = c
        .post(format!("{b}/v1/auth/login/start"))
        .json(&serde_json::json!({"email": email, "opaque_message1": b64(&lm1)}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lm2 = URL_SAFE_NO_PAD
        .decode(l1["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (lm3, _sk, _ek) = client_login_finish(&mut rng, lstate, PASSWORD, &lm2).unwrap();
    let mut login_seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut login_seed);
    let login_key = SigningKey::from_bytes(&login_seed);
    let lf: serde_json::Value = c
        .post(format!("{b}/v1/auth/login/finish"))
        .header(
            "DPoP",
            build_proof(&login_key, "POST", "/v1/auth/login/finish", None),
        )
        .json(&serde_json::json!({
            "login_id": l1["login_id"].as_str().unwrap(), "opaque_message3": b64(&lm3)
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session_id = lf["session_id"].as_str().unwrap().to_string();

    let enroll: serde_json::Value = c
        .post(format!("{b}/v1/auth/totp/enroll"))
        .header(
            "DPoP",
            build_proof(
                &login_key,
                "POST",
                "/v1/auth/totp/enroll",
                Some(&access_token_hash(&session_id)),
            ),
        )
        .header("Authorization", format!("DPoP {session_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let otpauth = enroll["otpauth_url"]
        .as_str()
        .expect("enroll returns otpauth_url")
        .to_string();

    let state = serde_json::json!({
        "email": email,
        "password": String::from_utf8_lossy(PASSWORD),
        "session_id": session_id,
        "login_key_seed": b64(&login_seed),
        "otpauth_url": otpauth,
    });
    std::fs::write(state_path(), serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    println!("[totp-seed] enrolled (pending) account={email}");
}

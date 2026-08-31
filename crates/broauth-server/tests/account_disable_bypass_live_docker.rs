//! Phase 1 unknown-unknowns finding, live-reproduced: does disabling a
//! user's account actually stop them from obtaining new tokens?
//! `routes::admin::disable_user` and `routes::session::delete_me` both
//! set `account_status = 'disabled'` and revoke every row in the
//! DPoP-bound `sessions` table - but `BrowserSessionRepository` (the
//! separate `browser_sessions` table backing the `broauth_session`
//! cookie `/v1/oidc/authorize` trusts) has no revoke method at all, and
//! neither `/v1/oidc/authorize`'s cookie fast-path nor `/v1/oidc/token`
//! ever reads `account_status`. Source-level finding, confirmed here
//! live: a disabled user can still complete a full OIDC round trip and
//! receive a working access/id token, for as long as their
//! `browser_sessions` cookie (10-minute TTL) remains unexpired.
//!
//! Requires a live proxy stack (`https://localhost:8443`) and a real
//! admin credential/private-key seed extracted from the
//! `coordinator-secrets` volume after running `admin-setup` - passed via
//! env vars since minting one is a separate, real FROST ceremony, not
//! something this test can do itself.
//!
//! Run explicitly:
//! `ADMIN_CREDENTIAL_HEADER=... ADMIN_PRIVATE_KEY_SEED=... cargo test \
//!   --test account_disable_bypass_live_docker -- --ignored --nocapture`
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::RngCore;
use sha2::{Digest, Sha256};

const BASE: &str = "https://localhost:8443";

fn tls_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

fn random_suffix() -> String {
    let mut bytes = [0u8; 8];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn random_jti() -> String {
    let mut bytes = [0u8; 16];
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

fn urlencoding_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
#[ignore]
async fn disabled_account_can_still_mint_a_fresh_token_via_stale_browser_cookie() {
    let admin_credential_header =
        std::env::var("ADMIN_CREDENTIAL_HEADER").expect("set ADMIN_CREDENTIAL_HEADER");
    let admin_key_seed_b64 =
        std::env::var("ADMIN_PRIVATE_KEY_SEED").expect("set ADMIN_PRIVATE_KEY_SEED");
    let admin_key_seed: [u8; 32] = unb64(&admin_key_seed_b64).try_into().unwrap();
    let admin_key = SigningKey::from_bytes(&admin_key_seed);

    let client = tls_client();
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();

    // Register a real client + real user, log in for real, complete
    // authorize/complete to get a real browser_sessions cookie - all the
    // ordinary, legitimate path.
    let redirect_uri = format!("http://localhost:9999/callback-{}", random_suffix());
    let register_client: serde_json::Value = client
        .post(format!("{BASE}/v1/oidc/register"))
        .json(&serde_json::json!({ "redirect_uris": [redirect_uri], "client_name": "disable-bypass-test" }))
        .send().await.unwrap().json().await.unwrap();
    let client_id = register_client["client_id"].as_str().unwrap().to_string();

    let email = format!("disable-bypass-{}@broauth.local", random_suffix());
    let password = b"disable bypass test password 9!";
    let mut rng = rand::rngs::OsRng;
    let (msg1, cstate) = client_register_start(&mut rng, password).unwrap();
    let start: serde_json::Value = client
        .post(format!("{BASE}/v1/auth/register/start"))
        .json(&serde_json::json!({ "email": email, "opaque_message1": b64(&msg1) }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reg_id = start["registration_id"].as_str().unwrap();
    let msg2 = unb64(start["opaque_message2"].as_str().unwrap());
    let (msg3, _ek) = client_register_finish(&mut rng, cstate, password, &msg2).unwrap();
    let mut device_pk_seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut device_pk_seed);
    let device_pk = SigningKey::from_bytes(&device_pk_seed)
        .verifying_key()
        .to_bytes();
    let reg_finish: serde_json::Value = client
        .post(format!("{BASE}/v1/auth/register/finish"))
        .json(&serde_json::json!({ "registration_id": reg_id, "opaque_message3": b64(&msg3), "device_pk": b64(&device_pk), "claims": {} }))
        .send().await.unwrap().json().await.unwrap();
    let user_id = reg_finish["user_id"].as_str().unwrap().to_string();
    println!("real user registered: user_id={user_id}");

    let (lmsg1, lstate) = client_login_start(&mut rng, password).unwrap();
    let login_start: serde_json::Value = client
        .post(format!("{BASE}/v1/auth/login/start"))
        .json(&serde_json::json!({ "email": email, "opaque_message1": b64(&lmsg1) }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let login_id = login_start["login_id"].as_str().unwrap();
    let lmsg2 = unb64(login_start["opaque_message2"].as_str().unwrap());
    let (lmsg3, _sk, _ek) = client_login_finish(&mut rng, lstate, password, &lmsg2).unwrap();
    let login_dpop_key = {
        let mut seed = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut seed);
        SigningKey::from_bytes(&seed)
    };
    let login_proof = build_proof(&login_dpop_key, "POST", "/v1/auth/login/finish");
    let login_finish: serde_json::Value = client
        .post(format!("{BASE}/v1/auth/login/finish"))
        .header("DPoP", login_proof)
        .json(&serde_json::json!({ "login_id": login_id, "opaque_message3": b64(&lmsg3) }))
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
    let authorize_query = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&scope=openid&code_challenge={challenge}&code_challenge_method=S256&state=disable-bypass",
        urlencoding_encode(&redirect_uri)
    );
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
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    println!("real browser_sessions cookie obtained: {cookie_pair}");

    // Sanity check: the cookie works normally, right now, before disable.
    let pre_disable = no_redirect
        .get(format!("{BASE}/v1/oidc/authorize?{authorize_query}"))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    assert!(
        pre_disable.status().is_redirection(),
        "sanity check: cookie must work BEFORE disable, got {}",
        pre_disable.status()
    );
    println!(
        "sanity check passed: cookie works pre-disable ({})",
        pre_disable.status()
    );

    // Now disable the account, as a real admin, via the real HTTP endpoint.
    let admin_proof = build_proof(
        &admin_key,
        "POST",
        &format!("/v1/admin/users/{user_id}/disable"),
    );
    let disable_resp = client
        .post(format!("{BASE}/v1/admin/users/{user_id}/disable"))
        .header("DPoP", admin_proof)
        .header("X-Admin-Credential", &admin_credential_header)
        .send()
        .await
        .unwrap();
    println!("admin disable response: {}", disable_resp.status());
    assert_eq!(
        disable_resp.status(),
        reqwest::StatusCode::ACCEPTED,
        "admin disable_user call itself must succeed for this test to mean anything"
    );

    // THE FINDING: does the OLD, already-issued browser_sessions cookie
    // still work, immediately after a real admin disable?
    let post_disable_authorize = no_redirect
        .get(format!("{BASE}/v1/oidc/authorize?{authorize_query}"))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    println!(
        "POST-DISABLE /v1/oidc/authorize with the stale cookie: {}",
        post_disable_authorize.status()
    );
    let post_disable_location = post_disable_authorize
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    println!("  Location: {post_disable_location:?}");

    if let Some(loc) = &post_disable_location
        && loc.starts_with(&redirect_uri)
    {
        println!(
            "FINDING CONFIRMED: a fresh authorization code was issued for a DISABLED account \
             via the stale browser_sessions cookie."
        );
        let code = url::Url::parse(loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.to_string())
            .unwrap();

        let token_dpop_key = {
            let mut seed = [0u8; 32];
            rand_core::OsRng.fill_bytes(&mut seed);
            SigningKey::from_bytes(&seed)
        };
        let token_proof = build_proof(&token_dpop_key, "POST", "/v1/oidc/token");
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("client_id", &client_id)
            .append_pair("code_verifier", &verifier)
            .finish();
        let token_response = client
            .post(format!("{BASE}/v1/oidc/token"))
            .header("DPoP", token_proof)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form_body)
            .send()
            .await
            .unwrap();
        let token_status = token_response.status();
        let token_body: serde_json::Value = token_response.json().await.unwrap();
        println!("  /v1/oidc/token for a disabled account: {token_status} body={token_body}");
        if token_status == reqwest::StatusCode::OK {
            println!(
                "FINDING FULLY CONFIRMED: a DISABLED account's stale browser cookie produced a \
                 real, working access_token/id_token: {token_body}"
            );
        }
    } else {
        println!(
            "Finding NOT reproduced: the disabled account's stale cookie did not yield a fresh \
             authorization code (status={}, location={post_disable_location:?}) - either this \
             analysis was wrong, or something else already guards this path.",
            post_disable_authorize.status()
        );
    }
}

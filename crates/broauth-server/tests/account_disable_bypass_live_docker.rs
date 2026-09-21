//! Regression test for a Phase 1 unknown-unknowns finding: does disabling
//! a user's account actually stop them from obtaining new tokens?
//!
//! **The original defect.** `routes::admin::disable_user` and
//! `routes::session::delete_me` both set `account_status = 'disabled'`
//! and revoke every row in the DPoP-bound `sessions` table - but
//! `BrowserSessionRepository` (the separate `browser_sessions` table
//! backing the `broauth_session` cookie `/v1/oidc/authorize` trusts) has
//! no revoke method, and at the time neither `/v1/oidc/authorize`'s
//! cookie fast-path nor `/v1/oidc/token` read `account_status`. A
//! disabled user could still complete a full OIDC round trip and receive
//! a working access/id token for as long as their `browser_sessions`
//! cookie (10-minute TTL) stayed unexpired.
//!
//! **Fixed, in two independent layers.** `disable_user` now revokes all
//! three session stores - `SessionRepository`, `BrowserSessionRepository`
//! and `RefreshTokenRepository` each got a `revoke_all_for_user`
//! (`routes/admin.rs`) - AND every point of use re-checks
//! `account_status`: `routes/oidc/authorize.rs` gates the cookie
//! fast-path (`Some(u) if u.account_status != "disabled"`) and
//! `routes/oidc/token.rs` re-checks on both the authorization-code and
//! the refresh-token path. Either layer alone would close the bypass;
//! the second exists because revocation cannot help against a credential
//! already in flight. This test asserts the fix holds and fails if the
//! bypass ever returns.
//!
//! **Causality note.** Every rejection this test's target user can hit at
//! `/v1/oidc/token` (bad code, wrong client/redirect_uri, bad PKCE
//! verifier, OR a disabled account) maps to the exact same
//! `OidcError::InvalidGrant` -> 400 `{"error":"invalid_grant",...}` (see
//! `routes/oidc/error.rs`'s `parts()`, lines 96-101 - all four cases
//! produce byte-identical responses). A bare "not 200" assertion on the
//! target alone cannot prove *which* of those fired. So every place this
//! test asserts a rejection is caused by the account-disable defenses, it
//! does so by comparison against a CONTROL user (never disabled) put
//! through the exact same mechanism at the exact same moment - if the
//! control succeeds and only the disabled target fails, the disable is
//! the only variable left that explains the difference.
//!
//! Requires a live proxy stack (`https://localhost:8443`), the Docker
//! Compose stack up on `broauth_default` with `coordinator-secrets`
//! populated, and `ADMIN_ID` - the UUID of an admin credential already
//! minted into that volume by `admin-setup` (see
//! `broauth-admin-setup-minimal`). `ADMIN_ID` is not secret; the
//! credential/private key it names never leave the
//! `broauth-admin-disable-user-minimal` container this test shells out to
//! (built from `docker/admin-disable-user.Dockerfile`, `USER broauth`
//! uid 10001, same as every other image sharing this volume) - this test
//! process itself never reads, holds, or prints that material.
//!
//! Run explicitly (the helper image must exist first - it is not built by
//! `docker compose up`):
//! ```text
//! docker build -f docker/admin-disable-user.Dockerfile \
//!   -t broauth-admin-disable-user-minimal .
//! ADMIN_ID=<uuid> cargo test --test account_disable_bypass_live_docker \
//!   -- --ignored --nocapture
//! ```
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

/// Runs the real admin disable API call from inside the purpose-built,
/// non-root `broauth-admin-disable-user-minimal` container - the admin
/// credential/private key are loaded and consumed entirely inside that
/// container (see `bin/admin-disable-user.rs`); this test process only
/// ever sees the container's stdout, which contains an HTTP status line
/// and nothing else.
fn admin_disable_user(admin_id: &str, target_user_id: &str) -> String {
    let output = std::process::Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "broauth_default",
            "-v",
            "broauth_coordinator-secrets:/secrets",
            "-e",
            "SECRETS_DIR=/secrets",
            "-e",
            &format!("ADMIN_ID={admin_id}"),
            "-e",
            &format!("TARGET_USER_ID={target_user_id}"),
            "-e",
            "SERVER_BASE_URL=http://broauth-server:8080",
            "broauth-admin-disable-user-minimal",
        ])
        .output()
        .expect("failed to spawn broauth-admin-disable-user-minimal container");
    assert!(
        output.status.success(),
        "admin-disable-user container exited non-zero (status {:?}); stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

struct UserContext {
    user_id: String,
    cookie_pair: String,
    verifier: String,
    authorize_query: String,
    pre_disable_code: String,
}

/// Registers a real user, logs in for real, completes the real OPAQUE +
/// DPoP authorize/complete flow to obtain a real `browser_sessions`
/// cookie, then exercises that cookie once against `/v1/oidc/authorize`
/// (the ordinary "returning browser, no re-login needed" fast path) to
/// capture one fresh, not-yet-consumed authorization code - all *before*
/// anyone is disabled. Generates and owns its own PKCE verifier/challenge
/// end to end, so the `verifier` and `authorize_query` returned together
/// are always a matching pair. `label` is only for assertion/print
/// messages.
async fn establish_user_with_pre_disable_code(
    client: &reqwest::Client,
    no_redirect: &reqwest::Client,
    client_id: &str,
    redirect_uri: &str,
    label: &str,
) -> UserContext {
    let email = format!("disable-bypass-{label}-{}@broauth.local", random_suffix());
    let password_string = format!("disable bypass test password {label} 9!");
    let password = password_string.as_bytes();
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
    println!("[{label}] real user registered: user_id={user_id}");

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

    // This user's own verifier/challenge pair - generated once, used
    // consistently for every authorize call and the eventual /token
    // redemption this UserContext is later used for.
    let (verifier, challenge) = {
        let mut v = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut v);
        let verifier = b64(&v);
        let challenge = b64(&Sha256::digest(verifier.as_bytes()));
        (verifier, challenge)
    };
    let authorize_query = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&scope=openid&code_challenge={challenge}&code_challenge_method=S256&state=disable-bypass-{label}",
        urlencoding_encode(redirect_uri)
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
    println!("[{label}] real browser_sessions cookie obtained (value redacted)");

    // Sanity check + pre-disable code capture, in one call: the cookie
    // works normally, right now, before anyone is disabled.
    let pre_disable = no_redirect
        .get(format!("{BASE}/v1/oidc/authorize?{authorize_query}"))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    let pre_disable_status = pre_disable.status();
    let pre_disable_location = pre_disable
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    assert!(
        pre_disable_status.is_redirection(),
        "[{label}] sanity check: cookie must work BEFORE disable, got {pre_disable_status}"
    );
    let pre_disable_code = pre_disable_location
        .as_deref()
        .and_then(|loc| url::Url::parse(loc).ok())
        .and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "code")
                .map(|(_, v)| v.to_string())
        });
    // A missing code here is a TEST FAILURE, not a silently-skipped path -
    // every later assertion in this test assumes a real, valid code exists.
    let pre_disable_code = pre_disable_code.unwrap_or_else(|| {
        panic!(
            "[{label}] sanity-check /v1/oidc/authorize returned a redirect ({pre_disable_status}) \
             with no `code` query parameter in Location={pre_disable_location:?} - cannot proceed"
        )
    });
    println!(
        "[{label}] sanity check passed: cookie works pre-disable ({pre_disable_status}), pre-disable code captured"
    );

    UserContext {
        user_id,
        cookie_pair,
        verifier,
        authorize_query,
        pre_disable_code,
    }
}

/// Redeems one authorization code at `/v1/oidc/token`, using a fresh
/// random DPoP key. A fresh key here is correct, not a test weakness:
/// `token.rs`'s own doc comment confirms the access token binds to
/// "whatever DPoP key the token request itself presents... this key need
/// not be, and generally isn't, the same key used anywhere earlier in the
/// browser login step" (RFC 9449 Section 5) - and, more importantly,
/// `token.rs`'s account_status check (line ~124) runs *before* its own
/// DPoP proof verification (line ~132), so the choice of DPoP key here
/// cannot affect whether that check is reached.
async fn redeem_code_at_token(
    client: &reqwest::Client,
    code: &str,
    client_id: &str,
    redirect_uri: &str,
    verifier: &str,
) -> (reqwest::StatusCode, serde_json::Value) {
    let dpop_key = {
        let mut seed = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut seed);
        SigningKey::from_bytes(&seed)
    };
    let proof = build_proof(&dpop_key, "POST", "/v1/oidc/token");
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("client_id", client_id)
        .append_pair("code_verifier", verifier)
        .finish();
    let response = client
        .post(format!("{BASE}/v1/oidc/token"))
        .header("DPoP", proof)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap();
    (status, body)
}

#[tokio::test]
#[ignore = "live: requires the proxy stack at https://localhost:8443, ADMIN_ID, and the broauth-admin-disable-user-minimal image (see module docs)"]
async fn disabled_account_cannot_mint_a_fresh_token_via_stale_browser_cookie() {
    let admin_id = std::env::var("ADMIN_ID")
        .expect("set ADMIN_ID (UUID of an already-minted admin credential - not secret)");

    let client = tls_client();
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();

    let redirect_uri = format!("http://localhost:9999/callback-{}", random_suffix());
    let register_client: serde_json::Value = client
        .post(format!("{BASE}/v1/oidc/register"))
        .json(&serde_json::json!({ "redirect_uris": [redirect_uri], "client_name": "disable-bypass-test" }))
        .send().await.unwrap().json().await.unwrap();
    let client_id = register_client["client_id"].as_str().unwrap().to_string();

    // --- ALICE: the account that will be disabled -------------------
    let alice = establish_user_with_pre_disable_code(
        &client,
        &no_redirect,
        &client_id,
        &redirect_uri,
        "alice",
    )
    .await;

    // --- BOB: control, never disabled, otherwise identical shape -----
    let bob = establish_user_with_pre_disable_code(
        &client,
        &no_redirect,
        &client_id,
        &redirect_uri,
        "bob",
    )
    .await;

    // --- Disable Alice via the real admin API, from inside the ------
    // --- purpose-built non-root helper container --------------------
    let disable_output = admin_disable_user(&admin_id, &alice.user_id);
    println!("admin-disable-user container: {disable_output}");
    assert!(
        disable_output.contains("disable response: 202"),
        "admin disable_user call itself must succeed for this test to mean anything, got: {disable_output}"
    );

    // --- CONTROL: Bob's equivalently-obtained, equivalently-aged ----
    // --- pre-disable code must still redeem successfully RIGHT NOW --
    // This proves the code/PKCE/client mechanism, DPoP verification, and
    // rate limiting are all unaffected by what was just done to Alice -
    // isolating Alice's own rejection below to her disable specifically.
    let (bob_status, bob_body) = redeem_code_at_token(
        &client,
        &bob.pre_disable_code,
        &client_id,
        &redirect_uri,
        &bob.verifier,
    )
    .await;
    println!("[bob/CONTROL] pre-disable code redeemed at /v1/oidc/token: {bob_status}");
    assert_eq!(
        bob_status,
        reqwest::StatusCode::OK,
        "CONTROL must succeed (Bob was never disabled) - if this fails, the difference below \
         proves nothing about account_status; got {bob_status} body={bob_body}"
    );
    assert!(
        bob_body.get("access_token").is_some() && bob_body.get("id_token").is_some(),
        "CONTROL response must contain a real access_token/id_token, got body={bob_body}"
    );

    // --- TARGET: Alice's equivalently-shaped pre-disable code, at ---
    // --- the same moment, must now be rejected -----------------------
    let (alice_race_status, alice_race_body) = redeem_code_at_token(
        &client,
        &alice.pre_disable_code,
        &client_id,
        &redirect_uri,
        &alice.verifier,
    )
    .await;
    println!(
        "[alice/TARGET] pre-disable code redeemed at /v1/oidc/token AFTER disable: {alice_race_status} body={alice_race_body}"
    );
    assert_ne!(
        alice_race_status,
        reqwest::StatusCode::OK,
        "token.rs's account_status re-check must reject a pre-disable code redeemed after disable \
         - causally isolated by Bob's CONTROL succeeding moments earlier under an identical mechanism"
    );

    // --- MAIN FINDING: does Alice's stale browser_sessions cookie ---
    // --- still work, immediately after her real admin disable? ------
    let post_disable_authorize = no_redirect
        .get(format!(
            "{BASE}/v1/oidc/authorize?{}",
            alice.authorize_query
        ))
        .header("Cookie", &alice.cookie_pair)
        .send()
        .await
        .unwrap();
    let post_disable_status = post_disable_authorize.status();
    let post_disable_location = post_disable_authorize
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    println!(
        "[alice] POST-DISABLE /v1/oidc/authorize with the stale cookie: {post_disable_status}"
    );
    println!("[alice]   Location: {post_disable_location:?}");

    let stale_cookie_yielded_a_code = post_disable_location
        .as_deref()
        .map(|l| l.starts_with(&redirect_uri))
        .unwrap_or(false);
    if stale_cookie_yielded_a_code {
        println!(
            "[alice] REGRESSION: a fresh authorization code was issued for a DISABLED account \
             via the stale browser_sessions cookie."
        );
    } else {
        println!(
            "[alice] Correct: the disabled account's stale cookie did not yield a fresh \
             authorization code (status={post_disable_status}, location={post_disable_location:?})."
        );
    }
    assert!(
        !stale_cookie_yielded_a_code,
        "REGRESSION: a disabled account's stale browser_sessions cookie must not yield a fresh \
         authorization code, got status={post_disable_status} location={post_disable_location:?}"
    );

    println!(
        "alice_user_id={} bob_user_id={}",
        alice.user_id, bob.user_id
    );
}

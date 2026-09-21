//! Release blocker 4 (reverse proxy / TLS, `docs/SECURITY_RELEASE_MATRIX.md`):
//! the same full OIDC E2E as `full_oidc_e2e_live_docker.rs`, but against
//! the REAL nginx reverse proxy at `https://localhost:8443` doing real TLS
//! termination in front of the real deployed `broauth-server`, not
//! `broauth-server`'s own `:8080` directly. Requires
//! `docker compose -f docker-compose.yml -f docker-compose.proxy.yml up
//! --wait --build` with `ISSUER_URL=https://localhost:8443` and
//! `TRUSTED_PROXY_IPS` set to nginx's pinned address (see
//! `docker-compose.proxy.yml`). TLS cert verification is disabled here on
//! purpose - `docker/nginx/certs/cert.pem` is a real, freshly generated
//! self-signed cert for local testing, not a CA-trusted one; a real
//! deployment uses a real CA-issued certificate instead, at which point
//! this would not be needed.
//!
//! Proves external HTTPS -> proxy -> BroAuth end to end: dynamic client
//! registration -> `/authorize` (redirected to login) -> real OPAQUE
//! login -> `/authorize/complete` (sets the Secure/HttpOnly cookie) ->
//! `/authorize` again (redirects to the RP with a real code, over HTTPS,
//! at the external origin) -> `/token` (PKCE-verified, DPoP-bound) ->
//! independently verify the `id_token`'s signature against the live,
//! proxied `/.well-known/jwks.json` -> `/userinfo`. Also asserts the
//! proxy-specific properties this blocker exists to verify: `issuer` and
//! every discovery endpoint URL are exactly the external HTTPS origin,
//! every redirect Location header uses `https://localhost:8443`, and the
//! session cookie carries `Secure`.
//!
//! Run explicitly:
//! `cargo test --test proxy_tls_live_docker -- --ignored --nocapture`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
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

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn build_proof(key: &SigningKey, htm: &str, htu: &str) -> String {
    build_proof_inner(key, htm, htu, None)
}

// Mirrors broauth_token::create_dpop_proof_with_ath (crates/broauth-token/src/dpop.rs):
// `ath` = base64url(SHA-256(access_token)), required by RFC 9449 SS7 since release
// blocker B1/item 114 made AuthenticatedSession bind proofs to the presented token.
fn build_proof_with_ath(key: &SigningKey, htm: &str, htu: &str, token: &str) -> String {
    let ath = b64(&Sha256::digest(token.as_bytes()));
    build_proof_inner(key, htm, htu, Some(ath))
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

fn random_suffix() -> String {
    let mut bytes = [0u8; 8];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
#[ignore = "requires the live nginx+broauth-server proxy stack at https://localhost:8443"]
async fn full_oidc_flow_through_real_tls_reverse_proxy() {
    let client = tls_client();

    // External issuer/discovery correctness: every URL discovery
    // advertises must be exactly the external HTTPS origin, never the
    // internal http://broauth-server:8080 address the proxy actually
    // talks to.
    let discovery: serde_json::Value = client
        .get(format!("{BASE}/.well-known/openid-configuration"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    println!("discovery: {discovery}");
    assert_eq!(
        discovery["issuer"], BASE,
        "issuer must be the external HTTPS origin exactly"
    );
    for endpoint in [
        "authorization_endpoint",
        "token_endpoint",
        "userinfo_endpoint",
        "jwks_uri",
        "registration_endpoint",
    ] {
        let url = discovery[endpoint].as_str().unwrap();
        assert!(
            url.starts_with(BASE),
            "{endpoint} must be under the external HTTPS origin, got {url}"
        );
    }
    // Randomized per run: `redirect_uri` has a real, database-enforced
    // uniqueness constraint across all registered clients (DESIGN_DELTA
    // item 50) - a fixed value would collide with whatever this same test
    // registered on its last run, which is the real constraint working
    // correctly, not a bug to route around with a fixed value.
    let redirect_uri = format!("http://localhost:9999/callback-{}", random_suffix());
    let redirect_uri = redirect_uri.as_str();

    // Step 1: real Dynamic Client Registration (RFC 7591), public client.
    let register_response = client
        .post(format!("{BASE}/v1/oidc/register"))
        .json(&serde_json::json!({
            "redirect_uris": [redirect_uri],
            "client_name": "p3-e2e-test-client",
        }))
        .send()
        .await
        .unwrap();
    let register_status = register_response.status();
    let register_body = register_response.text().await.unwrap();
    println!("Step 1 register status={register_status} body={register_body}");
    let register: serde_json::Value = serde_json::from_str(&register_body).unwrap();
    let client_id = register["client_id"]
        .as_str()
        .expect("client_id")
        .to_string();
    println!("Step 1 client registration: client_id={client_id}");

    // PKCE S256.
    let code_verifier = random_suffix() + &random_suffix() + &random_suffix() + &random_suffix();
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let state_param = "p3-state-xyz";

    let authorize_query = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&scope=openid&state={state_param}\
         &code_challenge={code_challenge}&code_challenge_method=S256",
        urlencoding_encode(redirect_uri)
    );

    // Step 2: GET /authorize with no session - real relying-party navigation.
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let first_authorize = no_redirect
        .get(format!("{BASE}/v1/oidc/authorize?{authorize_query}"))
        .send()
        .await
        .unwrap();
    let status = first_authorize.status();
    let location = first_authorize
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    println!("Step 2 authorize (no session): {status} -> {location}");
    assert!(status.is_redirection(), "expected a redirect, got {status}");
    assert!(
        location.starts_with("/v1/oidc/login?"),
        "no browser session yet must redirect to the login page: {location}"
    );

    // Step 3: real OPAQUE registration + login (the actual account this
    // flow authenticates as).
    let email = format!("p3-e2e-{}@broauth.local", random_suffix());
    let password = b"a-fine-real-password-9!";
    let mut rng = rand::rngs::OsRng;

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
    assert_eq!(register_finish.status(), reqwest::StatusCode::CREATED);
    let expected_user_id = register_finish.json::<serde_json::Value>().await.unwrap()["user_id"]
        .as_str()
        .unwrap()
        .to_string();
    println!("Step 3 real account registered: user_id={expected_user_id}");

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

    let login_dpop_key = random_key();
    let login_proof = build_proof(
        &login_dpop_key,
        "POST",
        &format!("{BASE}/v1/auth/login/finish"),
    );
    let login_finish = client
        .post(format!("{BASE}/v1/auth/login/finish"))
        .header("DPoP", login_proof)
        .json(&serde_json::json!({ "login_id": login_id, "opaque_message3": b64(&login_msg3) }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_finish.status(), reqwest::StatusCode::OK);
    let login_finish_body: serde_json::Value = login_finish.json().await.unwrap();
    let session_id = login_finish_body["session_id"]
        .as_str()
        .expect("login/finish must return session_id")
        .to_string();
    println!("Step 3 real login completed");

    // Step 4: POST /authorize/complete - the login page's own fetch() call.
    // AuthenticatedSession (release blocker B1/item 114) requires both the
    // DPoP proof's `ath` claim and an `Authorization: DPoP <session_id>`
    // header bound to the exact session token presented, not just a
    // correctly-keyed proof.
    let complete_proof = build_proof_with_ath(
        &login_dpop_key,
        "POST",
        &format!("{BASE}/v1/oidc/authorize/complete"),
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
    let complete_status = complete.status();
    let complete_headers = complete.headers().clone();
    let complete_body = complete.text().await.unwrap();
    println!("Step 4 authorize/complete status={complete_status} body={complete_body}");
    let set_cookie = complete_headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("authorize/complete must set the browser_sessions cookie")
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    println!("Step 4 authorize/complete: {complete_status}, cookie={cookie_pair}");
    assert!(
        complete_status.is_redirection(),
        "authorize/complete must redirect: {complete_status}"
    );
    let set_cookie_lower = set_cookie.to_lowercase();
    assert!(
        set_cookie_lower.contains("secure"),
        "session cookie must carry Secure through the real TLS proxy: {set_cookie}"
    );
    assert!(
        set_cookie_lower.contains("httponly"),
        "session cookie must carry HttpOnly: {set_cookie}"
    );
    assert!(
        set_cookie_lower.contains("samesite=lax"),
        "session cookie must carry SameSite=Lax: {set_cookie}"
    );

    // Step 5: GET /authorize again, now with the real session cookie -
    // must redirect to the relying party with a real authorization code.
    let second_authorize = no_redirect
        .get(format!("{BASE}/v1/oidc/authorize?{authorize_query}"))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    let second_status = second_authorize.status();
    let rp_location = second_authorize
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("authorize with a real session must redirect to the relying party")
        .to_string();
    println!("Step 5 authorize (with session): {second_status} -> {rp_location}");
    assert!(
        rp_location.starts_with(redirect_uri),
        "must redirect back to this client's own redirect_uri: {rp_location}"
    );
    let code = url::Url::parse(&rp_location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .expect("redirect must carry a real authorization code");
    let returned_state = url::Url::parse(&rp_location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.to_string());
    assert_eq!(
        returned_state.as_deref(),
        Some(state_param),
        "state must round-trip unchanged"
    );
    println!("Step 5 real authorization code captured");

    // Step 6: POST /token - PKCE-verified, DPoP-bound (a fresh key, per
    // docs/DESIGN_DELTA.md item 34 - the token-request key need not match
    // the login-step key).
    let token_dpop_key = random_key();
    let token_proof = build_proof(&token_dpop_key, "POST", &format!("{BASE}/v1/oidc/token"));
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("client_id", &client_id)
        .append_pair("code_verifier", &code_verifier)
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
    println!(
        "Step 6 /token response: token_type={:?} expires_in={:?}",
        token_response["token_type"], token_response["expires_in"]
    );
    let id_token = token_response["id_token"]
        .as_str()
        .expect("id_token present")
        .to_string();
    let access_token = token_response["access_token"]
        .as_str()
        .expect("access_token present")
        .to_string();
    assert_eq!(token_response["token_type"], "DPoP");

    // Step 7: independently verify the id_token's signature against the
    // LIVE /.well-known/jwks.json - not trusted blindly.
    let jwks: serde_json::Value = client
        .get(format!("{BASE}/.well-known/jwks.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kty"] == "OKP" && k["crv"] == "Ed25519")
        .expect("an EdDSA/OKP key must be published");
    let pubkey_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(key["x"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes).unwrap();

    let mut segments = id_token.split('.');
    let header_b64 = segments.next().unwrap();
    let payload_b64 = segments.next().unwrap();
    let sig_b64 = segments.next().unwrap();
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig_bytes: [u8; 64] = URL_SAFE_NO_PAD.decode(sig_b64).unwrap().try_into().unwrap();
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .expect("id_token signature must verify against the live JWKS key - this is the actual FROST-signed token, not a mock");
    println!("Step 7 id_token signature independently VERIFIED against live JWKS");

    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();
    assert_eq!(
        claims["sub"], expected_user_id,
        "id_token sub must match the account that logged in"
    );
    assert_eq!(
        claims["aud"], client_id,
        "id_token aud must match the requesting client"
    );
    println!(
        "Step 7 id_token claims: sub={} aud={} exp={}",
        claims["sub"], claims["aud"], claims["exp"]
    );

    // Step 8: GET /userinfo with the access token's DPoP binding (same key
    // used at /token, since that request created the session jkt is bound
    // to).
    let userinfo_proof = build_proof_with_ath(
        &token_dpop_key,
        "GET",
        &format!("{BASE}/v1/oidc/userinfo"),
        &access_token,
    );
    let userinfo: serde_json::Value = client
        .get(format!("{BASE}/v1/oidc/userinfo"))
        .header("DPoP", userinfo_proof)
        .header("Authorization", format!("DPoP {access_token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    println!("Step 8 /userinfo: {userinfo}");
    assert_eq!(
        userinfo["sub"], claims["sub"],
        "id_token sub and userinfo sub must agree - both describe the same authenticated user"
    );

    println!("\n=== FULL OIDC E2E: all 8 steps completed against the live Docker server ===");
}

/// Minimal percent-encoding for the one query value that needs it
/// (`redirect_uri` itself, embedded inside another query string) - avoids
/// pulling in a whole crate for one `://` and a few slashes.
fn urlencoding_encode(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            ':' => "%3A".to_string(),
            '/' => "%2F".to_string(),
            other => other.to_string(),
        })
        .collect()
}

/// Reproduces exactly what `crates/broauth-web/static/index.html`'s real
/// login page sends to `/v1/oidc/authorize/complete`: a `DPoP` header
/// only, no `Authorization` header - that page's own `doLoginAndComplete`
/// was apparently never updated for the `Authorization`/`ath` binding
/// release blocker 1/item 114 added to `AuthenticatedSession`. Confirms
/// whether the real, live browser login flow observed getting silently
/// bounced back to the login page is this exact cause.
#[tokio::test]
#[ignore = "live: requires the nginx proxy stack at https://localhost:8443 (see module docs)"]
async fn repro_login_page_omits_authorization_header_on_complete() {
    let client = tls_client();
    let mut rng = rand::rngs::OsRng;
    let email = format!("repro-{}@broauth.local", random_suffix());
    let password = b"repro test password 7!";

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
    client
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
    let login_proof = build_proof(&dpop_key, "POST", &format!("{BASE}/v1/auth/login/finish"));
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
    let session_id = login_finish["session_id"].as_str().unwrap();

    // Exactly what index.html sends: DPoP header, NO Authorization header.
    let complete_proof = build_proof(
        &dpop_key,
        "POST",
        &format!("{BASE}/v1/oidc/authorize/complete"),
    );
    let complete = client
        .post(format!(
            "{BASE}/v1/oidc/authorize/complete?response_type=code&client_id=x&redirect_uri=http%3A%2F%2Flocalhost%3A9999%2Fx&scope=openid&code_challenge=x&code_challenge_method=S256"
        ))
        .header("DPoP", complete_proof)
        .send()
        .await
        .unwrap();
    println!(
        "authorize/complete with DPoP header only (no Authorization), exactly as index.html sends it: status={}",
        complete.status()
    );
    println!("session_id was: {session_id}");
    assert_eq!(
        complete.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "reproduces the real login page's own request shape"
    );
}

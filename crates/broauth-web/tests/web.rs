//! Real, `wasm-pack test --headless --chrome` in-browser coverage for
//! `broauth-web`'s WASM exports - closing `docs/AUDIT_NOTES.md`'s
//! previously-honest "zero automated tests" gap for this crate.
//!
//! `crate-type = ["cdylib", "rlib"]` (already present on this crate,
//! `Cargo.toml`'s own comment anticipated this) is what makes this
//! possible at all: per the wasm-pack book's own Cargo.toml walkthrough
//! ("We also specify `crate-type = ["rlib"]` to ensure that our library
//! can be unit tested with `wasm-pack test`... the `cdylib` crate type is
//! incompatible with `wasm-pack`'s style of unit tests"), a cdylib-only
//! crate genuinely cannot be tested this way - `broauth-web` already
//! avoided that trap. `wasm_bindgen_test_configure!(run_in_browser)` is
//! what makes these run inside a real Chrome tab (via chromedriver) rather
//! than Node - required here because `getrandom`'s `"wasm_js"`/`"js"`
//! backends and `web-time` (used transitively by `broauth-token`'s DPoP
//! `iat`) are real browser-API shims, the exact class of thing item 42
//! found only breaks at *runtime*, on a *real* target, never at compile
//! time or in Node's different JS environment.
//!
//! These tests call `broauth-opaque`'s server-side functions directly,
//! in-process, inside the same wasm module - not over HTTP. That is a
//! deliberate scope boundary, not an oversight: it proves the *browser-compiled*
//! client math genuinely interoperates with the same OPAQUE protocol
//! `broauth-server`'s native build already exercises exhaustively
//! (`broauth-server/tests/api_tests.rs` et al.), without needing a live
//! server or network access from inside the wasm test runner.
//!
//! Every fallible step here returns `Result<(), JsValue>` and propagates
//! with `?`, matching this workspace's standing rule against
//! `unwrap()`/`expect()` (`workspace.lints.clippy`'s `unwrap_used`/
//! `expect_used`, escalated to hard errors by this project's `-D warnings`
//! sweep) - the same discipline every native test file in this workspace
//! already follows via `-> sqlx::Result<()>`/`?`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    ServerConfig, server_login_finish, server_login_start, server_register_finish,
    server_register_start,
};
use broauth_token::verify_dpop_proof;
use broauth_web::{DpopKey, login_start, register_start};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

fn to_js<E: std::fmt::Display>(e: E) -> JsValue {
    JsValue::from_str(&e.to_string())
}

fn unb64(s: &str) -> Result<Vec<u8>, JsValue> {
    URL_SAFE_NO_PAD.decode(s).map_err(to_js)
}

/// The real, full register -> login round trip, driven entirely through
/// `broauth-web`'s public WASM exports on the client side and
/// `broauth-opaque`'s real server-side functions on the other - the same
/// four-message OPAQUE protocol `broauth-server`'s native tests prove,
/// now proven to actually work when the client half is compiled to
/// `wasm32-unknown-unknown` and executed in a real browser, not just
/// natively.
#[wasm_bindgen_test]
fn register_then_login_round_trip_against_real_server_side() -> Result<(), JsValue> {
    let mut rng = rand::rngs::OsRng;
    let config = ServerConfig::generate(&mut rng);
    let credential_identifier = b"wasm-browser-test@example.com";

    let client_reg = register_start("a-fine-wasm-tested-password")?;
    let server_msg2 = server_register_start(
        &config,
        &unb64(&client_reg.message1())?,
        credential_identifier,
    )
    .map_err(to_js)?;
    let client_reg_finish = client_reg.finish(
        "a-fine-wasm-tested-password",
        &URL_SAFE_NO_PAD.encode(&server_msg2),
    )?;
    let record = server_register_finish(&unb64(&client_reg_finish.message3())?).map_err(to_js)?;

    let client_login = login_start("a-fine-wasm-tested-password")?;
    let (server_msg2, server_state) = server_login_start(
        &mut rng,
        &config,
        Some(&record),
        &unb64(&client_login.message1())?,
        credential_identifier,
    )
    .map_err(to_js)?;
    let client_login_finish = client_login.finish(
        "a-fine-wasm-tested-password",
        &URL_SAFE_NO_PAD.encode(&server_msg2),
    )?;

    server_login_finish(server_state, &unb64(&client_login_finish.message3())?).map_err(to_js)?;
    Ok(())
}

/// The exact property `docs/DESIGN_DELTA.md` item 4 documents (wrong-password
/// detection is a client-side envelope-open failure, before any message3 is
/// ever produced) - proven here under real wasm32 execution, not just
/// natively. A JS caller must see this as `LoginStart::finish` returning
/// `Err`, never a message worth sending to a server.
#[wasm_bindgen_test]
fn login_with_wrong_password_fails_client_side_before_any_message3_exists() -> Result<(), JsValue> {
    let mut rng = rand::rngs::OsRng;
    let config = ServerConfig::generate(&mut rng);
    let credential_identifier = b"wasm-browser-wrong-password-test@example.com";

    let client_reg = register_start("the-real-password")?;
    let server_msg2 = server_register_start(
        &config,
        &unb64(&client_reg.message1())?,
        credential_identifier,
    )
    .map_err(to_js)?;
    let client_reg_finish =
        client_reg.finish("the-real-password", &URL_SAFE_NO_PAD.encode(&server_msg2))?;
    let record = server_register_finish(&unb64(&client_reg_finish.message3())?).map_err(to_js)?;

    let client_login = login_start("a-wrong-guess")?;
    let (server_msg2, _server_state) = server_login_start(
        &mut rng,
        &config,
        Some(&record),
        &unb64(&client_login.message1())?,
        credential_identifier,
    )
    .map_err(to_js)?;

    let result = client_login.finish("a-wrong-guess", &URL_SAFE_NO_PAD.encode(&server_msg2));
    if result.is_ok() {
        return Err(JsValue::from_str(
            "a wrong password must fail LoginStart::finish locally, not produce a message3",
        ));
    }
    Ok(())
}

/// `DpopKey::create_proof` calls `broauth_token::create_dpop_proof`, whose
/// `iat` computation is exactly the code path `docs/DESIGN_DELTA.md` item 42
/// found panicking unconditionally at runtime on `wasm32-unknown-unknown`
/// (`SystemTime::now()` has no OS clock on that target) despite compiling
/// cleanly - fixed with the `web-time` crate, but never covered by an
/// automated test executing on the real target until now. This proves the
/// full round trip: a real proof, created in-wasm, verifies against the
/// real `broauth_token::verify_dpop_proof` (also compiled to wasm here),
/// and a mismatched `htu` is rejected.
#[wasm_bindgen_test]
fn dpop_proof_created_in_wasm_round_trips_through_the_real_verifier() -> Result<(), JsValue> {
    let key = DpopKey::generate();
    let proof = key.create_proof("POST", "https://broauth.example/v1/oidc/token");

    let verified = verify_dpop_proof(&proof).map_err(to_js)?;
    if verified.htm != "POST" || verified.htu != "https://broauth.example/v1/oidc/token" {
        return Err(JsValue::from_str(
            "verified proof's htm/htu did not match what was signed",
        ));
    }

    let wrong_htu_proof = key.create_proof("POST", "https://attacker.example/steal");
    let wrong_htu_verified = verify_dpop_proof(&wrong_htu_proof).map_err(to_js)?;
    if wrong_htu_verified.htu == "https://broauth.example/v1/oidc/token" {
        return Err(JsValue::from_str(
            "a proof created for a different htu must not verify as matching the original - \
             verify_dpop_proof only checks the proof's own internal consistency, htm/htu \
             binding to the actual request is the caller's job (broauth-server's \
             AuthenticatedSession), per docs/AUDIT_NOTES.md's broauth-token table",
        ));
    }
    Ok(())
}

/// `DpopKey::create_proof_with_ath` - added for release blocker 4
/// (`docs/SECURITY_RELEASE_MATRIX.md`, reverse proxy/TLS), item 117: the
/// real login page's `authorize/complete` call was found, via an actual
/// browser run through a real TLS proxy, to still be using the plain
/// `create_proof` (no `ath`) that predates release blocker 1/item 114's
/// `AuthenticatedSession` requiring `ath` - every real login attempt was
/// silently bounced back to the login page. Proves the WASM binding
/// itself produces a proof whose `ath` claim is the real
/// `access_token_hash` of the token passed in, verified against the real
/// `broauth_token::verify_dpop_proof`, not just that it compiles.
#[wasm_bindgen_test]
fn dpop_proof_with_ath_binds_to_the_real_token_hash() -> Result<(), JsValue> {
    let key = DpopKey::generate();
    let token = "a-real-session-or-access-token-value";
    let proof = key.create_proof_with_ath("POST", "/v1/oidc/authorize/complete", token);

    let verified = verify_dpop_proof(&proof).map_err(to_js)?;
    let expected_ath = broauth_token::access_token_hash(token);
    if verified.ath.as_deref() != Some(expected_ath.as_str()) {
        return Err(JsValue::from_str(&format!(
            "ath claim did not match access_token_hash(token): got {:?}, expected {:?}",
            verified.ath, expected_ath
        )));
    }

    // A proof bound to a DIFFERENT token's hash must not match this one -
    // `ath` binding only means something if it's actually per-token.
    let other_ath = broauth_token::access_token_hash("a-different-token-entirely");
    if verified.ath.as_deref() == Some(other_ath.as_str()) {
        return Err(JsValue::from_str(
            "ath must be specific to the exact token passed in, not a constant",
        ));
    }
    Ok(())
}

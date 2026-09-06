//! Compiles to a `wasm32-unknown-unknown` `cdylib` (via `wasm-bindgen`),
//! exporting `broauth-opaque`'s real client-side OPAQUE math and
//! `broauth-token`'s real DPoP proof construction to the browser login
//! page, rather than a hand-rolled JS reimplementation of either, which
//! would risk silently diverging from what the server actually verifies.
//!
//! Two separate, differently-versioned `getrandom` wasm gates had to be
//! fixed to make this crate link at all - see docs/DESIGN_DELTA.md: `rand
//! 0.8` (used by `broauth-opaque`, via `rand_core 0.6`) pulls `getrandom
//! 0.2.x`, which needs its `"js"` feature; `rand 0.10` (used by
//! `broauth-token`, for DPoP `jti` generation) pulls `getrandom 0.4.x`,
//! which needs its own, differently-named `"wasm_js"` feature. Confirmed
//! empirically by actually attempting `cargo build --target
//! wasm32-unknown-unknown`, not assumed from either crate's own earlier,
//! isolated (library-only) wasm compile check.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    ClientLoginState, ClientRegistrationState, client_login_finish, client_login_start,
    client_register_finish, client_register_start,
};
use broauth_token::{create_dpop_proof, create_dpop_proof_with_ath};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use wasm_bindgen::prelude::*;

/// Without this, a Rust panic inside the wasm module surfaces to the
/// browser only as an opaque `RuntimeError: unreachable` with no message -
/// exactly what happened diagnosing a real bug found by an actual browser
/// run (docs/DESIGN_DELTA.md). `#[wasm_bindgen(start)]` runs this once,
/// automatically, right after the module initializes.
#[wasm_bindgen(start)]
fn set_panic_hook() {
    console_error_panic_hook::set_once();
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(s: &str) -> Result<Vec<u8>, JsError> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| JsError::new(&format!("invalid base64: {e}")))
}

fn random_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

/// A fresh Ed25519 keypair generated in-browser and held only in this wasm
/// module's own memory for the page's lifetime - never persisted, never
/// sent anywhere except as a public key embedded in a DPoP proof's `jwk`
/// header claim.
#[wasm_bindgen]
pub struct DpopKey(SigningKey);

#[wasm_bindgen]
impl DpopKey {
    #[wasm_bindgen(constructor)]
    pub fn generate() -> DpopKey {
        DpopKey(random_signing_key())
    }

    /// Loads an EXISTING key from a base64url 32-byte seed.
    ///
    /// Only the admin console needs this: an admin credential is bound to one
    /// specific `jkt`, so proofs must be signed by that exact key rather than
    /// a freshly generated one. The login page never calls it.
    ///
    /// This is an import, not an export. There is still no way to get a
    /// private key back out of this module, so the property that matters — a
    /// page cannot leak the key it is using — is unchanged.
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(seed_b64: &str) -> Result<DpopKey, JsError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(seed_b64.trim())
            .map_err(|e| JsError::new(&format!("seed is not base64url: {e}")))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| JsError::new("seed must be exactly 32 bytes"))?;
        Ok(DpopKey(SigningKey::from_bytes(&seed)))
    }

    /// Builds a real RFC 9449 DPoP proof via `broauth_token::create_dpop_proof`
    /// - the same construction the server's `verify_dpop_proof` checks
    /// against, not a separate reimplementation.
    pub fn create_proof(&self, htm: &str, htu: &str) -> String {
        create_dpop_proof(&self.0, htm, htu)
    }

    /// Same as `create_proof`, but binds the proof's `ath` claim to
    /// `token` (`base64url(SHA-256(token))`, via
    /// `broauth_token::create_dpop_proof_with_ath` - the one true way to
    /// compute it, shared with the server's own verification so neither
    /// side can drift). Required for every `AuthenticatedSession`-protected
    /// endpoint since release blocker 1/`docs/DESIGN_DELTA.md` item 114 -
    /// this method didn't exist when that fix shipped, which is why this
    /// login page's own `/v1/oidc/authorize/complete` call kept using the
    /// plain `create_proof` above and silently broke (live-discovered via
    /// a real browser run, `docs/DESIGN_DELTA.md` item 117).
    pub fn create_proof_with_ath(&self, htm: &str, htu: &str, token: &str) -> String {
        create_dpop_proof_with_ath(&self.0, htm, htu, token)
    }
}

/// A throwaway Ed25519 public key for `register/finish`'s required
/// `device_pk` field. Nothing in the OIDC login flow this page drives
/// needs the matching private key again afterward, so it is generated and
/// immediately discarded rather than persisted anywhere.
#[wasm_bindgen]
pub fn generate_device_public_key() -> String {
    b64(random_signing_key().verifying_key().as_bytes())
}

#[wasm_bindgen]
pub struct RegistrationStart {
    message1: String,
    state: ClientRegistrationState,
}

#[wasm_bindgen]
impl RegistrationStart {
    #[wasm_bindgen(getter)]
    pub fn message1(&self) -> String {
        self.message1.clone()
    }

    /// Consumes this handle - matching `broauth-opaque`'s own one-shot
    /// `ClientRegistration::finish(self, ...)`, not something the JS side
    /// can call twice.
    pub fn finish(self, password: &str, message2_b64: &str) -> Result<RegistrationFinish, JsError> {
        let message2 = unb64(message2_b64)?;
        let mut rng = rand::rngs::OsRng;
        let (message3, _export_key) =
            client_register_finish(&mut rng, self.state, password.as_bytes(), &message2)
                .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(RegistrationFinish {
            message3: b64(&message3),
        })
    }
}

#[wasm_bindgen]
pub struct RegistrationFinish {
    message3: String,
}

#[wasm_bindgen]
impl RegistrationFinish {
    #[wasm_bindgen(getter)]
    pub fn message3(&self) -> String {
        self.message3.clone()
    }
}

#[wasm_bindgen]
pub fn register_start(password: &str) -> Result<RegistrationStart, JsError> {
    let mut rng = rand::rngs::OsRng;
    let (message1, state) = client_register_start(&mut rng, password.as_bytes())
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(RegistrationStart {
        message1: b64(&message1),
        state,
    })
}

#[wasm_bindgen]
pub struct LoginStart {
    message1: String,
    state: ClientLoginState,
}

#[wasm_bindgen]
impl LoginStart {
    #[wasm_bindgen(getter)]
    pub fn message1(&self) -> String {
        self.message1.clone()
    }

    /// Consumes this handle - see `RegistrationStart::finish`. Note this
    /// can fail for a wrong password *without ever producing a message3*
    /// (`broauth-opaque`'s own envelope-open check) - the JS caller must
    /// treat an `Err` here as "login failed," not attempt to send anything
    /// to the server.
    pub fn finish(self, password: &str, message2_b64: &str) -> Result<LoginFinish, JsError> {
        let message2 = unb64(message2_b64)?;
        let mut rng = rand::rngs::OsRng;
        let (message3, _session_key, _export_key) =
            client_login_finish(&mut rng, self.state, password.as_bytes(), &message2)
                .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(LoginFinish {
            message3: b64(&message3),
        })
    }
}

#[wasm_bindgen]
pub struct LoginFinish {
    message3: String,
}

#[wasm_bindgen]
impl LoginFinish {
    #[wasm_bindgen(getter)]
    pub fn message3(&self) -> String {
        self.message3.clone()
    }
}

#[wasm_bindgen]
pub fn login_start(password: &str) -> Result<LoginStart, JsError> {
    let mut rng = rand::rngs::OsRng;
    let (message1, state) = client_login_start(&mut rng, password.as_bytes())
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(LoginStart {
        message1: b64(&message1),
        state,
    })
}

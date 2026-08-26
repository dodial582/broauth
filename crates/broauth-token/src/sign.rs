use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::key::HmacSecret;

type HmacSha256 = Hmac<Sha256>;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Signs a payload as a compact JWS using an Ed25519 key. This is what a client
/// uses to produce a DPoP proof (RFC 9449) - the counterpart to
/// `Verifier::verify` on the server side, sharing the same header shape so the
/// two sides can never disagree about what "the algorithm" means.
pub fn sign_ed25519(payload: &serde_json::Value, signing_key: &SigningKey) -> String {
    let header = serde_json::json!({"alg": "EdDSA", "typ": "dpop+jwt"});
    // Infallible: serializing an already-constructed serde_json::Value back to
    // bytes cannot fail (no non-string map keys, no NaN/Infinity floats are
    // representable in `Value` in the first place). Not a placeholder for a
    // real failure mode - there isn't one here.
    #[allow(clippy::expect_used)]
    let header_b64 = b64(&serde_json::to_vec(&header).expect("Value serialization is infallible"));
    #[allow(clippy::expect_used)]
    let payload_b64 = b64(&serde_json::to_vec(payload).expect("Value serialization is infallible"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = signing_key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64(&signature.to_bytes()))
}

/// Signs a payload with HMAC-SHA256. Used by test fixtures in this crate to
/// construct known-answer tokens; also usable directly wherever a shared-secret
/// (not asymmetric) DPoP/token deployment is genuinely intended.
pub fn sign_hmac_sha256(payload: &serde_json::Value, secret: &HmacSecret) -> String {
    let header = serde_json::json!({"alg": "HS256", "typ": "dpop+jwt"});
    #[allow(clippy::expect_used)] // see justification in sign_ed25519 above
    let header_b64 = b64(&serde_json::to_vec(&header).expect("Value serialization is infallible"));
    #[allow(clippy::expect_used)] // see justification in sign_ed25519 above
    let payload_b64 = b64(&serde_json::to_vec(payload).expect("Value serialization is infallible"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    // HMAC has no maximum key size for any hash function (RFC 2104 / the hmac
    // crate's own KeyInit contract) - new_from_slice cannot fail on key length.
    #[allow(clippy::expect_used)]
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(signing_input.as_bytes());
    let tag = mac.finalize().into_bytes();
    format!("{signing_input}.{}", b64(&tag))
}

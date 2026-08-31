//! Reproduces the documented attack classes from docs/THREAT_MODEL.md #5 and
//! docs/SECURITY_REVIEW_CHECKLIST.md's "authentication bypass scenarios" against
//! this crate's real verifier, asserting each is rejected. This is how "fixes
//! the classic JWT vulnerability classes" gets demonstrated concretely, not just
//! claimed.
//!
//! The workspace's `unwrap_used`/`expect_used` lints are a production-code
//! discipline (docs/SECURITY_REVIEW_CHECKLIST.md) - they don't apply to test
//! assertions, where panicking loudly on an unexpected error is the whole point.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, KeyInit, Mac};

use broauth_token::{
    BoundKey, HmacSecret, Verifier, VerifierRegistry, VerifyError, sign_ed25519, sign_hmac_sha256,
};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Builds a token from a raw header JSON string and payload, signing with the
/// given Ed25519 key — used only to construct adversarial headers that the
/// real `sign_ed25519` function (which always emits a correct, honest header)
/// would never produce.
fn craft_ed25519_token(header_json: &str, payload: &serde_json::Value, key: &SigningKey) -> String {
    let header_b64 = b64(header_json.as_bytes());
    let payload_b64 = b64(&serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64(&signature.to_bytes()))
}

fn craft_raw_token(header_json: &str, payload: &serde_json::Value, signature_b64: &str) -> String {
    let header_b64 = b64(header_json.as_bytes());
    let payload_b64 = b64(&serde_json::to_vec(payload).unwrap());
    format!("{header_b64}.{payload_b64}.{signature_b64}")
}

#[test]
fn accepts_valid_ed25519_token() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let verifying_key = signing_key.verifying_key();
    let verifier = Verifier::new(BoundKey::Ed25519 {
        public: verifying_key,
    });

    let payload = serde_json::json!({"htm": "POST", "htu": "https://example.test/token", "iat": 1, "jti": "abc"});
    let token = sign_ed25519(&payload, &signing_key);

    let verified = verifier.verify(&token).expect("valid token must verify");
    assert_eq!(verified, payload);
}

#[test]
fn accepts_valid_hmac_token() {
    let secret = HmacSecret::new(b"a shared secret of reasonable length".to_vec());
    let verifier = Verifier::new(BoundKey::HmacSha256 {
        secret: secret.clone(),
    });

    let payload = serde_json::json!({"sub": "user-1"});
    let token = sign_hmac_sha256(&payload, &secret);

    let verified = verifier.verify(&token).expect("valid token must verify");
    assert_eq!(verified, payload);
}

#[test]
fn rejects_alg_none_and_case_variants() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let verifier = Verifier::new(BoundKey::Ed25519 {
        public: signing_key.verifying_key(),
    });
    let payload = serde_json::json!({"sub": "attacker"});

    for alg_variant in ["none", "None", "nOnE", "NONE", "NoNe"] {
        let header = format!(r#"{{"alg":"{alg_variant}","typ":"JWT"}}"#);
        // Empty signature segment, exactly what an alg:none attack sends.
        let token = craft_raw_token(&header, &payload, "");
        let result = verifier.verify(&token);
        assert_eq!(
            result,
            Err(VerifyError::AlgorithmMismatch),
            "alg variant {alg_variant:?} must be rejected as an algorithm mismatch, not accepted"
        );
    }
}

#[test]
fn rejects_rs256_to_hs256_style_confusion() {
    // The Verifier is bound to an Ed25519 public key.
    let signing_key = SigningKey::generate(&mut rand::rng());
    let verifying_key = signing_key.verifying_key();
    let verifier = Verifier::new(BoundKey::Ed25519 {
        public: verifying_key,
    });

    // Attacker takes that SAME public key's raw bytes and uses them as an
    // HMAC-SHA256 secret to forge a token with a correctly-computed HMAC tag.
    let forged_payload = serde_json::json!({"sub": "admin", "role": "admin"});
    let header = r#"{"alg":"HS256","typ":"JWT"}"#;
    let header_b64 = b64(header.as_bytes());
    let payload_b64 = b64(&serde_json::to_vec(&forged_payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let mut mac = HmacSha256::new_from_slice(verifying_key.as_bytes()).unwrap();
    mac.update(signing_input.as_bytes());
    let forged_tag = mac.finalize().into_bytes();
    let forged_token = format!("{signing_input}.{}", b64(&forged_tag));

    // The Verifier is still bound to EdDSA — a correctly-computed HMAC tag
    // using the public key as the secret is irrelevant, because the header's
    // claimed algorithm ("HS256") never matches what this Verifier accepts.
    let result = verifier.verify(&forged_token);
    assert_eq!(result, Err(VerifyError::AlgorithmMismatch));
}

#[test]
fn rejects_jku_x5u_crit_headers() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let payload = serde_json::json!({"sub": "x"});

    for forbidden_field in [
        r#""jku":"https://attacker.test/keys.json""#,
        r#""x5u":"https://attacker.test/cert.pem""#,
        r#""crit":["exp"]"#,
    ] {
        let header = format!(r#"{{"alg":"EdDSA","typ":"JWT",{forbidden_field}}}"#);
        let token = craft_ed25519_token(&header, &payload, &signing_key);
        let verifier = Verifier::new(BoundKey::Ed25519 {
            public: signing_key.verifying_key(),
        });
        let result = verifier.verify(&token);
        assert!(
            matches!(result, Err(VerifyError::DisallowedHeaderField(_))),
            "header containing {forbidden_field} must be hard-rejected, got {result:?}"
        );
    }
}

#[test]
fn rejects_kid_not_in_registry_including_injection_style_values() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let mut registry = VerifierRegistry::new();
    registry.register(
        "legit-key-1",
        Verifier::new(BoundKey::Ed25519 {
            public: signing_key.verifying_key(),
        }),
    );

    let payload = serde_json::json!({"sub": "x"});
    for malicious_kid in [
        "../../etc/passwd",
        "'; DROP TABLE users; --",
        "legit-key-2",
        "",
    ] {
        let header = format!(r#"{{"alg":"EdDSA","typ":"JWT","kid":"{malicious_kid}"}}"#);
        let token = craft_ed25519_token(&header, &payload, &signing_key);
        let result = registry.verify(&token);
        assert_eq!(
            result,
            Err(VerifyError::KeyNotFound),
            "unregistered kid {malicious_kid:?} must be a plain KeyNotFound, never panic or special-cased"
        );
    }
}

#[test]
fn rejects_tampered_payload() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let verifier = Verifier::new(BoundKey::Ed25519 {
        public: signing_key.verifying_key(),
    });
    let payload = serde_json::json!({"role": "user"});
    let token = sign_ed25519(&payload, &signing_key);

    let mut parts: Vec<&str> = token.split('.').collect();
    let tampered_payload = b64(br#"{"role":"admin"}"#);
    parts[1] = &tampered_payload;
    let tampered_token = parts.join(".");

    assert_eq!(
        verifier.verify(&tampered_token),
        Err(VerifyError::SignatureInvalid)
    );
}

#[test]
fn rejects_malformed_tokens() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let verifier = Verifier::new(BoundKey::Ed25519 {
        public: signing_key.verifying_key(),
    });

    for malformed in [
        "",
        "onlyonesegment",
        "a.b",
        "a.b.c.d",
        "not-base64!!.also-not.andnot",
    ] {
        assert_eq!(
            verifier.verify(malformed),
            Err(VerifyError::Malformed),
            "input {malformed:?} must be rejected as malformed"
        );
    }
}

/// Internal adversarial audit, Track 3: the existing kid tests
/// (`rejects_kid_not_in_registry_including_injection_style_values`,
/// `rejects_tampered_payload`) cover "kid not registered at all" and
/// "same key, tampered payload" - neither covers the specific attack
/// Track 3 names: a `kid` that names a real, registered key, on a token
/// actually signed by a different key the attacker controls. Proven
/// directly: `VerifierRegistry::verify` resolves the signing key purely
/// from its own closed map by `kid` (confirmed by reading
/// `verifier.rs:71-77` before writing this test - there is no code path
/// by which a token's own bytes could supply or override which key gets
/// used), so this should fail signature verification against the
/// registered key, not silently succeed against the attacker's.
#[test]
fn rejects_a_valid_kid_signed_by_a_different_attacker_controlled_key() {
    let legit_key = SigningKey::generate(&mut rand::rng());
    let attacker_key = SigningKey::generate(&mut rand::rng());
    let mut registry = VerifierRegistry::new();
    registry.register(
        "legit-key-1",
        Verifier::new(BoundKey::Ed25519 {
            public: legit_key.verifying_key(),
        }),
    );

    let payload = serde_json::json!({"sub": "attacker", "role": "admin"});
    let header = r#"{"alg":"EdDSA","typ":"JWT","kid":"legit-key-1"}"#;
    // Signed by the attacker's own key, not the one "legit-key-1" is
    // actually registered to - the real key material for that kid was
    // never available to the attacker to sign with correctly.
    let forged_token = craft_ed25519_token(header, &payload, &attacker_key);

    assert_eq!(
        registry.verify(&forged_token),
        Err(VerifyError::SignatureInvalid),
        "a token claiming a real, registered kid but signed by a different key must fail \
         signature verification, never succeed against the wrong key"
    );
}

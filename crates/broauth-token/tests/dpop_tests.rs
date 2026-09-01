//! Attack-regression tests for the RFC 9449 self-verifying DPoP module
//! (src/dpop.rs), added when broauth-server needed a real DPoP middleware.
//! Same standard as tests/attack_regressions.rs: every claim proven against
//! the real verifier, not asserted.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use broauth_token::{VerifyError, create_dpop_proof, verify_dpop_proof};
use ed25519_dalek::SigningKey;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[test]
fn accepts_a_real_dpop_proof_and_returns_matching_claims_and_thumbprint() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let token = create_dpop_proof(&signing_key, "POST", "https://example.test/token");

    let verified = verify_dpop_proof(&token).unwrap();
    assert_eq!(verified.htm, "POST");
    assert_eq!(verified.htu, "https://example.test/token");
    assert!(!verified.jti.is_empty());
    assert!(!verified.jkt.is_empty());
}

#[test]
fn same_key_produces_the_same_jkt_across_different_proofs() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let token_a = create_dpop_proof(&signing_key, "GET", "https://example.test/a");
    let token_b = create_dpop_proof(&signing_key, "POST", "https://example.test/b");

    let jkt_a = verify_dpop_proof(&token_a).unwrap().jkt;
    let jkt_b = verify_dpop_proof(&token_b).unwrap().jkt;
    assert_eq!(
        jkt_a, jkt_b,
        "the same key must always produce the same thumbprint"
    );
}

#[test]
fn different_keys_produce_different_jkts() {
    let key_a = SigningKey::generate(&mut rand::rng());
    let key_b = SigningKey::generate(&mut rand::rng());
    let jkt_a = verify_dpop_proof(&create_dpop_proof(&key_a, "GET", "https://x.test"))
        .unwrap()
        .jkt;
    let jkt_b = verify_dpop_proof(&create_dpop_proof(&key_b, "GET", "https://x.test"))
        .unwrap()
        .jkt;
    assert_ne!(jkt_a, jkt_b);
}

#[test]
fn rejects_alg_confusion_even_with_a_correctly_embedded_jwk() {
    // Craft a header claiming a different alg while still embedding a real,
    // validly-signed key - proves the alg check runs independently of
    // whether the embedded jwk itself is well-formed.
    let signing_key = SigningKey::generate(&mut rand::rng());
    let verifying_key = signing_key.verifying_key();
    let x = b64(verifying_key.as_bytes());

    for bad_alg in ["none", "HS256", "eddsa", "EDDSA"] {
        let header = serde_json::json!({
            "alg": bad_alg, "typ": "dpop+jwt",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
        });
        let payload =
            serde_json::json!({"htm": "GET", "htu": "https://x.test", "iat": 1, "jti": "a"});
        let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
        let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = ed25519_dalek::Signer::sign(&signing_key, signing_input.as_bytes());
        let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

        assert_eq!(
            verify_dpop_proof(&token),
            Err(VerifyError::AlgorithmMismatch),
            "alg {bad_alg:?} must be rejected"
        );
    }
}

#[test]
fn rejects_non_okp_embedded_key_types() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let x = b64(signing_key.verifying_key().as_bytes());

    for (kty, crv) in [("RSA", "Ed25519"), ("OKP", "X25519"), ("EC", "P-256")] {
        let header = serde_json::json!({
            "alg": "EdDSA", "typ": "dpop+jwt",
            "jwk": {"kty": kty, "crv": crv, "x": x},
        });
        let payload =
            serde_json::json!({"htm": "GET", "htu": "https://x.test", "iat": 1, "jti": "a"});
        let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
        let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = ed25519_dalek::Signer::sign(&signing_key, signing_input.as_bytes());
        let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

        assert_eq!(
            verify_dpop_proof(&token),
            Err(VerifyError::AlgorithmMismatch),
            "kty/crv {kty}/{crv} must be rejected"
        );
    }
}

#[test]
fn rejects_a_forged_proof_signed_by_a_different_key_than_the_one_it_embeds() {
    let real_key = SigningKey::generate(&mut rand::rng());
    let attacker_key = SigningKey::generate(&mut rand::rng());
    // Header embeds the REAL key's public part, but the token is signed by
    // the attacker's key - the classic "claim someone else's identity"
    // forgery attempt DPoP's self-verification is supposed to prevent.
    let x = b64(real_key.verifying_key().as_bytes());
    let header = serde_json::json!({
        "alg": "EdDSA", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
    });
    let payload = serde_json::json!({"htm": "GET", "htu": "https://x.test", "iat": 1, "jti": "a"});
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = ed25519_dalek::Signer::sign(&attacker_key, signing_input.as_bytes());
    let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

    assert_eq!(
        verify_dpop_proof(&token),
        Err(VerifyError::SignatureInvalid)
    );
}

#[test]
fn rejects_jku_x5u_crit_in_dpop_header() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let x = b64(signing_key.verifying_key().as_bytes());

    for extra in [
        r#""jku":"https://attacker.test/keys.json""#,
        r#""x5u":"https://attacker.test/cert.pem""#,
        r#""crit":["exp"]"#,
    ] {
        let header_json = format!(
            r#"{{"alg":"EdDSA","typ":"dpop+jwt","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}},{extra}}}"#
        );
        let payload =
            serde_json::json!({"htm": "GET", "htu": "https://x.test", "iat": 1, "jti": "a"});
        let header_b64 = b64(header_json.as_bytes());
        let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = ed25519_dalek::Signer::sign(&signing_key, signing_input.as_bytes());
        let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

        assert!(
            matches!(
                verify_dpop_proof(&token),
                Err(VerifyError::DisallowedHeaderField(_))
            ),
            "header containing {extra} must be hard-rejected"
        );
    }
}

#[test]
fn rejects_missing_required_claims() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let x = b64(signing_key.verifying_key().as_bytes());
    let header = serde_json::json!({
        "alg": "EdDSA", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
    });
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());

    for payload in [
        serde_json::json!({"htu": "https://x.test", "iat": 1, "jti": "a"}), // missing htm
        serde_json::json!({"htm": "GET", "iat": 1, "jti": "a"}),            // missing htu
        serde_json::json!({"htm": "GET", "htu": "https://x.test", "jti": "a"}), // missing iat
        serde_json::json!({"htm": "GET", "htu": "https://x.test", "iat": 1}), // missing jti
    ] {
        let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = ed25519_dalek::Signer::sign(&signing_key, signing_input.as_bytes());
        let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

        assert_eq!(verify_dpop_proof(&token), Err(VerifyError::Malformed));
    }
}

/// Cross-checks the module's `jkt` output against a second, independent
/// computation path: a `BTreeMap` serialized through `serde_json` (which
/// sorts keys itself) rather than the hand-written `format!` literal
/// `dpop.rs` actually uses. Two differently-written implementations of the
/// same RFC 7638 canonicalization agreeing byte-for-byte is real evidence
/// against a transcription bug in either one - not a tautology, since a typo
/// in the hand-rolled format string would show up here as a mismatch.
#[test]
fn jkt_matches_an_independently_encoded_canonical_jwk() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let x = b64(signing_key.verifying_key().as_bytes());

    let mut independent: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    independent.insert("crv", "Ed25519");
    independent.insert("kty", "OKP");
    independent.insert("x", &x);
    let independent_canonical = serde_json::to_string(&independent).unwrap();
    let independent_jkt = {
        use sha2::{Digest, Sha256};
        b64(&Sha256::digest(independent_canonical.as_bytes()))
    };

    let token = create_dpop_proof(&signing_key, "GET", "https://x.test");
    let verified = verify_dpop_proof(&token).unwrap();

    assert_eq!(verified.jkt, independent_jkt);
}

/// Real interop finding (`docs/PROTOCOL_CONFORMANCE.md`), Phase 11's fix.
/// RFC 9864 (Oct 2025) formally deprecates the "polymorphic" `alg: "EdDSA"`
/// identifier in favor of the "fully-specified" `alg: "Ed25519"` - and a
/// real, current, mainstream OIDC client library (`openid-client`/
/// `oauth4webapi`) emits exactly that for an Ed25519 DPoP key by default.
/// Before this fix, `verify_dpop_proof` accepted only the now-deprecated
/// string, so no default configuration of that library could authenticate
/// against broauth at all. This widens acceptance - `"Ed25519"` alongside
/// the existing `"EdDSA"` - it does not narrow anything: every proof that
/// verified before this fix still verifies identically after it.
#[test]
fn accepts_the_current_rfc9864_ed25519_alg_identifier_alongside_the_deprecated_eddsa_one() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let verifying_key = signing_key.verifying_key();
    let x = b64(verifying_key.as_bytes());

    for alg in ["EdDSA", "Ed25519"] {
        let header = serde_json::json!({
            "alg": alg, "typ": "dpop+jwt",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
        });
        let payload = serde_json::json!({
            "htm": "GET", "htu": "https://x.test", "iat": 1, "jti": format!("jti-{alg}"),
        });
        let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
        let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = ed25519_dalek::Signer::sign(&signing_key, signing_input.as_bytes());
        let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

        let verified = verify_dpop_proof(&token);
        assert!(
            verified.is_ok(),
            "alg {alg:?} must be accepted, got {verified:?}"
        );
    }
}

/// The widening above must stay exact - `"ed25519"` (lowercase),
/// `"ED25519"`, and `"Ed448"` (a real, different, currently-registered
/// fully-specified EdDSA identifier per the same RFC 9864 - not what this
/// key actually is) must all still be rejected. Prevents the fix from
/// accidentally becoming a case-insensitive or prefix-matching check.
#[test]
fn ed25519_alg_widening_is_exact_not_case_insensitive_or_a_substring_match() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let x = b64(signing_key.verifying_key().as_bytes());

    for bad_alg in ["ed25519", "ED25519", "Ed448"] {
        let header = serde_json::json!({
            "alg": bad_alg, "typ": "dpop+jwt",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
        });
        let payload =
            serde_json::json!({"htm": "GET", "htu": "https://x.test", "iat": 1, "jti": "a"});
        let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
        let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = ed25519_dalek::Signer::sign(&signing_key, signing_input.as_bytes());
        let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

        assert_eq!(
            verify_dpop_proof(&token),
            Err(VerifyError::AlgorithmMismatch),
            "alg {bad_alg:?} must still be rejected"
        );
    }
}

/// Real-client-shape ES256 proofs, added alongside `broauth-server`'s own
/// developer-integration finding: mainstream OIDC/DPoP client libraries
/// (`openid-client` and others) default to ES256, not Ed25519, with no
/// documented way to force the latter - a coordinator that only ever
/// accepted Ed25519 could not interoperate with an unmodified relying-party
/// library at all. Builds a real P-256 keypair and a real ECDSA signature
/// via the same `p256` crate `verify_dpop_proof` itself uses to verify -
/// not a hand-rolled reimplementation that could silently agree with
/// itself while disagreeing with every other real ES256 producer.
fn make_es256_proof(signing_key: &p256::ecdsa::SigningKey, htm: &str, htu: &str) -> String {
    use p256::ecdsa::signature::Signer;
    let verifying_key = signing_key.verifying_key();
    let encoded_point = verifying_key.to_encoded_point(false);
    let x = b64(encoded_point.x().unwrap());
    let y = b64(encoded_point.y().unwrap());

    let header = serde_json::json!({
        "alg": "ES256", "typ": "dpop+jwt",
        "jwk": {"kty": "EC", "crv": "P-256", "x": x, "y": y},
    });
    let payload =
        serde_json::json!({"htm": htm, "htu": htu, "iat": 1_900_000_000u64, "jti": "es256-test"});
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64(&signature.to_bytes()))
}

#[test]
fn accepts_a_real_es256_proof_from_a_genuine_p256_keypair() {
    let signing_key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    let token = make_es256_proof(&signing_key, "POST", "/v1/oidc/token");

    let verified = verify_dpop_proof(&token).unwrap();
    assert_eq!(verified.htm, "POST");
    assert_eq!(verified.htu, "/v1/oidc/token");
    assert!(!verified.jkt.is_empty());
}

#[test]
fn es256_and_ed25519_keys_never_collide_on_jkt() {
    let ed_key = SigningKey::generate(&mut rand::rng());
    let ed_token = create_dpop_proof(&ed_key, "GET", "/x");
    let ed_jkt = verify_dpop_proof(&ed_token).unwrap().jkt;

    let ec_key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    let ec_token = make_es256_proof(&ec_key, "GET", "/x");
    let ec_jkt = verify_dpop_proof(&ec_token).unwrap().jkt;

    assert_ne!(ed_jkt, ec_jkt);
}

#[test]
fn es256_jkt_is_stable_across_different_proofs_from_the_same_key() {
    let signing_key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    let token_a = make_es256_proof(&signing_key, "GET", "/a");
    let token_b = make_es256_proof(&signing_key, "POST", "/b");

    let jkt_a = verify_dpop_proof(&token_a).unwrap().jkt;
    let jkt_b = verify_dpop_proof(&token_b).unwrap().jkt;
    assert_eq!(jkt_a, jkt_b);
}

#[test]
fn rejects_an_es256_proof_tampered_after_signing() {
    let signing_key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    let token = make_es256_proof(&signing_key, "GET", "/x");
    let mut parts: Vec<&str> = token.split('.').collect();
    // Corrupt one byte of the payload - re-encoding a slightly different
    // htm claim than what was actually signed.
    let tampered_payload = b64(br#"{"htm":"POST","htu":"/x","iat":1900000000,"jti":"es256-test"}"#);
    parts[1] = &tampered_payload;
    let tampered = parts.join(".");

    assert_eq!(
        verify_dpop_proof(&tampered),
        Err(VerifyError::SignatureInvalid)
    );
}

#[test]
fn rejects_es256_alg_with_a_mismatched_key_type() {
    // alg says ES256 but the embedded key is OKP/Ed25519 - the exact
    // inverse of `rejects_non_okp_embedded_key_types` above, closing the
    // same alg-confusion class from the other direction now that ES256 is
    // a legitimate alg at all.
    let signing_key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    use p256::ecdsa::signature::Signer;
    let verifying_key = signing_key.verifying_key();
    let encoded_point = verifying_key.to_encoded_point(false);
    let x = b64(encoded_point.x().unwrap());

    let header = serde_json::json!({
        "alg": "ES256", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
    });
    let payload = serde_json::json!({"htm": "GET", "htu": "https://x.test", "iat": 1, "jti": "a"});
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

    assert_eq!(
        verify_dpop_proof(&token),
        Err(VerifyError::AlgorithmMismatch)
    );
}

#[test]
fn rejects_ec_key_missing_the_required_y_member() {
    let signing_key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    let verifying_key = signing_key.verifying_key();
    let encoded_point = verifying_key.to_encoded_point(false);
    let x = b64(encoded_point.x().unwrap());

    let header = serde_json::json!({
        "alg": "ES256", "typ": "dpop+jwt",
        "jwk": {"kty": "EC", "crv": "P-256", "x": x},
    });
    let payload = serde_json::json!({"htm": "GET", "htu": "https://x.test", "iat": 1, "jti": "a"});
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    use p256::ecdsa::signature::Signer;
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    let token = format!("{signing_input}.{}", b64(&signature.to_bytes()));

    assert_eq!(verify_dpop_proof(&token), Err(VerifyError::Malformed));
}

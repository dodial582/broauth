//! Attack-regression tests for the RFC 9449 self-verifying DPoP module
//! (src/dpop.rs), added when broauth-server needed a real DPoP middleware.
//! Same standard as tests/attack_regressions.rs: every claim proven against
//! the real verifier, not asserted.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use broauth_token::{
    VerifyError, access_token_hash, create_dpop_proof, create_dpop_proof_with_ath,
    verify_dpop_proof,
};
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

// ---------------------------------------------------------------------------
// THE BOUNDARY OF THIS CRATE, pinned.
//
// `examples/protected-api/README.md` documents a third integration path: a
// Rust resource server depending on `broauth-token` directly. Unlike the Node
// and Python verifiers, that path is assembled by the reader, and what they
// must assemble depends entirely on where this crate stops.
//
// So the README's "what this does NOT give you" list is not prose to be kept
// in sync by hand - these tests make it a fact that fails the build if it
// drifts. Every assertion below is a thing a Rust adopter MUST implement
// themselves, demonstrated by this crate accepting a proof that violates it.
mod crate_boundary {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    /// Re-signs a proof after rewriting one payload claim, so the signature
    /// stays valid and only the claim under test differs.
    fn proof_with_claim(k: &SigningKey, name: &str, value: serde_json::Value) -> String {
        let base = create_dpop_proof(k, "GET", "/resource");
        let mut parts = base.split('.');
        let header_b64 = parts.next().unwrap().to_string();
        let payload_b64 = parts.next().unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .unwrap();
        let mut claims: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        claims[name] = value;
        let new_payload = b64(serde_json::to_string(&claims).unwrap().as_bytes());
        let signing_input = format!("{header_b64}.{new_payload}");
        let sig = ed25519_dalek::Signer::sign(k, signing_input.as_bytes());
        format!("{signing_input}.{}", b64(&sig.to_bytes()))
    }

    #[test]
    fn does_not_check_iat_freshness_the_caller_must() {
        let k = key();
        let ancient = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 86_400; // a day old
        let proof = proof_with_claim(&k, "iat", serde_json::json!(ancient));
        let verified = verify_dpop_proof(&proof)
            .expect("a day-old proof still verifies - freshness is the caller's job");
        assert_eq!(verified.iat, ancient);
    }

    #[test]
    fn does_not_check_htm_or_htu_against_the_request_the_caller_must() {
        let k = key();
        // The crate returns whatever the proof claims. Nothing here knows what
        // request is being served, so nothing here can compare them.
        let proof = create_dpop_proof(&k, "DELETE", "https://not-your-server.example/admin");
        let verified = verify_dpop_proof(&proof).expect("verifies regardless of the real request");
        assert_eq!(verified.htm, "DELETE");
        assert_eq!(verified.htu, "https://not-your-server.example/admin");
    }

    #[test]
    fn does_not_check_ath_against_the_presented_token_the_caller_must() {
        let k = key();
        let proof = create_dpop_proof_with_ath(&k, "GET", "/resource", "some-other-token");
        let verified = verify_dpop_proof(&proof).expect("verifies with an ath for another token");
        assert_eq!(
            verified.ath.as_deref(),
            Some(access_token_hash("some-other-token").as_str()),
        );
        assert_ne!(
            verified.ath.as_deref(),
            Some(access_token_hash("the-token-actually-presented").as_str()),
            "the caller must compare ath against the token it was actually given",
        );
    }

    #[test]
    fn does_not_detect_replay_the_caller_must_store_jti() {
        let k = key();
        let proof = create_dpop_proof(&k, "GET", "/resource");
        let first = verify_dpop_proof(&proof).unwrap();
        let second = verify_dpop_proof(&proof).expect("the same proof verifies twice");
        assert_eq!(
            first.jti, second.jti,
            "replay is the caller's storage problem"
        );
    }

    #[test]
    fn does_not_know_which_key_the_token_is_bound_to_the_caller_must_introspect() {
        // This is RFC 9449 §7.1's actual requirement and the whole reason the
        // introspection endpoint exists. The crate hands back a thumbprint of
        // the key that SIGNED the proof; whether the TOKEN is bound to that
        // key is a fact only the issuer holds.
        let attacker = SigningKey::from_bytes(&[9u8; 32]);
        let proof = create_dpop_proof(&attacker, "GET", "/resource");
        let verified = verify_dpop_proof(&proof)
            .expect("a well-formed proof from any key verifies - binding is not checked here");
        assert_eq!(verified.jkt.len(), 43, "a thumbprint, not an authorization");
    }

    /// `x5c` used to be the one place the three implementations disagreed:
    /// Node and Python rejected it, this crate ignored it. Not exploitable -
    /// `x5c` was never read and the key always comes from `jwk` - but three
    /// implementations disagreeing about what a valid proof looks like is
    /// drift, and drift is what the shared corpus (`dpop_contract_tests.rs`)
    /// exists to catch.
    ///
    /// Harmonised: all three now reject it. The previous version of this test
    /// pinned the divergence and turned red the moment it closed, which is
    /// what a pinned divergence is for.
    #[test]
    fn x5c_is_rejected_here_as_it_is_by_the_node_and_python_verifiers() {
        let proof = reheadered(&key(), |h| {
            h["x5c"] = serde_json::json!(["not-a-real-certificate"]);
        });
        assert!(
            matches!(
                verify_dpop_proof(&proof),
                Err(VerifyError::DisallowedHeaderField("x5c")),
            ),
            "x5c must be refused, as it is by the other two verifiers",
        );
    }

    /// RFC 9449 §4.3 item 7 is a normative MUST that this crate did not
    /// enforce while both other verifiers did - found by deriving the contract
    /// from the RFC rather than from any implementation.
    #[test]
    fn a_jwk_carrying_private_key_material_is_refused() {
        let proof = reheadered(&key(), |h| {
            h["jwk"]["d"] = serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        });
        assert!(
            matches!(
                verify_dpop_proof(&proof),
                Err(VerifyError::DisallowedHeaderField("jwk.d")),
            ),
            "a proof carrying the client's own private key must be refused - that is how a \
             client finds out it has leaked one",
        );
    }

    /// Rewrites the header of a freshly minted proof and re-signs it, so only
    /// the header field under test differs from a valid proof.
    fn reheadered(k: &SigningKey, edit: impl FnOnce(&mut serde_json::Value)) -> String {
        let base = create_dpop_proof(k, "GET", "/resource");
        let mut parts = base.split('.');
        let header_b64 = parts.next().unwrap();
        let payload_b64 = parts.next().unwrap().to_string();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header_b64)
            .unwrap();
        let mut header: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        edit(&mut header);
        let new_header = b64(serde_json::to_string(&header).unwrap().as_bytes());
        let signing_input = format!("{new_header}.{payload_b64}");
        let sig = ed25519_dalek::Signer::sign(k, signing_input.as_bytes());
        format!("{signing_input}.{}", b64(&sig.to_bytes()))
    }
}

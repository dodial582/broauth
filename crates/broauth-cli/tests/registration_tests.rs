//! Problem 2 (FROST ceremony sequencing) correctness tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use broauth_cli::complete_registration;
use broauth_opaque::{
    OpaqueRecord, ServerConfig, client_register_finish, client_register_start,
    server_register_finish, server_register_start,
};
use frost_ed25519::VerifyingKey;
use rand::rngs::OsRng;

const CREDENTIAL_ID: &[u8] = b"user-1";

fn real_opaque_record() -> OpaqueRecord {
    let config = ServerConfig::generate(&mut OsRng);
    let password = b"correct-horse-battery-staple";
    let mut rng = OsRng;
    let (request, client_state) = client_register_start(&mut rng, password).unwrap();
    let response = server_register_start(&config, &request, CREDENTIAL_ID).unwrap();
    let (upload, _export_key) =
        client_register_finish(&mut rng, client_state, password, &response).unwrap();
    server_register_finish(&upload).unwrap()
}

#[test]
fn complete_registration_produces_a_credential_verifiable_against_its_own_group_key() {
    let opaque_record = real_opaque_record();
    let device_pk = [9u8; 32];
    let mut claims = HashMap::new();
    claims.insert("role".to_string(), serde_json::json!("user"));
    claims.insert("email".to_string(), serde_json::json!("demo@example.test"));

    let (stored_state, credential) =
        complete_registration(opaque_record, device_pk, claims).unwrap();

    assert_eq!(stored_state.device_pk, device_pk);
    assert_eq!(credential.device_pk, device_pk);
    assert_eq!(credential.claims.get("role").unwrap(), "user");
    assert!(credential.expires_at > credential.issued_at);

    // Reconstruct exactly the bytes complete_registration signed, and verify
    // against the group public key it produced - proving the FROST ceremony
    // actually ran and actually produced a valid signature, not just that the
    // function returned without erroring.
    #[derive(serde::Serialize)]
    struct SignedFields<'a> {
        device_pk: [u8; 32],
        suite_id: &'a str,
        claims: &'a std::collections::BTreeMap<String, serde_json::Value>,
        issuer_key_version: u32,
        issued_at: u64,
        expires_at: u64,
    }
    let message = serde_json::to_vec(&SignedFields {
        device_pk: credential.device_pk,
        suite_id: &credential.suite_id,
        claims: &credential.claims,
        issuer_key_version: credential.issuer_key_version,
        issued_at: credential.issued_at,
        expires_at: credential.expires_at,
    })
    .unwrap();

    let jwk: serde_json::Value = serde_json::from_str(&stored_state.group_public_key_jwk).unwrap();
    let x = jwk["x"].as_str().unwrap();
    let public_bytes =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, x).unwrap();
    let verifying_key = VerifyingKey::deserialize(&public_bytes).unwrap();
    let signature = frost_ed25519::Signature::deserialize(&credential.issuer_signature).unwrap();

    assert!(
        verifying_key.verify(&message, &signature).is_ok(),
        "the credential's issuer_signature must verify against the group public key \
         complete_registration produced"
    );
}

#[test]
fn complete_registration_signature_does_not_verify_against_a_tampered_credential() {
    let opaque_record = real_opaque_record();
    let (stored_state, credential) =
        complete_registration(opaque_record, [1u8; 32], HashMap::new()).unwrap();

    let jwk: serde_json::Value = serde_json::from_str(&stored_state.group_public_key_jwk).unwrap();
    let x = jwk["x"].as_str().unwrap();
    let public_bytes =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, x).unwrap();
    let verifying_key = VerifyingKey::deserialize(&public_bytes).unwrap();
    let signature = frost_ed25519::Signature::deserialize(&credential.issuer_signature).unwrap();

    let tampered_message = b"a completely different message".to_vec();
    assert!(verifying_key.verify(&tampered_message, &signature).is_err());
}

//! Problem 1 (KDF bridge) correctness tests. Uses a real OPAQUE registration
//! flow to obtain a genuine `ExportKey` rather than fabricating one -
//! `ExportKey`'s constructor is intentionally `pub(crate)`-only in
//! broauth-opaque, so there is no shortcut here even if there were a
//! temptation to take one.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use broauth_cli::derive_device_keypair;
use broauth_opaque::{
    ExportKey, ServerConfig, client_register_finish, client_register_start, server_register_start,
};
use rand::rngs::OsRng;

const CREDENTIAL_ID: &[u8] = b"user-1";

fn real_export_key() -> ExportKey {
    let config = ServerConfig::generate(&mut OsRng);
    let password = b"correct-horse-battery-staple";
    let mut rng = OsRng;
    let (request, client_state) = client_register_start(&mut rng, password).unwrap();
    let response = server_register_start(&config, &request, CREDENTIAL_ID).unwrap();
    let (_upload, export_key) =
        client_register_finish(&mut rng, client_state, password, &response).unwrap();
    export_key
}

#[test]
fn different_device_seeds_produce_different_keypairs_from_the_same_export_key() {
    let export_key = real_export_key();
    let seed_a = [1u8; 32];
    let seed_b = [2u8; 32];

    let keypair_a = derive_device_keypair(&export_key, &seed_a).unwrap();
    let keypair_b = derive_device_keypair(&export_key, &seed_b).unwrap();

    assert_ne!(
        keypair_a.verifying_key().to_bytes(),
        keypair_b.verifying_key().to_bytes(),
        "different device_seeds must produce different keypairs from the same export_key \
         (this is the design flaw fix from docs/DESIGN_DELTA.md)"
    );
}

#[test]
fn same_device_seed_and_export_key_derive_deterministically() {
    let export_key = real_export_key();
    let seed = [7u8; 32];

    let keypair_1 = derive_device_keypair(&export_key, &seed).unwrap();
    let keypair_2 = derive_device_keypair(&export_key, &seed).unwrap();

    assert_eq!(
        keypair_1.verifying_key().to_bytes(),
        keypair_2.verifying_key().to_bytes(),
        "the same (export_key, device_seed) pair must derive the same keypair every time"
    );
}

#[test]
fn derived_keypair_round_trips_through_the_token_verifier() {
    // Confirms the output bytes actually satisfy broauth-token's Ed25519
    // expectations, not just that they exist.
    let export_key = real_export_key();
    let seed = [42u8; 32];
    let keypair = derive_device_keypair(&export_key, &seed).unwrap();

    let payload = serde_json::json!({"htm": "POST", "htu": "https://example.test/token"});
    let token = broauth_token::sign_ed25519(&payload, keypair.signing_key());

    let verifier = broauth_token::Verifier::new(broauth_token::BoundKey::Ed25519 {
        public: keypair.verifying_key(),
    });
    let verified = verifier.verify(&token).unwrap();
    assert_eq!(verified, payload);
}

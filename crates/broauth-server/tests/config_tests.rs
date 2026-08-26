//! Verifies `config::load`'s real behavior now that the coordinator holds
//! no FROST key material of its own (`docs/AUDIT_NOTES.md`'s closed
//! architectural gap): it must (1) refuse to start when `signers.json`/
//! `issuer-frost.json` are missing rather than silently generating keys
//! locally, and (2) reload the exact same issuer state (OPAQUE config,
//! FROST group public key, signer list) on a second call, since a real
//! coordinator restarts many times against the same on-disk config.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use broauth_server::config::load;

mod common;

#[test]
fn refuses_to_start_without_operator_provisioned_signer_files() {
    let dir = std::env::temp_dir().join(format!(
        "broauth-config-test-missing-{}",
        uuid::Uuid::new_v4()
    ));
    let identity = age::x25519::Identity::generate();

    let result = load(&dir, &identity);
    assert!(
        result.is_err(),
        "must not silently generate FROST keys locally when signers.json/issuer-frost.json are absent"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn reloads_identical_issuer_state_from_real_operator_provisioned_files() {
    let dir = std::env::temp_dir().join(format!(
        "broauth-config-test-reload-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // Real, separate signer processes + a real DKG ceremony, exactly what
    // the `dkg-setup` operator binary does - this test then writes their
    // output to disk itself (signers.json / issuer-frost.json), since
    // `common::spawn_test_issuer` builds an in-memory `IssuerConfig`
    // directly rather than round-tripping it through files.
    let (issuer, _http_client, _signers) = common::spawn_test_issuer().await;

    let signers_file = broauth_server::frost_config::SignersFile {
        min_signers: issuer.min_signers,
        signers: issuer.signers.clone(),
    };
    std::fs::write(
        dir.join("signers.json"),
        serde_json::to_vec(&signers_file).unwrap(),
    )
    .unwrap();

    let issuer_frost_file = broauth_server::frost_config::IssuerFrostFile {
        public_key_package: broauth_server::dkg_setup::encode_public_key_package(
            &issuer.frost_public_key_package,
        )
        .unwrap(),
        issuer_key_version: issuer.issuer_key_version,
    };
    std::fs::write(
        dir.join("issuer-frost.json"),
        serde_json::to_vec(&issuer_frost_file).unwrap(),
    )
    .unwrap();

    let identity = age::x25519::Identity::generate();
    let first = load(&dir, &identity).unwrap();
    let second = load(&dir, &identity).unwrap();

    assert_eq!(
        first.opaque_server_config.serialize(),
        second.opaque_server_config.serialize(),
        "the OPAQUE config generated on first load must be reused, not regenerated, on reload"
    );
    assert_eq!(
        first
            .frost_public_key_package
            .verifying_key()
            .serialize()
            .unwrap(),
        second
            .frost_public_key_package
            .verifying_key()
            .serialize()
            .unwrap(),
        "reloading must produce the same FROST group key, or previously-issued credentials would stop verifying"
    );
    assert_eq!(first.issuer_key_version, second.issuer_key_version);
    assert_eq!(first.min_signers, second.min_signers);
    assert_eq!(first.signers.len(), second.signers.len());

    std::fs::remove_dir_all(&dir).ok();
}

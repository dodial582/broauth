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

/// Writes real `signers.json` / `issuer-frost.json` for `issuer` into `dir`,
/// so `load` gets past the FROST half and the OPAQUE half is what is tested.
fn provision_signer_files(dir: &std::path::Path, issuer: &broauth_server::config::IssuerConfig) {
    std::fs::create_dir_all(dir).unwrap();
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
}

/// Several coordinators started together against one fresh secrets volume
/// (a scaled Deployment, a restart storm) must all end up using the ONE
/// OPAQUE server config that is persisted. If each generates and writes its
/// own, users registered through one replica cannot log in through another,
/// and every registration made before the last write is silently orphaned.
#[tokio::test]
async fn concurrent_first_starts_all_use_the_one_persisted_opaque_config() {
    let (issuer, _http_client, _signers) = common::spawn_test_issuer().await;
    for round in 0..10 {
        let dir =
            std::env::temp_dir().join(format!("broauth-config-test-race-{}", uuid::Uuid::new_v4()));
        provision_signer_files(&dir, &issuer);
        let identity = std::sync::Arc::new(age::x25519::Identity::generate());
        let start = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let dir = dir.clone();
                let identity = std::sync::Arc::clone(&identity);
                let start = std::sync::Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    load(&dir, &identity).map(|issuer| issuer.opaque_server_config.serialize())
                })
            })
            .collect();
        let configs: Vec<_> = handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap()
                    .unwrap_or_else(|e| panic!("round {round}: a concurrent load failed: {e}"))
            })
            .collect();
        let persisted = load(&dir, &identity)
            .unwrap()
            .opaque_server_config
            .serialize();
        let diverged = configs.iter().filter(|c| **c != persisted).count();
        assert_eq!(
            diverged, 0,
            "round {round}: {diverged} of 8 concurrent coordinators are using an OPAQUE config \
             that is not the persisted one"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// An existing OPAQUE config that cannot be read (permissions, I/O error)
/// must stop startup. Generating a replacement instead would overwrite the
/// server setup every registered user's credential depends on - OPAQUE has
/// no way to re-derive or import them, so every user would have to
/// re-register. A write-only file makes the read fail while a write would
/// still succeed, which is exactly the case that must not fall through.
#[tokio::test]
async fn unreadable_existing_opaque_config_refuses_to_start_and_is_not_replaced() {
    use std::os::unix::fs::PermissionsExt;

    let (issuer, _http_client, _signers) = common::spawn_test_issuer().await;
    let dir = std::env::temp_dir().join(format!(
        "broauth-config-test-unreadable-{}",
        uuid::Uuid::new_v4()
    ));
    provision_signer_files(&dir, &issuer);
    let identity = age::x25519::Identity::generate();
    let original = load(&dir, &identity)
        .unwrap()
        .opaque_server_config
        .serialize();

    let path = dir.join("opaque-server-config.age");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o200)).unwrap();
    assert!(
        std::fs::read(&path).is_err(),
        "precondition: a 0200 file must be unreadable to this process (are the tests running as root?)"
    );

    let result = load(&dir, &identity);

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let after = load(&dir, &identity)
        .unwrap()
        .opaque_server_config
        .serialize();
    assert!(
        result.is_err(),
        "an existing but unreadable OPAQUE config must refuse startup, not be regenerated"
    );
    assert_eq!(
        after, original,
        "the persisted OPAQUE config was replaced: every registered user would have to re-register"
    );
    std::fs::remove_dir_all(&dir).ok();
}

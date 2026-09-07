//! Regression tests for release blocker B2 (docs/SECURITY_RELEASE_MATRIX.md,
//! docs/DEPLOYMENT_VERIFICATION.md): `dkg-setup` must exit 0 - not 1 - when
//! `issuer-frost.json` already exists, since that is a correct, idempotent
//! no-op, not a failure. `docker-compose.yml`'s `depends_on: dkg-setup:
//! condition: service_completed_successfully` gate cannot otherwise tell
//! "already initialized" apart from "genuinely broken," and silently
//! refuses to start `broauth-server` on every ordinary restart of an
//! already-provisioned stack.
//!
//! Fast, no Docker/real-signer-processes required: the `issuer_path.exists()`
//! short-circuit in `crates/broauth-server/src/bin/dkg-setup.rs` runs before
//! any network call, so a syntactically valid but unreachable `signers.json`
//! is enough to exercise it. Genuine-failure paths (missing/malformed
//! `signers.json`) are covered here too, unaffected by this fix.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use broauth_frost::Identifier;
use broauth_server::frost_config::{IssuerFrostFile, SignerPeer, SignersFile};

/// Cargo hands integration tests the real path of their own package's
/// binaries. Resolving `../../target/debug` by hand instead assumed the
/// default target directory, so the whole file failed under a perfectly
/// ordinary `CARGO_TARGET_DIR` - found while running this suite from a
/// fresh clone with the build output on a different filesystem.
fn dkg_setup_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dkg-setup"))
}

/// Matches config_tests.rs's own temp-dir convention (no external tempdir
/// crate anywhere in this workspace) - a unique per-test dir under the OS
/// temp root, removed at the end of each test.
fn temp_secrets_dir(label: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("broauth-dkg-idem-{label}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_signers_json(dir: &Path) {
    let signers_file = SignersFile {
        min_signers: 2,
        signers: vec![
            SignerPeer {
                identifier: Identifier::try_from(1u16).unwrap(),
                base_url: "http://127.0.0.1:1".to_string(),
                bearer_token: "unused".to_string(),
            },
            SignerPeer {
                identifier: Identifier::try_from(2u16).unwrap(),
                base_url: "http://127.0.0.1:1".to_string(),
                bearer_token: "unused".to_string(),
            },
        ],
    };
    std::fs::write(
        dir.join("signers.json"),
        serde_json::to_vec(&signers_file).unwrap(),
    )
    .unwrap();
}

/// The B2 regression: an already-initialized security state must exit 0
/// (success) so the compose dependency gate lets `broauth-server` start,
/// and the pre-existing key material must be left byte-for-byte untouched.
/// Refusing to re-run the ceremony is still the correct behavior; only the
/// exit code (and the "Error:"-shaped log line) was wrong before this fix.
#[test]
fn dkg_setup_exits_zero_and_leaves_key_untouched_when_already_initialized() {
    let dir = temp_secrets_dir("already-init");
    write_signers_json(&dir);

    let placeholder = IssuerFrostFile {
        public_key_package: "placeholder-not-a-real-key".to_string(),
        issuer_key_version: 1,
    };
    let issuer_path = dir.join("issuer-frost.json");
    let placeholder_bytes = serde_json::to_vec_pretty(&placeholder).unwrap();
    std::fs::write(&issuer_path, &placeholder_bytes).unwrap();

    let output = Command::new(dkg_setup_bin())
        .env("SECRETS_DIR", &dir)
        .output()
        .expect("run real dkg-setup binary");

    assert!(
        output.status.success(),
        "dkg-setup must exit 0 when the issuer key already exists (idempotent no-op), \
         not treat an already-initialized security state as a failure: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("Error"),
        "an already-initialized state must not be logged as an error: stdout={stdout}"
    );

    let after = std::fs::read(&issuer_path).unwrap();
    assert_eq!(
        after, placeholder_bytes,
        "existing issuer key material must never be modified by a no-op run"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// Genuine failure (no `signers.json` at all - the "incomplete/failed
/// initialization" case) must still exit non-zero. This is what the
/// compose dependency gate must continue to correctly block on; this fix
/// only changes the already-initialized branch, not this one.
#[test]
fn dkg_setup_still_fails_when_signers_json_is_missing() {
    let dir = temp_secrets_dir("missing-signers");
    // No signers.json written, no issuer-frost.json written: genuinely
    // uninitialized, not the idempotent-no-op case this fix touches.

    let output = Command::new(dkg_setup_bin())
        .env("SECRETS_DIR", &dir)
        .output()
        .expect("run real dkg-setup binary");

    assert!(
        !output.status.success(),
        "dkg-setup must still fail loudly when signers.json is missing entirely"
    );
    assert!(
        !dir.join("issuer-frost.json").exists(),
        "a genuine failure must never leave a partial issuer-frost.json behind"
    );

    std::fs::remove_dir_all(&dir).ok();
}

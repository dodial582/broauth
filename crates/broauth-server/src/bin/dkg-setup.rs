//! One-time (or deliberate-rotation) operator tool: reads `secrets/signers.json`
//! (who the already-running `broauth-signer` processes are), runs the real
//! DKG ceremony against them over HTTP, and writes the resulting public key
//! to `secrets/issuer-frost.json` - the file `broauth-server`'s main
//! binary reads at startup. This binary never sees, and this ceremony
//! never produces, anything but public data - see
//! `broauth_server::dkg_setup::run_ceremony`.
use std::env;
use std::path::PathBuf;

use broauth_server::frost_config::{IssuerFrostFile, SignersFile};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let secrets_dir =
        PathBuf::from(env::var("SECRETS_DIR").unwrap_or_else(|_| "secrets".to_string()));
    let signers_path = secrets_dir.join("signers.json");
    let issuer_path = secrets_dir.join("issuer-frost.json");

    let signers_json = std::fs::read_to_string(&signers_path).map_err(|e| {
        format!(
            "cannot read {} ({e}) - write this file first (identifier is a \
             FROST Identifier: the 64-hex little-endian scalar, e.g. signer 1 \
             is \"0100...00\", NOT the integer 1): \
             {{\"min_signers\": 2, \"signers\": [{{\"identifier\": \"0100000000000000000000000000000000000000000000000000000000000000\", \"base_url\": \"http://127.0.0.1:9101\", \"bearer_token\": \"...\"}}, ...]}}",
            signers_path.display()
        )
    })?;
    let signers_file: SignersFile = serde_json::from_str(&signers_json)?;

    if issuer_path.exists() {
        // Release blocker B2 (docs/SECURITY_RELEASE_MATRIX.md): an already-initialized
        // security state is a successful, idempotent outcome for this one-shot bootstrap
        // job, not a failure - declining to re-run the ceremony is exactly the correct,
        // protective behavior (see the entrypoint script's own comment). It must exit 0
        // so docker-compose.yml's `depends_on: dkg-setup: condition:
        // service_completed_successfully` gate lets broauth-server start; returning `Err`
        // here (the pre-fix behavior) exits 1, which is indistinguishable to that gate
        // from a genuine ceremony failure and silently blocks broauth-server from ever
        // starting on every ordinary restart of an already-provisioned stack.
        println!(
            "{} already exists - DKG already completed, nothing to do (idempotent no-op). \
             Move it aside first if a deliberate key rotation is genuinely intended.",
            issuer_path.display()
        );
        return Ok(());
    }

    // Release blocker 3 (docs/SECURITY_RELEASE_MATRIX.md, key lifecycle): this used to
    // hardcode `1` unconditionally, so a real rotation ceremony produced a genuinely
    // different group key that still claimed the SAME `kid` ("1") as the key it
    // replaced - live-confirmed: JWKS's `x` changed across a real rotation while its
    // `kid` did not. Not an auth bypass (Ed25519 signature verification is the real
    // gate - an old token still correctly fails against the new key regardless of
    // `kid`), but a real `kid`-collision: two cryptographically different keys sharing
    // one identifier over the deployment's lifetime, which breaks any relying party
    // that reasonably caches a JWKS entry by `kid`. `ISSUER_KEY_VERSION` lets an
    // operator performing a deliberate rotation say so explicitly - unset (the default,
    // zero-config path every fresh install already uses) still produces `1`, exactly
    // the prior behavior for a first-ever ceremony.
    let issuer_key_version: i32 = match env::var("ISSUER_KEY_VERSION") {
        Ok(v) => v
            .parse()
            .map_err(|e| format!("ISSUER_KEY_VERSION={v:?} is not a valid integer: {e}"))?,
        Err(_) => 1,
    };

    println!(
        "Running DKG ceremony against {} signers (min_signers={}, issuer_key_version={issuer_key_version})...",
        signers_file.signers.len(),
        signers_file.min_signers
    );

    let client = reqwest::Client::new();
    let public_key_package =
        broauth_server::dkg_setup::run_ceremony(&client, &signers_file.signers).await?;

    let issuer_file = IssuerFrostFile {
        public_key_package: broauth_server::dkg_setup::encode_public_key_package(
            &public_key_package,
        )?,
        issuer_key_version,
    };
    // Crash-durable and atomic. A torn or vanished `issuer-frost.json` would
    // leave a stack whose DKG ran but whose coordinator cannot start - and
    // the existence check above would then refuse to repair it. The file is
    // public data, so 0644, the same bits it was always created with.
    broauth_durable_file::write_durably(
        &issuer_path,
        &serde_json::to_vec_pretty(&issuer_file)?,
        0o644,
    )?;

    println!("DKG ceremony complete. Wrote {}", issuer_path.display());
    Ok(())
}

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
            "cannot read {} ({e}) - write this file first: \
             {{\"min_signers\": 3, \"signers\": [{{\"identifier\": 1, \"base_url\": \"http://127.0.0.1:9101\", \"bearer_token\": \"...\"}}, ...]}}",
            signers_path.display()
        )
    })?;
    let signers_file: SignersFile = serde_json::from_str(&signers_json)?;

    if issuer_path.exists() {
        return Err(format!(
            "{} already exists - refusing to overwrite an existing issuer key with a fresh \
             ceremony (that would orphan every credential already issued under it). Move it \
             aside first if a deliberate key rotation is genuinely intended.",
            issuer_path.display()
        )
        .into());
    }

    println!(
        "Running DKG ceremony against {} signers (min_signers={})...",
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
        issuer_key_version: 1,
    };
    std::fs::write(&issuer_path, serde_json::to_vec_pretty(&issuer_file)?)?;

    println!("DKG ceremony complete. Wrote {}", issuer_path.display());
    Ok(())
}

//! One-time-per-operator bootstrap tool (docs/NEXT_PHASE_PLAN.md Phase 3):
//! issues a real, FROST-signed admin `Credential` through the exact same
//! `credential::issue_credential_with_lifetime` path every user credential
//! goes through - not a password, and not a separate, weaker admin-only
//! signing mechanism. Requires the same `SECRETS_DIR`/
//! `BROAUTH_AGE_IDENTITY`/`signers.json`/`issuer-frost.json` a running
//! coordinator needs (`config::load`), since issuing this credential
//! means running a real signing ceremony against the real signers - this
//! is why it can't be a plain offline keygen.
use std::env;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_durable_file::write_durably;
use broauth_server::credential::issue_credential_with_lifetime;
use broauth_server::{age_identity, config};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use uuid::Uuid;

/// A deliberately long lifetime relative to `credential::CREDENTIAL_LIFETIME_SECONDS`'s
/// 1 hour - see `issue_credential_with_lifetime`'s doc comment for why an
/// admin credential, issued by hand at setup time rather than refreshed
/// by an interactive login, needs a different tradeoff. 30 days: long
/// enough to be usable as a standing operator credential, short enough
/// that a leaked, unrevoked credential doesn't stay valid indefinitely -
/// there is no revocation mechanism for this credential type in this
/// phase (a real, named follow-up, not solved here).
const ADMIN_CREDENTIAL_LIFETIME_SECONDS: i64 = 30 * 24 * 3600;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let secrets_dir =
        PathBuf::from(env::var("SECRETS_DIR").unwrap_or_else(|_| "secrets".to_string()));

    let at_rest_identity = age_identity::load_identity()?;
    let issuer = config::load(&secrets_dir, &at_rest_identity)?;

    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let admin_key = SigningKey::from_bytes(&seed);
    let admin_pk = admin_key.verifying_key().to_bytes();

    let admin_id = Uuid::new_v4();

    // The credential's own `jkt` claim - computed via the real, public
    // `broauth_token` API (create then verify a throwaway proof), not by
    // reimplementing RFC 7638 thumbprinting here. This is what
    // `admin::AdminSession` later compares a live request's own DPoP
    // proof against, proving whoever presents the credential also holds
    // this exact private key.
    let throwaway_proof = broauth_token::create_dpop_proof(
        &admin_key,
        "GET",
        "https://admin-setup.invalid/bootstrap",
    );
    let jkt = broauth_token::verify_dpop_proof(&throwaway_proof)
        .map_err(|e| format!("failed to compute this key's own jkt: {e}"))?
        .jkt;

    let claims = serde_json::json!({
        "role": "admin",
        "admin_id": admin_id.to_string(),
        "jkt": jkt,
    })
    .as_object()
    .cloned()
    .ok_or("claims object construction failed")?
    .into_iter()
    .collect();

    println!(
        "Issuing admin credential {admin_id} (FROST signing ceremony against real signers)..."
    );
    let http_client = reqwest::Client::new();
    let credential = issue_credential_with_lifetime(
        &issuer,
        &http_client,
        admin_pk,
        claims,
        ADMIN_CREDENTIAL_LIFETIME_SECONDS,
    )
    .await?;

    let credential_json = serde_json::to_vec_pretty(&credential)?;
    let credential_header_value = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&credential)?);
    let private_key_b64 = URL_SAFE_NO_PAD.encode(seed);

    let credential_path = secrets_dir.join(format!("admin-credential-{admin_id}.json"));
    let header_path = secrets_dir.join(format!("admin-credential-{admin_id}.header"));
    let private_key_path = secrets_dir.join(format!("admin-private-key-{admin_id}"));

    // Crash-durable, atomic, and owner-only from the first byte. The private
    // key file is the admin's Ed25519 seed: `std::fs::write` created it 0644
    // under the container's 0022 umask and wrote it in place, so it was
    // readable by any other local user and a crash could leave a torn key
    // beside a credential that still looked valid.
    write_durably(&credential_path, &credential_json, 0o600)?;
    write_durably(&header_path, credential_header_value.as_bytes(), 0o600)?;
    write_durably(&private_key_path, private_key_b64.as_bytes(), 0o600)?;

    println!(
        "Wrote {} (the credential, for reference)",
        credential_path.display()
    );
    println!(
        "Wrote {} (the exact X-Admin-Credential header value)",
        header_path.display()
    );
    println!(
        "Wrote {} - SECRET, the admin's Ed25519 private key seed. This is real key material: \
         store it the same way docs/OPERATIONS.md requires for at-rest identities, never in \
         the repository or database. Every admin API request must be DPoP-signed with this \
         key, alongside the X-Admin-Credential header, or admin::AdminSession rejects it.",
        private_key_path.display()
    );
    println!(
        "\nadmin_id={admin_id}\nExpires: {} (issued_at + {ADMIN_CREDENTIAL_LIFETIME_SECONDS}s)",
        credential.issued_at
    );

    Ok(())
}

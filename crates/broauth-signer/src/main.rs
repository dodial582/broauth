use std::env;
use std::path::PathBuf;
use std::sync::Arc;

use broauth_frost::Identifier;
use broauth_signer::state::SignerState;

fn env_var(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("{name} must be set"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let identifier_num: u16 = env_var("SIGNER_IDENTIFIER")?
        .parse()
        .map_err(|e| format!("SIGNER_IDENTIFIER must be a small positive integer: {e}"))?;
    let identifier = Identifier::try_from(identifier_num)
        .map_err(|e| format!("invalid SIGNER_IDENTIFIER: {e}"))?;
    let max_signers: u16 = env_var("SIGNER_MAX_SIGNERS")?.parse()?;
    let min_signers: u16 = env_var("SIGNER_MIN_SIGNERS")?.parse()?;
    let bearer_token = env_var("SIGNER_BEARER_TOKEN")?;
    let secrets_dir = PathBuf::from(env_var("SIGNER_SECRETS_DIR")?);
    let bind_addr = env::var("SIGNER_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:9100".to_string());

    let at_rest_identity = broauth_signer::age_identity::load_identity()?;

    let loaded = broauth_signer::storage::load_key_package(&secrets_dir, &at_rest_identity)
        .map_err(|e| format!("failed to load existing key package: {e}"))?;
    let (loaded_key_package, loaded_public_key_package) = match loaded {
        Some((kp, pkp)) => (Some(kp), Some(pkp)),
        None => (None, None),
    };

    let state = Arc::new(SignerState::new(
        identifier,
        max_signers,
        min_signers,
        bearer_token,
        secrets_dir,
        loaded_key_package,
        loaded_public_key_package,
        at_rest_identity,
    ));

    let has_key = state.key_package().is_ok();
    println!(
        "broauth-signer (identifier {identifier_num}) listening on {bind_addr} - {}",
        if has_key {
            "key package loaded, ready to sign"
        } else {
            "no key package yet, awaiting DKG"
        }
    );

    let app = broauth_signer::routes::router(state);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

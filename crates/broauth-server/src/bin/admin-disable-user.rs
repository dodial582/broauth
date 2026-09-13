//! Purpose-built minimal admin helper: performs exactly one real admin API
//! call (disable a user) using an admin credential/private key loaded
//! entirely inside this container from the shared `SECRETS_DIR` volume -
//! the same files `bin/admin-setup.rs` wrote there. Never prints the
//! credential or private key to stdout/stderr; only the resulting HTTP
//! status is reported. `ADMIN_ID` is not secret (a UUID identifying which
//! already-minted credential to use), unlike the two files it names.
use std::env;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let secrets_dir =
        PathBuf::from(env::var("SECRETS_DIR").unwrap_or_else(|_| "secrets".to_string()));
    let admin_id = env::var("ADMIN_ID").map_err(|_| "set ADMIN_ID")?;
    let user_id = env::var("TARGET_USER_ID").map_err(|_| "set TARGET_USER_ID")?;
    let server_base =
        env::var("SERVER_BASE_URL").unwrap_or_else(|_| "http://broauth-server:8080".to_string());

    let header_path = secrets_dir.join(format!("admin-credential-{admin_id}.header"));
    let key_path = secrets_dir.join(format!("admin-private-key-{admin_id}"));

    let admin_credential_header = std::fs::read_to_string(&header_path)?.trim().to_string();
    let seed_bytes = URL_SAFE_NO_PAD.decode(std::fs::read_to_string(&key_path)?.trim())?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| "private key seed must be exactly 32 bytes")?;
    let admin_key = SigningKey::from_bytes(&seed);

    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;

    // `htu` must be the server's public issuer URL followed by the path -
    // exactly what `dpop::verify_fresh_dpop_proof` compares against - not
    // the internal address this container connects to (`SERVER_BASE_URL`,
    // typically `http://broauth-server:8080`). `ISSUER_URL` when set;
    // otherwise the issuer the server itself advertises, which is the one
    // value guaranteed to match.
    let issuer = match env::var("ISSUER_URL") {
        Ok(issuer) => issuer,
        Err(_) => http_client
            .get(format!("{server_base}/.well-known/openid-configuration"))
            .send()
            .await?
            .error_for_status()?
            .json::<serde_json::Value>()
            .await?["issuer"]
            .as_str()
            .ok_or("the discovery document has no issuer")?
            .to_string(),
    };
    let path = format!("/v1/admin/users/{user_id}/disable");
    let htu = format!("{}{path}", issuer.trim_end_matches('/'));
    let proof = broauth_token::create_dpop_proof(&admin_key, "POST", &htu);

    let resp = http_client
        .post(format!("{server_base}{path}"))
        .header("DPoP", proof)
        .header("X-Admin-Credential", admin_credential_header)
        .send()
        .await?;

    println!("disable response: {}", resp.status());
    Ok(())
}

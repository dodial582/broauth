use broauth_opaque::{
    ExportKey, OpaqueRecord, ServerConfig, client_login_finish, client_login_start,
    server_login_finish, server_login_start,
};
use rand::rngs::OsRng as OpaqueOsRng;
use rand_core::{OsRng as TokenOsRng, RngCore};

use crate::bridge::DeviceKeypair;
use crate::error::BroAuthError;

/// Runs the real, complete 4-step OPAQUE login (client_login_start ->
/// server_login_start -> client_login_finish -> server_login_finish) against
/// the stored record. This is what actually proves the entered password is
/// correct - `login` does not just trust whatever the caller claims. Returns
/// the resulting `export_key` (deterministic per password+envelope, per
/// broauth-opaque's own `export_key_is_consistent_across_multiple_correct_logins`
/// test) so the caller can re-derive the same device keypair Problem 1's
/// bridge produced at registration, without ever persisting the device's
/// private key itself.
pub fn authenticate(
    server_config: &ServerConfig,
    opaque_record: &OpaqueRecord,
    credential_identifier: &[u8],
    password: &[u8],
) -> Result<ExportKey, BroAuthError> {
    let mut rng = OpaqueOsRng;
    let (login_request, client_state) = client_login_start(&mut rng, password)?;
    let (login_response, server_state) = server_login_start(
        &mut rng,
        server_config,
        Some(opaque_record),
        &login_request,
        credential_identifier,
    )?;
    let (finalization, _session_key, export_key) =
        client_login_finish(&mut rng, client_state, password, &login_response)?;
    server_login_finish(server_state, &finalization)?;
    Ok(export_key)
}

/// Builds a DPoP proof (RFC 9449) for a given method+URL, signed with the
/// device keypair.
///
/// **DEV ONLY simplification, not the production design:** per
/// docs/PROTOCOL_SPEC.md's binding note, a real deployment generates a fresh
/// *ephemeral* DPoP keypair per session, separate from the long-lived device
/// key, and binds it to a server-issued access token's `jkt`. This demo has
/// no running Token Service to issue and bind such a token against, and
/// `verify` is a wholly separate process invocation with nothing but the
/// state file to consult - so this demo signs the DPoP proof with the same
/// persistent device key `register` produced, which `verify` can check
/// against the same state file. Real production code (`broauth-server`)
/// must not copy this shortcut.
pub fn generate_dpop_proof(device_keypair: &DeviceKeypair, htm: &str, htu: &str) -> String {
    let mut rng = TokenOsRng;
    let mut jti_bytes = [0u8; 16];
    rng.fill_bytes(&mut jti_bytes);
    let jti = jti_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let iat = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let payload = serde_json::json!({
        "htm": htm,
        "htu": htu,
        "iat": iat,
        "jti": jti,
    });
    broauth_token::sign_ed25519(&payload, device_keypair.signing_key())
}

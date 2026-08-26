use axum::Json;
use axum::extract::State;
use broauth_frost::GroupPublicKey;
use serde_json::{Value, json};

use crate::error::ServerError;
use crate::state::AppState;

/// `GET /.well-known/jwks.json` - the `jwks_uri` discovery advertises.
/// Publishes the FROST group's public verifying key
/// (`broauth_frost::GroupPublicKey::to_jwk_json`, RFC 8037 OKP/Ed25519
/// shape, already verified against the live RFC text when that method was
/// written) - the *same* key `credentials`/ID tokens are signed against,
/// via the threshold ceremony, not a separate, simpler, single-point-of-
/// forgery key introduced just for OIDC.
///
/// `kid` is the issuer key version (`IssuerConfig::issuer_key_version`) -
/// there is exactly one signing key today, but a future key rotation needs
/// ID tokens' header `kid` and this document's key entries to agree on
/// what "matches" means, so it's wired in from the start rather than
/// retrofitted later.
pub async fn jwks(State(state): State<AppState>) -> Result<Json<Value>, ServerError> {
    let group_key = GroupPublicKey::from_public_key_package(&state.issuer.frost_public_key_package);
    let jwk_json = group_key.to_jwk_json()?;
    let mut jwk: Value = serde_json::from_str(&jwk_json)?;
    jwk["kid"] = Value::String(state.issuer.issuer_key_version.to_string());
    jwk["use"] = Value::String("sig".to_string());
    jwk["alg"] = Value::String("EdDSA".to_string());

    let mut keys = vec![jwk];
    // Release blocker B4: additive - the RS256 public key is published
    // alongside the FROST group key, never in its place, whenever
    // `BROAUTH_SIGNING_ALG=RS256` is set (`rsa_signing`'s own module doc
    // comment for exactly what this mode does and does not change).
    if let Some(rsa_key) = &state.issuer.rsa_signing_key {
        keys.push(crate::rsa_signing::public_jwk(rsa_key));
    }

    Ok(Json(json!({ "keys": keys })))
}

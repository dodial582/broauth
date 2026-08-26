use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::credential::{Credential, credential_expires_at, issue_credential};
use crate::error::ServerError;
use crate::repository::{
    CredentialRepository, DeviceKeyRepository, FlowCorrelationRepository, UserRepository,
};
use crate::state::AppState;
use crate::util::{base64_decode, base64_encode};

#[derive(Deserialize)]
pub struct RegisterStartRequest {
    email: String,
    opaque_message1: String,
}

#[derive(Serialize)]
pub struct RegisterStartResponse {
    registration_id: Uuid,
    opaque_message2: String,
}

/// docs/API_DESIGN.md originally listed only `opaque_message1` for this
/// request. Real deviation (docs/DESIGN_DELTA.md): opaque-ke's
/// `server_register_start` requires a `credential_identifier` the caller
/// supplies out-of-band - it is not embedded in the OPAQUE message bytes
/// themselves - so `email` must be an explicit field here, not inferred.
pub async fn register_start(
    State(state): State<AppState>,
    Json(req): Json<RegisterStartRequest>,
) -> Result<Json<RegisterStartResponse>, ServerError> {
    let users = UserRepository::new(&state.pool);
    if users.find_by_email(&req.email).await?.is_some() {
        return Err(ServerError::EmailTaken);
    }

    let request_bytes = base64_decode(&req.opaque_message1)?;
    let response_bytes = broauth_opaque::server_register_start(
        &state.issuer.opaque_server_config,
        &request_bytes,
        req.email.as_bytes(),
    )?;

    let registration_id = FlowCorrelationRepository::new(&state.pool)
        .insert_registration(&req.email)
        .await?;

    Ok(Json(RegisterStartResponse {
        registration_id,
        opaque_message2: base64_encode(&response_bytes),
    }))
}

#[derive(Deserialize)]
pub struct RegisterFinishRequest {
    registration_id: Uuid,
    opaque_message3: String,
    device_pk: String,
    claims: Value,
}

#[derive(Serialize)]
pub struct RegisterFinishResponse {
    user_id: Uuid,
    credential: Credential,
}

/// Claim keys `admin::AdminSession` treats as security-relevant.
/// `admin_id` (the audit-log actor identity) and `jkt` (binds a credential
/// to a specific keypair with no `sessions` row backing it - the only way
/// an admin credential is authenticated at all, since admins never run
/// OPAQUE login) have no legitimate use outside an admin credential -
/// every ordinary credential's DPoP binding comes from the `sessions.jkt`
/// database column via `AuthenticatedSession`, never from
/// `credential.claims`. Both are unconditionally reserved: `bin/admin-setup.rs`
/// sets them directly in Rust, never through this function, and they must
/// never reach a signed credential by way of a public, unauthenticated
/// caller's own JSON.
///
/// `role` is different: every ordinary registration already sets
/// `claims: {"role": "user"}` (see every `register_user`/`register_finish`
/// helper across this crate's test suite) - it is a normal, caller-set
/// claim, not admin-reserved on its own. `admin::AdminSession` grants admin
/// authority on exactly one value, `role == "admin"` - so only that
/// specific value is rejected here, not the key itself. See
/// `ServerError::ReservedClaimKey` for the concrete escalation this closes.
const RESERVED_CLAIM_KEYS: [&str; 2] = ["admin_id", "jkt"];
const RESERVED_ROLE_VALUE: &str = "admin";

/// Claims arrive as a JSON object at the API boundary; signed and stored as a
/// `BTreeMap` (docs/DESIGN_DELTA.md: `HashMap` iteration order is not stable,
/// and the FROST signature must be reproducible). Anything that isn't a JSON
/// object is a malformed request, not silently coerced to empty claims.
///
/// The single choke point both public credential-issuing endpoints
/// (`register_finish` below and `routes::recovery::redeem`) funnel through
/// before calling `credential::issue_credential` - rejects `admin_id`/`jkt`
/// outright (by key presence, any value) and `role: "admin"` specifically
/// (any other `role` value passes through unchanged, matching every
/// existing caller's own convention), not by silently stripping them. A
/// caller attempting one gets an honest, distinguishable
/// `ServerError::ReservedClaimKey`, not a credential that quietly omits
/// what it asked for.
pub(crate) fn claims_as_map(claims: Value) -> Result<BTreeMap<String, Value>, ServerError> {
    match claims {
        Value::Object(map) => {
            if RESERVED_CLAIM_KEYS.iter().any(|key| map.contains_key(*key)) {
                return Err(ServerError::ReservedClaimKey);
            }
            if map.get("role").and_then(Value::as_str) == Some(RESERVED_ROLE_VALUE) {
                return Err(ServerError::ReservedClaimKey);
            }
            Ok(map.into_iter().collect())
        }
        _ => Err(ServerError::MalformedRequest),
    }
}

pub async fn register_finish(
    State(state): State<AppState>,
    Json(req): Json<RegisterFinishRequest>,
) -> Result<(StatusCode, Json<RegisterFinishResponse>), ServerError> {
    let email = FlowCorrelationRepository::new(&state.pool)
        .take_registration(req.registration_id)
        .await?
        .ok_or(ServerError::MalformedRequest)?;

    let upload_bytes = base64_decode(&req.opaque_message3)?;
    let record = broauth_opaque::server_register_finish(&upload_bytes)?;

    let device_pk_bytes = base64_decode(&req.device_pk)?;
    let device_pk: [u8; 32] = device_pk_bytes
        .try_into()
        .map_err(|_| ServerError::MalformedRequest)?;

    let claims = claims_as_map(req.claims)?;

    let users = UserRepository::new(&state.pool);
    let user_id = users.create(&email, record.as_bytes()).await?;

    let device_keys = DeviceKeyRepository::new(&state.pool);
    let device_key_id = device_keys.create(user_id, &device_pk).await?;

    let credential = issue_credential(&state.issuer, &state.http_client, device_pk, claims).await?;

    let claims_json = serde_json::to_value(&credential.claims)?;
    CredentialRepository::new(&state.pool)
        .create(
            user_id,
            device_key_id,
            &claims_json,
            credential.issuer_key_version,
            &credential.issuer_signature,
            credential_expires_at(&credential),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterFinishResponse {
            user_id,
            credential,
        }),
    ))
}

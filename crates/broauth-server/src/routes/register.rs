use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::credential::{Credential, credential_expires_at, issue_credential};
use crate::error::ServerError;
use crate::repository::{FlowCorrelationRepository, UserRepository};
use crate::state::AppState;
use crate::util::{base64_decode, base64_encode};

/// Exact wire lengths of a real OPAQUE registration `RegistrationRequest`
/// and `RegistrationUpload` for this workspace's ciphersuite - empirically
/// confirmed via a full local `broauth_opaque` round trip, not guessed.
/// Same fix and same reasoning as `routes::login`'s
/// `LOGIN_CREDENTIAL_REQUEST_LEN` (docs/DESIGN_DELTA.md item 119): checked
/// before the OPAQUE call, so malformed/wrong-length input is the
/// client's own `400` rather than falling through to the generic `500`
/// `ServerError::Opaque(_)` mapping. Unlike `login_start`, neither
/// `server_register_start` nor `server_register_finish` deserializes any
/// server-stored data alongside the client's bytes (confirmed by reading
/// both functions), so there's no risk of this masking a genuine
/// server-side data-integrity fault the way a blanket-400 would have for
/// `login_start`.
const REGISTER_REQUEST_LEN: usize = 32;
const REGISTER_UPLOAD_LEN: usize = 192;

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
    if request_bytes.len() != REGISTER_REQUEST_LEN {
        return Err(ServerError::MalformedRequest);
    }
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

/// Real, confirmed finding (internal adversarial audit, Track 1): Postgres's
/// `jsonb` type rejects an embedded NUL byte outright (`ERROR: null
/// character not permitted`) - confirmed directly via `psql`, not assumed.
/// Before this check existed, a `claims` value containing `a literal NUL byte` anywhere
/// (a string value, at any nesting depth) passed `claims_as_map`, passed a
/// real FROST signing ceremony (which burns a real, single-use nonce per
/// signer regardless of outcome), and only then failed at the
/// `CredentialRepository::create` JSONB insert - an unauthenticated,
/// trivially-reproducible `500` instead of a clean `400`, plus a real
/// resource cost (the wasted ceremony) an attacker could repeat cheaply.
/// Checked recursively - nesting the NUL byte inside a nested
/// object/array is not read by any authorization check, but it is still
/// serialized into the same JSONB column and hits the identical Postgres
/// rejection, so a shallow, top-level-only check would have missed it.
fn contains_null_byte(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains('\0'),
        Value::Object(map) => map
            .iter()
            .any(|(key, val)| key.contains('\0') || contains_null_byte(val)),
        Value::Array(items) => items.iter().any(contains_null_byte),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Claims arrive as a JSON object at the API boundary; signed and stored as a
/// `BTreeMap` (docs/DESIGN_DELTA.md: `HashMap` iteration order is not stable,
/// and the FROST signature must be reproducible). Anything that isn't a JSON
/// object is a malformed request, not silently coerced to empty claims.
///
/// The single choke point both public credential-issuing endpoints
/// (`register_finish` below and `routes::recovery::redeem`) funnel through
/// before calling `credential::issue_credential` - rejects `admin_id`/`jkt`
/// outright (by key presence, any value), `role: "admin"` specifically
/// (any other `role` value passes through unchanged, matching every
/// existing caller's own convention), and any claim containing an embedded
/// NUL byte anywhere (see `contains_null_byte`) - not by silently
/// stripping any of them. A caller attempting one gets an honest,
/// distinguishable `ServerError::ReservedClaimKey`/`MalformedRequest`, not
/// a credential that quietly omits what it asked for, and not an
/// unhandled 500 three layers downstream.
pub(crate) fn claims_as_map(claims: Value) -> Result<BTreeMap<String, Value>, ServerError> {
    match claims {
        Value::Object(map) => {
            if RESERVED_CLAIM_KEYS.iter().any(|key| map.contains_key(*key)) {
                return Err(ServerError::ReservedClaimKey);
            }
            if map.get("role").and_then(Value::as_str) == Some(RESERVED_ROLE_VALUE) {
                return Err(ServerError::ReservedClaimKey);
            }
            if contains_null_byte(&Value::Object(map.clone())) {
                return Err(ServerError::MalformedRequest);
            }
            Ok(map.into_iter().collect())
        }
        _ => Err(ServerError::MalformedRequest),
    }
}

/// Ordering fix (`docs/DESIGN_DELTA.md`, `docs/FINAL_ADVERSARIAL_REVIEW.md`
/// Attack 6): `issue_credential` - a real network round trip to the signer
/// processes, not a database write - now runs *before* any row is
/// persisted, and the three writes that follow a successful ceremony
/// (`users`, `device_keys`, `credentials`) run in one transaction. This
/// mirrors `routes::recovery::redeem`'s own already-correct ordering (see
/// that function's doc comment) - it was never applied here. Before this
/// fix, `users`/`device_keys` were written first; any `issue_credential`
/// failure (quorum loss, an unreachable signer, a network blip) left a
/// real, permanent orphaned user row behind, since `idx_users_email` is
/// unique and the email could never cleanly re-register.
pub async fn register_finish(
    State(state): State<AppState>,
    Json(req): Json<RegisterFinishRequest>,
) -> Result<(StatusCode, Json<RegisterFinishResponse>), ServerError> {
    let email = FlowCorrelationRepository::new(&state.pool)
        .take_registration(req.registration_id)
        .await?
        .ok_or(ServerError::MalformedRequest)?;

    let upload_bytes = base64_decode(&req.opaque_message3)?;
    if upload_bytes.len() != REGISTER_UPLOAD_LEN {
        return Err(ServerError::MalformedRequest);
    }
    let record = broauth_opaque::server_register_finish(&upload_bytes)?;

    let device_pk_bytes = base64_decode(&req.device_pk)?;
    let device_pk: [u8; 32] = device_pk_bytes
        .try_into()
        .map_err(|_| ServerError::MalformedRequest)?;

    let claims = claims_as_map(req.claims)?;

    let credential = issue_credential(&state.issuer, &state.http_client, device_pk, claims).await?;
    let claims_json = serde_json::to_value(&credential.claims)?;

    let mut tx = state.pool.begin().await?;

    let user_id = sqlx::query!(
        r#"INSERT INTO users (email, opaque_envelope) VALUES ($1, $2) RETURNING id"#,
        email,
        record.as_bytes(),
    )
    .fetch_one(&mut *tx)
    .await?
    .id;

    let device_key_id = sqlx::query!(
        r#"INSERT INTO device_keys (user_id, device_pk) VALUES ($1, $2) RETURNING id"#,
        user_id,
        device_pk.as_slice(),
    )
    .fetch_one(&mut *tx)
    .await?
    .id;

    sqlx::query!(
        r#"INSERT INTO credentials (user_id, device_key_id, claims, issuer_key_version, issuer_signature, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
        user_id,
        device_key_id,
        claims_json,
        credential.issuer_key_version,
        &credential.issuer_signature,
        credential_expires_at(&credential),
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterFinishResponse {
            user_id,
            credential,
        }),
    ))
}

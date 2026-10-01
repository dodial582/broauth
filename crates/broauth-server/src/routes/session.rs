use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use crate::dpop::AuthenticatedSession;
use crate::error::ServerError;
use crate::repository::UserRepository;
use crate::state::AppState;

/// Revokes the *current* session - the one the presented DPoP proof is
/// bound to. Real deviation from docs/API_DESIGN.md's original sketch
/// (`Request: { "access_token": "<jwt>" }`): this build issues no separate
/// bearer access token at all (see docs/DESIGN_DELTA.md) - a DPoP-bound
/// session row *is* the credential a request authenticates with - so
/// "revoke" here means "log out of this session," identified by the
/// `AuthenticatedSession` extractor, not by a token value in the body.
pub async fn revoke_token(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<StatusCode, ServerError> {
    state
        .policy
        .authorize(&session, "/v1/token/revoke", "POST")
        .await?;

    let mut tx = state.pool.begin().await?;
    sqlx::query!(
        r#"UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL"#,
        session.session_id,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        r#"INSERT INTO revocation_events (event_type, subject_id, set_payload)
               VALUES ($1, $2, $3) RETURNING sequence_number"#,
        "logout",
        session.user_id,
        json!({ "session_id": session.session_id }),
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(event = "session_revoked", user_id = %session.user_id,
        "session revoked by its owner");

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct MeResponse {
    user_id: Uuid,
    email: String,
    account_status: String,
}

pub async fn get_me(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<Json<MeResponse>, ServerError> {
    // Authorization gate. `AuthenticatedSession` above already proved WHO is
    // calling (DPoP proof, replay check, session lookup, jkt/ath binding);
    // the sandboxed policy decides whether they may do THIS. Denial - or any
    // policy failure, which the host collapses into a denial - is a 403.
    state.policy.authorize(&session, "/v1/me", "GET").await?;

    let users = UserRepository::new(&state.pool);
    let user = users
        .find_by_id(session.user_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    Ok(Json(MeResponse {
        user_id: user.id,
        email: user.email,
        account_status: user.account_status,
    }))
}

/// docs/API_DESIGN.md left this endpoint's actual deletion semantics as an
/// open question. Real, documented simplification (docs/DESIGN_DELTA.md):
/// this build has no background job system, so "delete" here means marking
/// `account_status = 'disabled'` and revoking every active session for the
/// user immediately, not scheduling an async hard-delete of the row. A hard
/// delete would also orphan `credentials`/`device_keys`/`audit_log` foreign
/// keys with no designed cascade or retention policy - genuinely out of
/// scope for this phase, not an oversight.
pub async fn delete_me(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<StatusCode, ServerError> {
    state.policy.authorize(&session, "/v1/me", "DELETE").await?;

    disable_account(&state, session.user_id, "user_requested_deletion", None).await?;
    tracing::warn!(event = "account_disabled", user_id = %session.user_id, actor = "self",
        "account disabled and all sessions revoked");

    Ok(StatusCode::ACCEPTED)
}

/// The account state, all its runtime grants, and the consumer invalidation
/// become visible together. An event or audit failure rolls back the disable.
pub(super) async fn disable_account(
    state: &AppState,
    user_id: Uuid,
    reason: &str,
    actor_id: Option<Uuid>,
) -> Result<(), ServerError> {
    let mut tx = state.pool.begin().await?;
    crate::repository::grants::lock_account(&mut tx, user_id).await?;
    sqlx::query("UPDATE users SET account_status='disabled',updated_at=now() WHERE id=$1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    crate::repository::grants::invalidate(
        &mut tx,
        user_id,
        "account_disabled",
        json!({"reason":reason,"revoked_by":actor_id}),
    )
    .await?;
    if let Some(actor_id) = actor_id {
        sqlx::query!(
            r#"INSERT INTO audit_log (event_type, subject_id, actor_id, details)
               VALUES ($1, $2, $3, $4) RETURNING id"#,
            "admin_disabled_account",
            Some(user_id),
            Some(actor_id),
            json!({}),
        )
        .fetch_one(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Explicit user-wide logout, distinct from revoking one first-party session.
pub async fn logout_all(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<StatusCode, ServerError> {
    state
        .policy
        .authorize(&session, "/v1/logout-all", "POST")
        .await?;
    let mut tx = state.pool.begin().await?;
    crate::repository::grants::lock_account(&mut tx, session.user_id).await?;
    let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.revoked_at IS NULL AND s.expires_at>now() AND s.auth_epoch=u.auth_epoch AND u.account_status='active')")
        .bind(session.session_id).fetch_one(&mut *tx).await?;
    if !active {
        return Err(ServerError::DpopInvalid);
    }
    crate::repository::grants::invalidate(
        &mut tx,
        session.user_id,
        "logout",
        json!({"reason":"logout_all"}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

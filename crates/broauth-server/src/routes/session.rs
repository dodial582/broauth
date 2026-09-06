use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use crate::dpop::AuthenticatedSession;
use crate::error::ServerError;
use crate::repository::{
    BrowserSessionRepository, RefreshTokenRepository, RevocationEventRepository, SessionRepository,
    UserRepository,
};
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

    let sessions = SessionRepository::new(&state.pool);
    sessions.revoke(session.session_id).await?;
    tracing::info!(
        event = "session_revoked",
        user_id = %session.user_id,
        "session revoked by its owner"
    );

    RevocationEventRepository::new(&state.pool)
        .record(
            "logout",
            session.user_id,
            &json!({ "session_id": session.session_id }),
        )
        .await?;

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

    let users = UserRepository::new(&state.pool);
    users
        .set_account_status(session.user_id, "disabled")
        .await?;

    let sessions = SessionRepository::new(&state.pool);
    sessions.revoke_all_for_user(session.user_id).await?;
    tracing::warn!(
        event = "account_disabled",
        user_id = %session.user_id,
        actor = "self",
        "account disabled and all sessions revoked"
    );
    BrowserSessionRepository::new(&state.pool)
        .revoke_all_for_user(session.user_id)
        .await?;
    RefreshTokenRepository::new(&state.pool)
        .revoke_all_for_user(session.user_id)
        .await?;

    RevocationEventRepository::new(&state.pool)
        .record(
            "account_disabled",
            session.user_id,
            &json!({ "reason": "user_requested_deletion" }),
        )
        .await?;

    Ok(StatusCode::ACCEPTED)
}

//! RFC 7009 §2.1: authenticated client can revoke only its own grant.
//! §2.2: unknown and already-dead tokens receive 200; hints are ignored.
//! Policy (§2.1): either token revokes the entire associated OAuth grant.
//!
//! The database change here is grant-scoped - only this grant's refresh token
//! and the sessions pointing at it. The `token_revoked` event it emits is
//! USER-scoped, because every event on this feed is: see
//! `routes::oidc::revocations`' "What an event tells you, and what it does
//! not" for why that is over-broad rather than unsafe, and what it measurably
//! costs a caching consumer.
use super::{client_auth, error::OidcError};
use crate::{repository::grants, state::AppState};
use axum::extract::{State, rejection::FormRejection};
use axum::{
    Form,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct RevocationRequest {
    token: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    // Deliberately ignore token_type_hint, including unknown values (§2.2).
}

pub async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<RevocationRequest>, FormRejection>,
) -> Result<Response, OidcError> {
    let Form(request) = form.map_err(|_| OidcError::InvalidRequest)?;
    if request.token.is_empty() {
        return Err(OidcError::InvalidRequest);
    }
    let credentials = client_auth::credentials(
        &headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
    )?;
    if !crate::rate_limit::client_dimension_admits(
        &state.pool,
        "revocation",
        &credentials.id,
        state.rate_limits.client_rate_limit,
    )
    .await?
    {
        return Err(OidcError::RateLimited);
    }
    client_auth::authenticate(&state, &credentials).await?;
    let Ok(id) = request.token.parse::<Uuid>() else {
        return Ok(ok());
    };
    revoke_grant(&state, id, &credentials.id).await?;
    Ok(ok())
}

fn ok() -> Response {
    (StatusCode::OK, [("cache-control", "no-store")]).into_response()
}

async fn revoke_grant(state: &AppState, id: Uuid, client: &str) -> Result<(), OidcError> {
    // Ownership discovery is not authority: everything is re-read under the
    // same user lock as issuance before making the state transition.
    let grant:Option<(Uuid,Uuid)>=sqlx::query_as("SELECT id,user_id FROM refresh_tokens WHERE id=$1 UNION ALL SELECT r.id,r.user_id FROM sessions s JOIN refresh_tokens r ON r.id=s.refresh_token_id WHERE s.id=$1 LIMIT 1")
        .bind(id).fetch_optional(&state.pool).await.map_err(|_|OidcError::Unavailable)?;
    let Some((grant, user)) = grant else {
        return Ok(());
    };
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| OidcError::Unavailable)?;
    grants::lock_account(&mut tx, user)
        .await
        .map_err(|_| OidcError::Unavailable)?;
    let row: Option<(String, Option<chrono::DateTime<Utc>>, chrono::DateTime<Utc>)> =
        sqlx::query_as(
            "SELECT client_id,revoked_at,expires_at FROM refresh_tokens WHERE id=$1 FOR UPDATE",
        )
        .bind(grant)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| OidcError::Unavailable)?;
    let Some((owner, revoked, expiry)) = row else {
        return Ok(());
    };
    if owner != client {
        return Err(OidcError::InvalidGrant);
    }
    if revoked.is_some() || expiry <= Utc::now() {
        return Ok(());
    }
    if id != grant {
        let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=$1 AND revoked_at IS NULL AND expires_at>now())")
            .bind(id).fetch_one(&mut *tx).await.map_err(|_|OidcError::Unavailable)?;
        if !active {
            return Ok(());
        }
    }
    sqlx::query("UPDATE refresh_tokens SET revoked_at=now() WHERE id=$1")
        .bind(grant)
        .execute(&mut *tx)
        .await
        .map_err(|_| OidcError::Unavailable)?;
    sqlx::query(
        "UPDATE sessions SET revoked_at=now() WHERE refresh_token_id=$1 AND revoked_at IS NULL",
    )
    .bind(grant)
    .execute(&mut *tx)
    .await
    .map_err(|_| OidcError::Unavailable)?;
    sqlx::query("INSERT INTO revocation_events(event_type,subject_id,set_payload) VALUES ('token_revoked',$1,$2)")
        .bind(user).bind(serde_json::json!({"reason":"oauth_grant_revoked","client_id":client}))
        .execute(&mut *tx).await.map_err(|_|OidcError::Unavailable)?;
    tx.commit().await.map_err(|_| OidcError::Unavailable)?;
    Ok(())
}

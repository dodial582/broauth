use axum::Json;
use axum::extract::State;
use serde::Serialize;

use crate::dpop::AuthenticatedSession;
use crate::error::ServerError;
use crate::repository::UserRepository;
use crate::state::AppState;

#[derive(Serialize)]
pub struct UserInfoResponse {
    sub: String,
    email: String,
}

/// `GET /v1/oidc/userinfo`. Structurally the same kind of endpoint as
/// `/v1/me` - a DPoP-protected resource read - so it reuses
/// `AuthenticatedSession` and `ServerError` directly rather than the new
/// `OidcError` type `authorize`/`token` use: those two are genuinely OAuth2
/// protocol machinery (form-encoded requests, RFC 6749 error codes);
/// this is not. `sub` here is the exact same value (`user_id` as a string)
/// the ID token's `sub` claim carries - OIDC Core requires the two to
/// agree.
///
/// Known, honest gap (docs/DESIGN_DELTA.md): RFC 6750/9449 convention has
/// a resource server reject an invalid token via a `WWW-Authenticate`
/// challenge header, not a JSON body. Neither this endpoint nor `/v1/me`
/// implements that - both return `ServerError`'s existing JSON error shape
/// instead, consistent with each other rather than partially spec-correct
/// on just one of the two.
pub async fn userinfo(
    State(app_state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<Json<UserInfoResponse>, ServerError> {
    let users = UserRepository::new(&app_state.pool);
    let user = users
        .find_by_id(session.user_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    Ok(Json(UserInfoResponse {
        sub: user.id.to_string(),
        email: user.email,
    }))
}

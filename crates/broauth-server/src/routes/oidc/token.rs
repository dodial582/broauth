use axum::Form;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, Uri, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::error::OidcError;
use crate::dpop::verify_fresh_dpop_proof;
use crate::id_token::build_id_token;
use crate::repository::{
    AuthorizationCodeRepository, OAuthClientRepository, SessionRepository, UserRepository,
};
use crate::state::AppState;
use crate::util::base64_encode;

const ACCESS_TOKEN_LIFETIME_SECONDS: i64 = 3600;

/// RFC 6749 Section 4.1.3 requires token requests as
/// `application/x-www-form-urlencoded`, not JSON - real OAuth2/OIDC client
/// libraries send form bodies here (docs/DESIGN_DELTA.md item 38).
#[derive(Deserialize)]
pub struct TokenRequest {
    grant_type: String,
    code: String,
    redirect_uri: String,
    client_id: String,
    client_secret: Option<String>,
    code_verifier: String,
}

#[derive(Serialize)]
pub struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    id_token: String,
    scope: String,
}

/// `POST /v1/oidc/token`. `grant_type=authorization_code` only - no
/// refresh tokens, no client_credentials, explicitly out of scope for this
/// phase.
///
/// The `access_token` is an opaque reference to a new, ordinary
/// `sessions` row - not an independently-constructed secret - bound to
/// whatever DPoP key the *token request itself* presents, per RFC 9449
/// Section 5 (confirmed by direct reading, not recalled - see
/// docs/DESIGN_DELTA.md item 34): this key need not be, and generally
/// isn't, the same key used anywhere earlier in the browser login step.
/// `token_type: "DPoP"` (not `"Bearer"`) is a deliberate, user-approved
/// OIDC non-conformance - see the same DESIGN_DELTA entry for why.
pub async fn token(
    State(app_state): State<AppState>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Form(req): Form<TokenRequest>,
) -> Result<Response, OidcError> {
    if req.grant_type != "authorization_code" {
        return Err(OidcError::UnsupportedGrantType);
    }

    // RL-001 (docs/RATE_LIMITING_DECISIONS.md §3): a per-`client_id`
    // budget, independent of `default_tier`'s per-IP/service-protection
    // checks - checked as early as possible now that `client_id` is
    // available, before any database lookup this request would otherwise
    // cost.
    if !crate::rate_limit::client_dimension_admits(&app_state.pool, "token", &req.client_id).await?
    {
        return Err(OidcError::RateLimited);
    }

    let clients = OAuthClientRepository::new(&app_state.pool);
    let client = clients
        .find_by_id(&req.client_id)
        .await?
        .ok_or(OidcError::InvalidClient)?;

    if let Some(expected_hash) = &client.client_secret_hash {
        let provided = req
            .client_secret
            .as_deref()
            .ok_or(OidcError::InvalidClient)?;
        let computed = base64_encode(&Sha256::digest(provided.as_bytes()));
        let matches: bool = computed.as_bytes().ct_eq(expected_hash.as_bytes()).into();
        if !matches {
            return Err(OidcError::InvalidClient);
        }
    }

    let codes = AuthorizationCodeRepository::new(&app_state.pool);
    let code_row = codes
        .consume(&req.code)
        .await?
        .ok_or(OidcError::InvalidGrant)?;

    if code_row.client_id != req.client_id || code_row.redirect_uri != req.redirect_uri {
        return Err(OidcError::InvalidGrant);
    }

    let computed_challenge = base64_encode(&Sha256::digest(req.code_verifier.as_bytes()));
    let pkce_ok: bool = computed_challenge
        .as_bytes()
        .ct_eq(code_row.code_challenge.as_bytes())
        .into();
    if !pkce_ok {
        return Err(OidcError::InvalidGrant);
    }

    // Defense in depth alongside `authorize.rs`'s equivalent check and
    // `BrowserSessionRepository::revoke_all_for_user`: this is a second,
    // independent path that mints a brand-new `sessions` row from
    // `code_row.user_id` alone - a code obtained in the narrow window
    // before a disable (codes live only `AUTHORIZATION_CODE_LIFETIME_SECONDS`,
    // 60s) could still be exchanged here afterward without this check,
    // even with the authorize-time fix in place.
    let user = UserRepository::new(&app_state.pool)
        .find_by_id(code_row.user_id)
        .await?
        .ok_or(OidcError::InvalidGrant)?;
    if user.account_status == "disabled" {
        return Err(OidcError::InvalidGrant);
    }

    let dpop_header = headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .ok_or(OidcError::InvalidRequest)?;
    let verified_dpop = verify_fresh_dpop_proof(
        dpop_header,
        method.as_str(),
        uri.path(),
        &app_state.issuer_url,
        app_state.dpop_validity_seconds,
        &app_state.pool,
    )
    .await
    .map_err(|_| OidcError::InvalidRequest)?;

    let sessions = SessionRepository::new(&app_state.pool);
    let expires_at = Utc::now() + chrono::Duration::seconds(ACCESS_TOKEN_LIFETIME_SECONDS);
    let session_id = sessions
        .create(code_row.user_id, &verified_dpop.jkt, expires_at)
        .await?;

    let id_token = build_id_token(
        &app_state.issuer,
        &app_state.http_client,
        &app_state.issuer_url,
        code_row.user_id,
        &req.client_id,
        code_row.nonce.as_deref(),
    )
    .await?;

    let body = TokenResponse {
        access_token: session_id.to_string(),
        token_type: "DPoP",
        expires_in: ACCESS_TOKEN_LIFETIME_SECONDS,
        id_token,
        scope: code_row.scope,
    };

    let mut response = axum::Json(body).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

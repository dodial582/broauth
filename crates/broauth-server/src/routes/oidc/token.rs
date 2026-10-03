use axum::Form;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, Uri, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::error::OidcError;
use crate::dpop::verify_fresh_dpop_proof;
use crate::id_token::build_id_token;
use crate::repository::{AuthorizationCodeRepository, RefreshTokenRepository, UserRepository};
use crate::state::AppState;
use crate::util::base64_encode;

const ACCESS_TOKEN_LIFETIME_SECONDS: i64 = 3600;
/// 30 days - a real, typical refresh-token lifetime. No env-configurability,
/// matching `ACCESS_TOKEN_LIFETIME_SECONDS`'s own hardcoded-const style.
const REFRESH_TOKEN_LIFETIME_SECONDS: i64 = 30 * 24 * 60 * 60;

/// RFC 6749 Section 4.1.3 requires token requests as
/// `application/x-www-form-urlencoded`, not JSON - real OAuth2/OIDC client
/// libraries send form bodies here (docs/DESIGN_DELTA.md item 38).
///
/// `code`/`redirect_uri`/`code_verifier` are only present for
/// `grant_type=authorization_code`; `refresh_token` only for
/// `grant_type=refresh_token` - both grants share this one struct rather
/// than two, since axum's `Form` extractor can't dispatch on `grant_type`
/// before deserializing.
#[derive(Deserialize)]
pub struct TokenRequest {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    #[serde(default)]
    client_id: String,
    client_secret: Option<String>,
    /// RFC 8707. Optional at the token endpoint; when present it must name
    /// exactly the resource already authorized (on the code, or on the
    /// refresh token) - a token request can never change the audience.
    resource: Option<String>,
}

#[derive(Serialize)]
pub struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    id_token: String,
    scope: String,
    /// Only present on an `authorization_code` grant - this build does not
    /// rotate refresh tokens on use (see `refresh_token_grant`'s own doc
    /// comment for why that's still RFC 9700-compliant), so a
    /// `refresh_token` grant's response omits this and the client keeps
    /// using the one it already has.
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
}

/// `POST /v1/oidc/token`. `grant_type=authorization_code` or
/// `grant_type=refresh_token` - no `client_credentials`, explicitly out
/// of scope for this phase.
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
    Form(mut req): Form<TokenRequest>,
) -> Result<Response, OidcError> {
    let credentials = super::client_auth::credentials(
        &headers,
        if req.client_id.is_empty() {
            None
        } else {
            Some(&req.client_id)
        },
        req.client_secret.as_deref(),
    )?;
    req.client_id = credentials.id.clone();
    // RL-001 (docs/RATE_LIMITING_DECISIONS.md §3): a per-`client_id`
    // budget, independent of `default_tier`'s per-IP/service-protection
    // checks - checked as early as possible now that `client_id` is
    // available, before any database lookup this request would otherwise
    // cost. Shared by both grants below.
    if !crate::rate_limit::client_dimension_admits(
        &app_state.pool,
        "token",
        &req.client_id,
        app_state.rate_limits.client_rate_limit,
    )
    .await?
    {
        return Err(OidcError::RateLimited);
    }

    super::client_auth::authenticate(&app_state, &credentials).await?;

    match req.grant_type.as_str() {
        "authorization_code" => {
            authorization_code_grant(&app_state, &headers, &method, &uri, &req).await
        }
        "refresh_token" => refresh_token_grant(&app_state, &headers, &method, &uri, &req).await,
        _ => Err(OidcError::UnsupportedGrantType),
    }
}

async fn authorization_code_grant(
    app_state: &AppState,
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    req: &TokenRequest,
) -> Result<Response, OidcError> {
    let code = req.code.as_deref().ok_or(OidcError::InvalidRequest)?;
    let redirect_uri = req
        .redirect_uri
        .as_deref()
        .ok_or(OidcError::InvalidRequest)?;
    let code_verifier = req
        .code_verifier
        .as_deref()
        .ok_or(OidcError::InvalidRequest)?;

    let codes = AuthorizationCodeRepository::new(&app_state.pool);
    let code_row = codes.consume(code).await?.ok_or(OidcError::InvalidGrant)?;

    if code_row.client_id != req.client_id || code_row.redirect_uri != redirect_uri {
        return Err(OidcError::InvalidGrant);
    }

    let computed_challenge = base64_encode(&Sha256::digest(code_verifier.as_bytes()));
    let pkce_ok: bool = computed_challenge
        .as_bytes()
        .ct_eq(code_row.code_challenge.as_bytes())
        .into();
    if !pkce_ok {
        return Err(OidcError::InvalidGrant);
    }
    if req.resource.is_some() && req.resource != code_row.resource {
        return Err(OidcError::InvalidTarget);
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

    let id_token = build_id_token(
        &app_state.issuer,
        &app_state.http_client,
        &app_state.issuer_url,
        code_row.user_id,
        &req.client_id,
        code_row.nonce.as_deref(),
    )
    .await?;

    let mut tx = app_state.pool.begin().await?;
    let (epoch, status) =
        crate::repository::grants::lock_account(&mut tx, code_row.user_id).await?;
    if status != "active" || epoch != code_row.auth_epoch {
        return Err(OidcError::InvalidGrant);
    }
    let unlocked: bool = sqlx::query_scalar(
        "SELECT locked_until IS NULL OR locked_until<=now() FROM users WHERE id=$1",
    )
    .bind(code_row.user_id)
    .fetch_one(&mut *tx)
    .await?;
    if !unlocked {
        return Err(OidcError::InvalidGrant);
    }
    let refresh_expires_at = Utc::now() + chrono::Duration::seconds(REFRESH_TOKEN_LIFETIME_SECONDS);
    let refresh_token_id:Uuid=sqlx::query_scalar("INSERT INTO refresh_tokens(user_id,client_id,dpop_jkt,scope,resource,expires_at,auth_epoch) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id")
        .bind(code_row.user_id).bind(&req.client_id).bind(&verified_dpop.jkt).bind(&code_row.scope).bind(&code_row.resource).bind(refresh_expires_at).bind(epoch)
        .fetch_one(&mut *tx).await?;
    let expires_at = Utc::now() + chrono::Duration::seconds(ACCESS_TOKEN_LIFETIME_SECONDS);
    let session_id = crate::repository::grants::create_access(
        &mut tx,
        code_row.user_id,
        epoch,
        &verified_dpop.jkt,
        expires_at,
        code_row.resource.as_deref(),
        Some(refresh_token_id),
    )
    .await?;
    tx.commit().await?;

    // Neither the access token (== session_id), the refresh token, nor the
    // id_token is logged: all three are live credentials.
    tracing::info!(
        event = "token_issued",
        grant = "authorization_code",
        user_id = %code_row.user_id,
        client_id = %code_row.client_id,
        scope = %code_row.scope,
        "tokens issued"
    );
    let body = TokenResponse {
        access_token: session_id.to_string(),
        token_type: "DPoP",
        expires_in: ACCESS_TOKEN_LIFETIME_SECONDS,
        id_token,
        scope: code_row.scope,
        refresh_token: Some(refresh_token_id.to_string()),
    };

    Ok(no_store_json(body))
}

/// `grant_type=refresh_token` (RFC 6749 Section 6, RFC 9449 Section 5).
///
/// No rotation-on-use: RFC 9700 Section 2.2.2/4.14.2 requires refresh
/// tokens for public clients to be *either* sender-constrained *or*
/// rotated, not both (confirmed by reading the RFC text directly, not
/// from memory) - this refresh token is already DPoP-bound at issuance
/// (`authorization_code_grant` above), and RFC 9449 Section 5's own MUST
/// ("the client MUST present a DPoP proof for the same key... each time
/// that refresh token is used") is enforced below by the exact-`jkt`-match
/// check. That alone satisfies the requirement without the added
/// complexity of a rotation/reuse-detection scheme.
///
/// Scope handling: this build never widens or narrows scope on refresh -
/// the response always echoes exactly the scope stored on the
/// `refresh_tokens` row at issuance (RFC 6749 Section 6's own "requested
/// scope MUST NOT include any scope not originally granted" is trivially
/// satisfied by never granting anything beyond that stored value, whether
/// or not the caller's request includes a `scope` parameter at all).
async fn refresh_token_grant(
    app_state: &AppState,
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    req: &TokenRequest,
) -> Result<Response, OidcError> {
    let presented = req
        .refresh_token
        .as_deref()
        .ok_or(OidcError::InvalidRequest)?;
    let refresh_token_id: Uuid = presented.parse().map_err(|_| OidcError::InvalidGrant)?;

    let refresh_tokens = RefreshTokenRepository::new(&app_state.pool);
    let refresh_row = refresh_tokens
        .find_active_by_id(refresh_token_id)
        .await?
        .ok_or(OidcError::InvalidGrant)?;

    if refresh_row.client_id != req.client_id {
        return Err(OidcError::InvalidGrant);
    }
    if req.resource.is_some() && req.resource != refresh_row.resource {
        return Err(OidcError::InvalidTarget);
    }

    // Same defense-in-depth account-status check `authorization_code_grant`
    // performs - a disabled account's still-live refresh token must not go
    // on minting fresh access tokens forever.
    let user = UserRepository::new(&app_state.pool)
        .find_by_id(refresh_row.user_id)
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

    // RFC 9449 Section 5's own MUST: the client must present a DPoP proof
    // for the *same* key that was used to obtain this refresh token, every
    // time it's used - not merely any currently-valid proof.
    if refresh_row.dpop_jkt != verified_dpop.jkt {
        return Err(OidcError::InvalidGrant);
    }

    let id_token = build_id_token(
        &app_state.issuer,
        &app_state.http_client,
        &app_state.issuer_url,
        refresh_row.user_id,
        &req.client_id,
        None,
    )
    .await?;

    let mut tx = app_state.pool.begin().await?;
    let (epoch, status) =
        crate::repository::grants::lock_account(&mut tx, refresh_row.user_id).await?;
    if status != "active" || epoch != refresh_row.auth_epoch {
        return Err(OidcError::InvalidGrant);
    }
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM refresh_tokens r JOIN users u ON u.id=r.user_id WHERE r.id=$1 AND r.revoked_at IS NULL AND r.expires_at>now() AND r.auth_epoch=u.auth_epoch AND (u.locked_until IS NULL OR u.locked_until<=now()))")
        .bind(refresh_token_id).fetch_one(&mut *tx).await?;
    if !valid {
        return Err(OidcError::InvalidGrant);
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(&verified_dpop.jkt)
        .execute(&mut *tx)
        .await?;
    let old:Vec<Uuid>=sqlx::query_scalar("UPDATE sessions SET revoked_at=now() WHERE dpop_jkt=$1 AND revoked_at IS NULL RETURNING user_id")
        .bind(&verified_dpop.jkt).fetch_all(&mut *tx).await?;
    for owner in old {
        sqlx::query("INSERT INTO revocation_events(event_type,subject_id,set_payload) VALUES ('session_superseded',$1,'{\"reason\":\"refresh\"}')")
            .bind(owner).execute(&mut *tx).await?;
    }
    let expires_at = Utc::now() + chrono::Duration::seconds(ACCESS_TOKEN_LIFETIME_SECONDS);
    let session_id = crate::repository::grants::create_access(
        &mut tx,
        refresh_row.user_id,
        epoch,
        &verified_dpop.jkt,
        expires_at,
        refresh_row.resource.as_deref(),
        Some(refresh_token_id),
    )
    .await?;
    tx.commit().await?;

    tracing::info!(
        event = "token_refreshed",
        grant = "refresh_token",
        user_id = %refresh_row.user_id,
        client_id = %refresh_row.client_id,
        scope = %refresh_row.scope,
        "access token refreshed"
    );
    let body = TokenResponse {
        access_token: session_id.to_string(),
        token_type: "DPoP",
        expires_in: ACCESS_TOKEN_LIFETIME_SECONDS,
        id_token,
        scope: refresh_row.scope,
        refresh_token: None,
    };

    Ok(no_store_json(body))
}

fn no_store_json(body: TokenResponse) -> Response {
    let mut response = axum::Json(body).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use chrono::Utc;
use rand::RngCore;
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use super::error::OidcError;
use crate::dpop::AuthenticatedSession;
use crate::repository::{BrowserSessionRepository, OAuthClientRepository, UserRepository};
use crate::state::AppState;
use crate::util::base64_encode;

/// How long the interactive browser-login cookie stays valid - short,
/// since its only job is carrying the user through the `/authorize`
/// redirect it was just issued for, not acting as an ongoing session.
const BROWSER_SESSION_COOKIE_LIFETIME_MINUTES: i64 = 10;

const AUTHORIZATION_CODE_LIFETIME_SECONDS: i64 = 60;

/// Read by `routes::oidc::authorize` (this file) and, in a later phase, by
/// whatever completes the browser login and sets it. Never checked by any
/// DPoP-protected endpoint - see docs/DESIGN_DELTA.md item 37. `pub`, not
/// `pub(crate)`, so integration tests and the future login-completion
/// handler share this single name rather than each hardcoding their own
/// copy of the literal string.
pub const BROWSER_SESSION_COOKIE: &str = "broauth_session";

#[derive(Deserialize)]
pub struct AuthorizeParams {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
    nonce: Option<String>,
    /// RFC 8707 resource indicator: the one resource server this token is
    /// for. Absent means first-party - the issuer's own endpoints only.
    resource: Option<String>,
}

/// RFC 8707 §2: a resource indicator is an absolute URI with no fragment.
/// Kept exactly as sent - never normalized - because resource servers compare
/// `aud` as a string, and `url::Url` would, for example, append a trailing
/// slash to `http://localhost:4000` that the resource server never configured.
pub(crate) fn valid_resource_indicator(resource: &str) -> bool {
    resource.len() <= 2048
        && !resource.contains('#')
        && url::Url::parse(resource)
            .map(|u| matches!(u.scheme(), "https" | "http") && u.has_host())
            .unwrap_or(false)
}

/// `GET /v1/oidc/authorize`. Reached by a real browser's top-level
/// navigation, not a `fetch()` call - there is no `DPoP` header on this
/// request, and there never can be (docs/DESIGN_DELTA.md item 37), so
/// authentication here is a short-lived `browser_sessions` cookie, not the
/// `AuthenticatedSession` extractor every other authenticated endpoint uses.
pub async fn authorize(
    State(app_state): State<AppState>,
    jar: CookieJar,
    Query(params): Query<AuthorizeParams>,
) -> Result<Response, OidcError> {
    if params.response_type != "code" {
        return Err(OidcError::InvalidRequest);
    }
    // PKCE-S256 mandatory for every client, no exceptions - RFC 7636's
    // "plain" method is never accepted.
    if params.code_challenge_method != "S256" || params.code_challenge.is_empty() {
        return Err(OidcError::InvalidRequest);
    }
    if !params.scope.split(' ').any(|s| s == "openid") {
        return Err(OidcError::InvalidRequest);
    }
    if let Some(resource) = &params.resource
        && !valid_resource_indicator(resource)
    {
        return Err(OidcError::InvalidTarget);
    }

    // RL-001 (docs/RATE_LIMITING_DECISIONS.md §3): per-`client_id` budget,
    // same placement discipline as `routes::oidc::token` - checked before
    // any database lookup this request would otherwise cost.
    if !crate::rate_limit::client_dimension_admits(
        &app_state.pool,
        "authorize",
        &params.client_id,
        app_state.rate_limits.client_rate_limit,
    )
    .await?
    {
        return Err(OidcError::RateLimited);
    }

    let clients = OAuthClientRepository::new(&app_state.pool);
    let client = clients
        .find_by_id(&params.client_id)
        .await?
        .ok_or(OidcError::InvalidClient)?;
    if !client
        .redirect_uris
        .iter()
        .any(|u| u == &params.redirect_uri)
    {
        return Err(OidcError::InvalidClient);
    }

    let browser_sessions = BrowserSessionRepository::new(&app_state.pool);
    let cookie_user_id = match jar
        .get(BROWSER_SESSION_COOKIE)
        .and_then(|c| c.value().parse::<Uuid>().ok())
    {
        Some(session_id) => browser_sessions
            .find_active(session_id)
            .await?
            .map(|row| (row.user_id, row.auth_epoch)),
        None => None,
    };
    // Defense in depth alongside `BrowserSessionRepository::revoke_all_for_user`
    // (now called by `disable_user`/`delete_me`): a live-discovered gap
    // found this cookie fast-path trusted `find_active`'s unexpired-row
    // result alone, never re-checking whether the account itself is still
    // allowed to authenticate. Live-reproduced before this fix: a real
    // admin disable, followed immediately by a fresh `/v1/oidc/authorize`
    // call using the same still-unexpired cookie, produced a real
    // authorization code and, downstream, a real access/id token for a
    // disabled account. A disabled account's cookie is now treated
    // exactly like no cookie at all - same login-redirect path below.
    let session_user_id = match cookie_user_id {
        Some((uid, epoch)) => {
            let user = UserRepository::new(&app_state.pool).find_by_id(uid).await?;
            match user {
                Some(u) if u.account_status == "active" && u.auth_epoch == epoch => Some(uid),
                _ => None,
            }
        }
        None => None,
    };

    // No valid browser session yet - send the browser to the (not-yet-built,
    // Phase 4) login page, preserving every original parameter so it can
    // complete the flow and redirect back here, or straight to
    // /v1/oidc/authorize/complete, once that page exists.
    let Some(user_id) = session_user_id else {
        let mut login_url = url::form_urlencoded::Serializer::new(String::from("/v1/oidc/login?"));
        login_url
            .append_pair("response_type", &params.response_type)
            .append_pair("client_id", &params.client_id)
            .append_pair("redirect_uri", &params.redirect_uri)
            .append_pair("scope", &params.scope)
            .append_pair("code_challenge", &params.code_challenge)
            .append_pair("code_challenge_method", &params.code_challenge_method);
        if let Some(state) = &params.state {
            login_url.append_pair("state", state);
        }
        if let Some(nonce) = &params.nonce {
            login_url.append_pair("nonce", nonce);
        }
        if let Some(resource) = &params.resource {
            login_url.append_pair("resource", resource);
        }
        return Ok(Redirect::to(&login_url.finish()).into_response());
    };

    let mut code_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut code_bytes);
    let code = base64_encode(&code_bytes);
    let expires_at = Utc::now() + chrono::Duration::seconds(AUTHORIZATION_CODE_LIFETIME_SECONDS);

    let mut tx = app_state.pool.begin().await?;
    let (epoch, status) = crate::repository::grants::lock_account(&mut tx, user_id).await?;
    let browser_id = jar
        .get(BROWSER_SESSION_COOKIE)
        .and_then(|c| c.value().parse::<Uuid>().ok())
        .ok_or(OidcError::InvalidGrant)?;
    let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM browser_sessions WHERE id=$1 AND user_id=$2 AND auth_epoch=$3 AND expires_at>now())")
        .bind(browser_id).bind(user_id).bind(epoch).fetch_one(&mut *tx).await?;
    if status != "active" || !active || cookie_user_id.map(|(_, v)| v) != Some(epoch) {
        return Err(OidcError::InvalidGrant);
    }
    sqlx::query("INSERT INTO authorization_codes(code,client_id,user_id,redirect_uri,code_challenge,code_challenge_method,scope,nonce,resource,expires_at,auth_epoch) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
        .bind(&code).bind(&params.client_id).bind(user_id).bind(&params.redirect_uri).bind(&params.code_challenge).bind(&params.code_challenge_method).bind(&params.scope).bind(&params.nonce).bind(&params.resource).bind(expires_at).bind(epoch)
        .execute(&mut *tx).await?;
    tx.commit().await?;

    // `Url`'s own query-pair encoding, not hand-spliced string
    // concatenation - correctly handles a `redirect_uri` that already has a
    // query string, and correctly percent-encodes an arbitrary client-
    // supplied `state` value.
    let mut location = Url::parse(&params.redirect_uri).map_err(|_| OidcError::InvalidClient)?;
    {
        let mut query = location.query_pairs_mut();
        query.append_pair("code", &code);
        if let Some(state) = &params.state {
            query.append_pair("state", state);
        }
    }

    Ok(Redirect::to(location.as_str()).into_response())
}

/// `POST /v1/oidc/authorize/complete`. Called by the Phase 4 browser login
/// page via `fetch()` - not a top-level navigation, so (unlike
/// `authorize` above) it *can* carry a `DPoP` header, reusing the same
/// `AuthenticatedSession` extractor every other authenticated endpoint
/// uses. On success, sets the short-lived `browser_sessions` cookie
/// `authorize` reads and redirects back to `/v1/oidc/authorize` with the
/// exact same original parameters, so that handler's own client/PKCE
/// validation runs again rather than being duplicated here.
pub async fn authorize_complete(
    State(app_state): State<AppState>,
    session: AuthenticatedSession,
    Query(params): Query<AuthorizeParams>,
) -> Result<Response, OidcError> {
    let expires_at =
        Utc::now() + chrono::Duration::minutes(BROWSER_SESSION_COOKIE_LIFETIME_MINUTES);
    let mut tx = app_state.pool.begin().await?;
    let (epoch, status) = crate::repository::grants::lock_account(&mut tx, session.user_id).await?;
    let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=$1 AND user_id=$2 AND auth_epoch=$3 AND revoked_at IS NULL AND expires_at>now())")
        .bind(session.session_id).bind(session.user_id).bind(epoch).fetch_one(&mut *tx).await?;
    if status != "active" || !active {
        return Err(OidcError::InvalidGrant);
    }
    let browser_session_id:Uuid=sqlx::query_scalar("INSERT INTO browser_sessions(user_id,auth_epoch,expires_at) VALUES ($1,$2,$3) RETURNING id")
        .bind(session.user_id).bind(epoch).bind(expires_at).fetch_one(&mut *tx).await?;
    tx.commit().await?;

    let mut redirect_to =
        url::form_urlencoded::Serializer::new(String::from("/v1/oidc/authorize?"));
    redirect_to
        .append_pair("response_type", &params.response_type)
        .append_pair("client_id", &params.client_id)
        .append_pair("redirect_uri", &params.redirect_uri)
        .append_pair("scope", &params.scope)
        .append_pair("code_challenge", &params.code_challenge)
        .append_pair("code_challenge_method", &params.code_challenge_method);
    if let Some(state) = &params.state {
        redirect_to.append_pair("state", state);
    }
    if let Some(nonce) = &params.nonce {
        redirect_to.append_pair("nonce", nonce);
    }
    if let Some(resource) = &params.resource {
        redirect_to.append_pair("resource", resource);
    }

    let cookie = Cookie::build((BROWSER_SESSION_COOKIE, browser_session_id.to_string()))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(time::Duration::minutes(
            BROWSER_SESSION_COOKIE_LIFETIME_MINUTES,
        ))
        .build();
    let jar = CookieJar::new().add(cookie);

    Ok((jar, Redirect::to(&redirect_to.finish())).into_response())
}

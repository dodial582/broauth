//! `POST /v1/oidc/introspect` — RFC 7662 token introspection.
//!
//! # Why this exists
//!
//! BroAuth's access token is an **opaque** reference to a session row, not a
//! JWT. That is a deliberate design choice (revocation is immediate and real,
//! rather than "immediate until the JWT expires"), but it left a gap that made
//! BroAuth effectively unusable behind anyone else's API:
//!
//! A resource server receiving `Authorization: DPoP <token>` plus a `DPoP`
//! proof must, per RFC 9449 §7.1, confirm the proof's key is the key the token
//! is bound to — the `cnf`/`jkt` check. With a JWT it reads `cnf.jkt` from the
//! token. With an opaque token it asks the issuer. BroAuth offered neither, so
//! that check was impossible to perform correctly *in any language*, and the
//! only way to validate a BroAuth token was to share BroAuth's database.
//!
//! This endpoint closes that. It returns the binding a resource server needs
//! and nothing more.
//!
//! # Who may call it (RFC 7662 §2.1, §4)
//!
//! Only a registered protected resource, authenticated with
//! `client_secret_basic` - see `crate::resource_servers` for the model and its
//! limits. Anything else gets 401 `invalid_client` (RFC 7662 §2.3 via RFC 6749
//! §5.2) before the token is even looked at.
//!
//! *(Corrected 2026-09-22, DESIGN_DELTA #175: this endpoint used to accept any
//! caller, on the reasoning that clients are public, session ids are
//! unguessable UUIDs, and the endpoint is rate limited. None of that satisfies
//! RFC 7662, which requires the authorization server to authenticate the
//! protected resources that call it. Public OAuth clients never call
//! introspection; protected resources do, and they can hold a credential.)*
//!
//! # Audience (RFC 8707) - enforced here, not only at the resource server
//!
//! A resource server is told a token is active only when the token's audience
//! is that resource server's own identifier. A token issued for any other
//! resource server, or a first-party token (whose audience is the issuer),
//! is `{"active": false}` to it - identical to unknown, expired and revoked -
//! so it learns nothing about tokens that are not its business. The optional
//! `resource` form parameter must, if sent, name the caller itself.
use axum::Form;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ServerError;
use crate::repository::sessions::SessionRepository;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct IntrospectRequest {
    pub token: String,
    /// Accepted and ignored: RFC 7662 §2.1 defines it as an optional hint,
    /// and BroAuth has exactly one introspectable token type.
    #[serde(default)]
    #[allow(dead_code)]
    pub token_type_hint: Option<String>,
    /// The asking resource server's own identifier (see the module docs).
    #[serde(default)]
    pub resource: Option<String>,
}

/// RFC 9449 §6.1: the confirmation claim carrying the JWK thumbprint the
/// token is bound to.
#[derive(Serialize)]
pub struct Confirmation {
    pub jkt: String,
}

#[derive(Serialize)]
pub struct IntrospectResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
}

impl IntrospectResponse {
    /// RFC 7662 §2.2: an inactive token gets this and nothing else. Every
    /// negative case — malformed, unknown, expired, revoked — must be
    /// indistinguishable, or this endpoint becomes an oracle.
    fn inactive() -> Self {
        Self {
            active: false,
            sub: None,
            exp: None,
            token_type: None,
            aud: None,
            cnf: None,
        }
    }
}

pub async fn introspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(req): Form<IntrospectRequest>,
) -> Result<Response, ServerError> {
    // Authenticate the protected resource before anything else, so an
    // unauthenticated caller learns nothing - not even whether its token
    // parses.
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(caller) = state.resource_servers.authenticate(authorization) else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                r#"Basic realm="broauth-introspection""#,
            )],
            Json(serde_json::json!({"error": "invalid_client"})),
        )
            .into_response());
    };

    // A token that is not even a UUID is inactive, not an error: reporting a
    // parse failure differently from an unknown token would leak shape.
    let Ok(token_id) = Uuid::parse_str(req.token.trim()) else {
        return Ok(Json(IntrospectResponse::inactive()).into_response());
    };

    // `find_active_by_id` already excludes revoked and expired rows, so
    // "found" and "active" are the same question.
    let Some(session) = SessionRepository::new(&state.pool)
        .find_active_by_id(token_id)
        .await?
    else {
        return Ok(Json(IntrospectResponse::inactive()).into_response());
    };

    // The caller may only see tokens issued for itself. A first-party token
    // (no audience) belongs to the issuer, which is never a resource server
    // here, so it is inactive to every caller.
    let Some(audience) = session.audience else {
        return Ok(Json(IntrospectResponse::inactive()).into_response());
    };
    if audience != caller || req.resource.as_deref().is_some_and(|r| r != caller) {
        return Ok(Json(IntrospectResponse::inactive()).into_response());
    }

    Ok(Json(IntrospectResponse {
        active: true,
        sub: Some(session.user_id.to_string()),
        exp: Some(session.expires_at.timestamp()),
        token_type: Some("DPoP".to_string()),
        aud: Some(audience),
        // The whole point of the endpoint: the resource server compares this
        // against the thumbprint of the key that signed the DPoP proof.
        cnf: Some(Confirmation {
            jkt: session.dpop_jkt,
        }),
    })
    .into_response())
}

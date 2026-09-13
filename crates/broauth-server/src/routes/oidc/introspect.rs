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
//! # Authorization on this endpoint, and its limits
//!
//! RFC 7662 §2.1 requires the endpoint be protected against open token
//! scanning. Every client BroAuth registers today is public
//! (`token_endpoint_auth_method: none`), so there is no client secret to
//! demand. What protects it instead:
//!
//! * **You must already hold the token to ask about it.** The token is the
//!   request. Session ids are v4 UUIDs, so they are not enumerable, and an
//!   unknown token returns exactly `{"active": false}` — the same answer as a
//!   revoked or expired one, so this endpoint cannot be used to distinguish
//!   "never existed" from "no longer valid".
//! * **It is rate limited** on the shared default tier.
//!
//! Stated plainly rather than glossed: a party who steals an access token can
//! learn the `sub` and `jkt` it is bound to. That party already holds the
//! token, and cannot use it without the corresponding private key, so this
//! discloses nothing that improves their position. It is still a real, if
//! small, disclosure, and a deployment that registers confidential clients
//! should require client authentication here.
//!
//! # Audience (RFC 8707)
//!
//! An active response always carries `aud`: the resource the token was issued
//! for, or the issuer itself for a first-party token that named none. A
//! resource server MUST compare `aud` with its own identifier - that check is
//! what makes a token minted for one API worthless at another.
//!
//! As defence in depth a resource server may also send its identifier as
//! `resource`. When it does and the token's audience differs, the answer is
//! exactly `{"active": false}`: to that caller the token is not valid, and it
//! learns nothing about whose token it is.
use axum::Form;
use axum::extract::State;
use axum::response::{IntoResponse, Json};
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
    Form(req): Form<IntrospectRequest>,
) -> Result<impl IntoResponse, ServerError> {
    // A token that is not even a UUID is inactive, not an error: reporting a
    // parse failure differently from an unknown token would leak shape.
    let Ok(token_id) = Uuid::parse_str(req.token.trim()) else {
        return Ok(Json(IntrospectResponse::inactive()));
    };

    // `find_active_by_id` already excludes revoked and expired rows, so
    // "found" and "active" are the same question.
    let Some(session) = SessionRepository::new(&state.pool)
        .find_active_by_id(token_id)
        .await?
    else {
        return Ok(Json(IntrospectResponse::inactive()));
    };

    let audience = session.audience.unwrap_or_else(|| state.issuer_url.clone());
    if req
        .resource
        .as_deref()
        .is_some_and(|resource| resource != audience)
    {
        return Ok(Json(IntrospectResponse::inactive()));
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
    }))
}

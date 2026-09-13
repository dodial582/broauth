use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::error::OidcError;
use crate::repository::OAuthClientRepository;
use crate::state::AppState;
use crate::util::base64_encode;

/// Only these two `token_endpoint_auth_method` values are supported -
/// deliberately *not* including the RFC 7591 spec's own default,
/// `"client_secret_basic"` (HTTP `Authorization: Basic`), because
/// `routes::oidc::token`'s existing client-authentication check only ever
/// reads `client_secret` from the request body, never a header. Accepting
/// the spec's own default here would register a client that silently
/// cannot authenticate at the real token endpoint - see
/// docs/DESIGN_DELTA.md item 50.
const SUPPORTED_AUTH_METHODS: [&str; 2] = ["none", "client_secret_post"];

/// Registration is open and unauthenticated, and every redirect URI is stored,
/// so both the count and the length are bounded (`tests/request_limits_tests.rs`):
/// without them one call could write megabytes to `oauth_clients`. Ten covers
/// any real client (production, staging, loopback and a native-app scheme);
/// 2048 characters is the de facto URL ceiling browsers and proxies honour.
pub const MAX_REDIRECT_URIS: usize = 10;
pub const MAX_REDIRECT_URI_LEN: usize = 2048;

#[derive(Deserialize)]
pub struct RegisterClientRequest {
    redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    client_name: Option<String>,
}

#[derive(Serialize)]
pub struct RegisterClientResponse {
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    client_id_issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret_expires_at: Option<i64>,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: String,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<String>,
}

fn random_token(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64_encode(&bytes)
}

/// `POST /v1/oidc/register` (RFC 7591). Open registration - no initial
/// access token required, per the spec's own recommended default (Section
/// 3, "SHOULD allow registration requests with no authorization") -
/// docs/DESIGN_DELTA.md item 54 records this as a real, known tradeoff,
/// not an oversight.
pub async fn register_client(
    State(app_state): State<AppState>,
    Json(req): Json<RegisterClientRequest>,
) -> Result<(StatusCode, Json<RegisterClientResponse>), OidcError> {
    // `redirect_uris` is spec-OPTIONAL in general, but REQUIRED for any
    // client using a redirection flow - the only kind this provider
    // implements (docs/DESIGN_DELTA.md item 49).
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err(OidcError::InvalidRedirectUri);
    }
    for uri in &req.redirect_uris {
        // RFC 6749 §3.1.2: a redirection endpoint URI MUST NOT include a fragment.
        if uri.len() > MAX_REDIRECT_URI_LEN || uri.contains('#') || url::Url::parse(uri).is_err() {
            return Err(OidcError::InvalidRedirectUri);
        }
    }

    let auth_method = req
        .token_endpoint_auth_method
        .unwrap_or_else(|| "none".to_string());
    if !SUPPORTED_AUTH_METHODS.contains(&auth_method.as_str()) {
        return Err(OidcError::InvalidClientMetadata);
    }

    // Only `authorization_code`/`code` are supported anywhere in this
    // provider - a client requesting anything else is asking for a grant
    // or response type that could never actually complete.
    let grant_types = req
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".to_string()]);
    if grant_types != ["authorization_code"] {
        return Err(OidcError::InvalidClientMetadata);
    }
    let response_types = req
        .response_types
        .unwrap_or_else(|| vec!["code".to_string()]);
    if response_types != ["code"] {
        return Err(OidcError::InvalidClientMetadata);
    }

    let client_id = random_token(24);
    let client_secret = (auth_method == "client_secret_post").then(|| random_token(32));
    let client_secret_hash = client_secret
        .as_ref()
        .map(|secret| base64_encode(&Sha256::digest(secret.as_bytes())));

    let clients = OAuthClientRepository::new(&app_state.pool);
    clients
        .create(
            &client_id,
            client_secret_hash.as_deref(),
            &req.redirect_uris,
        )
        .await?;

    // 0 = does not expire (docs/DESIGN_DELTA.md item 51) - this provider
    // has no client-secret rotation/expiry mechanism at all yet.
    let client_secret_expires_at = client_secret.as_ref().map(|_| 0);

    Ok((
        StatusCode::CREATED,
        Json(RegisterClientResponse {
            client_id,
            client_secret,
            client_id_issued_at: Utc::now().timestamp(),
            client_secret_expires_at,
            redirect_uris: req.redirect_uris,
            token_endpoint_auth_method: auth_method,
            grant_types,
            response_types,
            client_name: req.client_name,
        }),
    ))
}

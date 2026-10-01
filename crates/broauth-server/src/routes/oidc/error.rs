use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

/// RFC 6749 Section 5.2's error response shape - deliberately not
/// `ServerError`, which uses a different `{"error_code","message"}` format
/// no real OAuth2/OIDC client parses (docs/DESIGN_DELTA.md item 38). The
/// specific OAuth-domain errors (`InvalidRequest`/`InvalidClient`/
/// `InvalidGrant`/`UnsupportedGrantType`) are constructed directly at each
/// failure point in `routes::oidc`; `Database`/`Server` exist only for
/// genuine infrastructure failures (a DB hiccup, a FROST/OPAQUE layer
/// error) that are not the client's fault and don't fit any OAuth-specific
/// code.
#[derive(Debug, Error)]
pub enum OidcError {
    #[error("invalid_client")]
    InvalidClientBasic,
    #[error("temporarily_unavailable")]
    Unavailable,
    #[error("invalid_request")]
    InvalidRequest,

    #[error("invalid_client")]
    InvalidClient,

    #[error("invalid_grant")]
    InvalidGrant,

    #[error("unsupported_grant_type")]
    UnsupportedGrantType,

    /// RFC 7591 Section 3.2.2's own error code for this exact case -
    /// covers both "missing/malformed redirect_uris" and (this project's
    /// own real, deliberate hardening beyond the bare spec, see
    /// docs/DESIGN_DELTA.md item 53) "redirect_uri already claimed by a
    /// different client."
    #[error("invalid_redirect_uri")]
    InvalidRedirectUri,

    /// RFC 7591 Section 3.2.2's catch-all for any other client metadata
    /// problem - here, specifically an unsupported
    /// `token_endpoint_auth_method`/`grant_types`/`response_types` value
    /// (docs/DESIGN_DELTA.md item 50).
    #[error("invalid_client_metadata")]
    InvalidClientMetadata,

    /// RFC 8707 §2's error code: a `resource` that is not an absolute URI
    /// without a fragment, or a token request naming a resource other than
    /// the one already authorized.
    #[error("invalid_target")]
    InvalidTarget,

    /// RL-001 (docs/RATE_LIMITING_DECISIONS.md §3): a per-`client_id`
    /// budget, independent of `default_tier`'s per-IP/service-protection
    /// checks - a malicious or compromised registered client must not be
    /// able to push those shared, IP-keyed buckets against every other
    /// client and user on this deployment. Checked directly inside
    /// `token`/`authorize`/`authorize_complete` once `client_id` is
    /// available from the parsed request, not as separate middleware
    /// (which would need to consume and reconstruct the request body -
    /// a real correctness risk this codebase's own `rate_limit` module
    /// doc comment already named as out of scope for exactly that reason).
    #[error("rate_limited")]
    RateLimited,

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("upstream server error: {0}")]
    Server(#[from] crate::error::ServerError),
}

impl From<crate::repository::OAuthClientCreateError> for OidcError {
    fn from(err: crate::repository::OAuthClientCreateError) -> Self {
        match err {
            crate::repository::OAuthClientCreateError::DuplicateRedirectUri => {
                OidcError::InvalidRedirectUri
            }
            crate::repository::OAuthClientCreateError::Database(e) => OidcError::Database(e),
        }
    }
}

#[derive(Serialize)]
struct OidcErrorBody {
    error: &'static str,
    error_description: String,
}

impl OidcError {
    fn parts(&self) -> (StatusCode, &'static str, String) {
        match self {
            OidcError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE,"temporarily_unavailable","revocation persistence unavailable; assume the token remains valid and retry".into()),
            OidcError::InvalidRequest => (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "the request is missing a required parameter or is otherwise malformed"
                    .to_string(),
            ),
            OidcError::InvalidClient | OidcError::InvalidClientBasic => (
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication failed".to_string(),
            ),
            OidcError::InvalidGrant => (
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "the authorization grant is invalid, expired, already used, or was issued to a different client or redirect_uri"
                    .to_string(),
            ),
            OidcError::UnsupportedGrantType => (
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "only grant_type=authorization_code or grant_type=refresh_token is supported"
                    .to_string(),
            ),
            OidcError::InvalidRedirectUri => (
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uris is missing, empty, or contains a value already registered to a different client"
                    .to_string(),
            ),
            OidcError::InvalidClientMetadata => (
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "unsupported token_endpoint_auth_method, grant_types, or response_types value"
                    .to_string(),
            ),
            OidcError::InvalidTarget => (
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "resource must be an absolute URI without a fragment, and a token request cannot change the authorized resource"
                    .to_string(),
            ),
            OidcError::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many requests for this client_id".to_string(),
            ),
            OidcError::Database(_) | OidcError::Server(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "an internal error occurred".to_string(),
            ),
        }
    }
}

impl IntoResponse for OidcError {
    fn into_response(self) -> Response {
        let basic = matches!(self, Self::InvalidClientBasic);
        let (status, error, error_description) = self.parts();
        let mut response = (
            status,
            Json(OidcErrorBody {
                error,
                error_description,
            }),
        )
            .into_response();
        // RFC 6749 Section 5.1/5.2: token endpoint responses (success or
        // error) MUST include this - these tokens must never be cached.
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if basic {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"broauth-clients\""),
            );
        }
        response
    }
}

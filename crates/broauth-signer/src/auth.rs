use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use std::sync::Arc;
use subtle::ConstantTimeEq;

use crate::error::SignerError;
use crate::state::SignerState;

/// A very deliberately simple service-to-service auth check: the request's
/// `Authorization: Bearer <token>` header must match this signer's own
/// configured token exactly (constant-time compared, the same discipline
/// already used for OAuth client secrets in `broauth-server`). This is not
/// meant to replace network-level protection (a private network, mTLS, or
/// a reverse proxy in front of this service in a real deployment) - it
/// exists so a coordinator's identity is checked at all, not left entirely
/// to whatever network path happens to reach this port.
pub struct BearerAuth;

impl FromRequestParts<Arc<SignerState>> for BearerAuth {
    type Rejection = SignerError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<SignerState>,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or(SignerError::Unauthorized)?;

        let token = header
            .strip_prefix("Bearer ")
            .ok_or(SignerError::Unauthorized)?;

        let matches: bool = token.as_bytes().ct_eq(state.bearer_token.as_bytes()).into();
        if !matches {
            return Err(SignerError::Unauthorized);
        }

        Ok(BearerAuth)
    }
}

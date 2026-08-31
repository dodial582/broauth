use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use serde_json::Value;
use uuid::Uuid;

use crate::credential::{Credential, verify_credential};
use crate::dpop::verify_fresh_dpop_proof;
use crate::error::ServerError;
use crate::repository::AdminCredentialRevocationRepository;
use crate::state::AppState;
use crate::util::base64_decode;

/// The admin credential's own claim shape, fixed by `bin/admin-setup.rs`
/// at issuance time: `role` (must be exactly `"admin"`), `admin_id` (a
/// stable identifier for this operator credential, used as `actor_id` in
/// audit log entries), and `jkt` (the RFC 7638 thumbprint of the keypair
/// this credential was issued to - see below for why this extractor
/// checks it directly rather than trusting `device_pk` alone).
fn claim_str<'a>(credential: &'a Credential, key: &str) -> Result<&'a str, ServerError> {
    credential
        .claims
        .get(key)
        .and_then(Value::as_str)
        .ok_or(ServerError::AdminInvalid)
}

/// A separate, FROST-signed credential, not a password - per this phase's
/// own requirement (docs/NEXT_PHASE_PLAN.md Phase 3). An admin never runs
/// OPAQUE registration/login at all; there is no `users` row backing this
/// identity. Every admin-protected handler taking `AdminSession` as a
/// parameter is structurally unable to run without one, the same
/// discipline `AuthenticatedSession` already enforces for ordinary users.
pub struct AdminSession {
    pub admin_id: Uuid,
}

impl FromRequestParts<AppState> for AdminSession {
    type Rejection = ServerError;

    /// Two things must both be presented and both check out - possession
    /// of the credential alone, or of the private key alone, is not
    /// enough:
    ///
    /// 1. `X-Admin-Credential`: the base64url(no-pad) JSON-encoded
    ///    `Credential` `bin/admin-setup.rs` issued, verified against the
    ///    real FROST group public key (`credential::verify_credential`) -
    ///    proves the credential is genuine and unmodified, not that
    ///    *this* caller is the operator it was issued to.
    /// 2. A fresh `DPoP` proof over this exact request
    ///    (`verify_fresh_dpop_proof` - the same method/URL/freshness/replay
    ///    checks `AuthenticatedSession` uses), whose thumbprint must equal
    ///    the credential's own `claims["jkt"]` - proves whoever is making
    ///    *this* request holds the private key the credential was issued
    ///    to, closing the gap a bare credential-presentation check would
    ///    leave (a credential file alone, without its matching private
    ///    key, must not be enough to act as admin).
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let dpop_header = parts
            .headers
            .get("DPoP")
            .and_then(|v| v.to_str().ok())
            .ok_or(ServerError::DpopInvalid)?;
        let verified = verify_fresh_dpop_proof(
            dpop_header,
            parts.method.as_str(),
            parts.uri.path(),
            &state.issuer_url,
            state.dpop_validity_seconds,
            &state.pool,
        )
        .await?;

        let credential_header = parts
            .headers
            .get("X-Admin-Credential")
            .and_then(|v| v.to_str().ok())
            .ok_or(ServerError::AdminInvalid)?;
        let credential_bytes = base64_decode(credential_header)?;
        let credential: Credential = serde_json::from_slice(&credential_bytes)?;

        verify_credential(&state.issuer, &credential).map_err(|_| ServerError::AdminInvalid)?;

        if claim_str(&credential, "role")? != "admin" {
            return Err(ServerError::AdminInvalid);
        }
        if claim_str(&credential, "jkt")? != verified.jkt {
            return Err(ServerError::AdminInvalid);
        }
        let now = chrono::Utc::now().timestamp();
        if credential.expires_at <= now {
            return Err(ServerError::AdminInvalid);
        }

        let admin_id: Uuid = claim_str(&credential, "admin_id")?
            .parse()
            .map_err(|_| ServerError::AdminInvalid)?;

        // Checked directly against a dedicated, indexed table - the same
        // `revoked_at`-style lookup `SessionRepository::find_active_by_jkt`
        // does inline for sessions, not a live query against
        // `revocation_events` (docs/DESIGN_DELTA.md's admin-revocation
        // entry explains why that table is never the actual authorization
        // source of truth for any revocable entity in this codebase). A
        // revoked credential is rejected immediately, the instant this
        // check runs - not only once its natural `expires_at` arrives.
        if AdminCredentialRevocationRepository::new(&state.pool)
            .is_revoked(admin_id)
            .await?
        {
            return Err(ServerError::AdminInvalid);
        }

        Ok(AdminSession { admin_id })
    }
}

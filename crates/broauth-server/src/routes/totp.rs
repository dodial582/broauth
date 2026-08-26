use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};

use rand::RngCore;

use crate::dpop::AuthenticatedSession;
use crate::error::ServerError;
use crate::repository::{TotpSecretRepository, UserRepository};
use crate::state::AppState;
use crate::totp::{TOTP_SECRET_BYTES, build_totp};

#[derive(Serialize)]
pub struct EnrollTotpResponse {
    /// A standard `otpauth://totp/...` URI - the caller renders this as a
    /// QR code (or lets the user enter it manually) in whatever
    /// authenticator app they use. Contains the base32-encoded secret as
    /// one of its own parameters; no separate field repeats it.
    otpauth_url: String,
}

/// `POST /v1/auth/totp/enroll` - DPoP-authenticated (requires an existing
/// session), the same gating `routes::recovery::register` uses for the
/// same reason: only someone who already has account access can enroll or
/// rotate their own second factor.
///
/// **Step 1 of 2** (docs/DESIGN_DELTA.md - the fix for the item 71 gap
/// this crate previously shipped): this stores the secret as **pending**,
/// not active - `TotpSecretRepository::upsert_pending` sets
/// `confirmed_at = NULL` and a 10-minute `pending_expires_at`. A pending
/// secret is never required at login (`find_confirmed_by_user_id` won't
/// find it) - only `POST /v1/auth/totp/confirm` (step 2), by presenting
/// one valid code proving the authenticator app actually received this
/// secret, activates it. A user who never completes step 2 is never
/// locked out by an authenticator that never got the secret; the pending
/// row simply expires and a fresh `enroll` call replaces it.
///
/// The raw secret is encrypted with `age`, to this coordinator's own
/// `at_rest_identity` public key, before it ever reaches
/// `TotpSecretRepository::upsert_pending` - the same "encrypt to
/// yourself" pattern `docs/OPERATIONS.md` already documents, never
/// written to disk or the database in plaintext.
pub async fn enroll(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<Json<EnrollTotpResponse>, ServerError> {
    let user = UserRepository::new(&state.pool)
        .find_by_id(session.user_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    let mut secret = vec![0u8; TOTP_SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut secret);

    let totp = build_totp(secret.clone(), &user.email)
        .map_err(|e| ServerError::Internal(format!("totp builder rejected valid input: {e}")))?;
    let otpauth_url = totp
        .to_url()
        .map_err(|e| ServerError::Internal(format!("totp url construction failed: {e}")))?;

    let ciphertext = age::encrypt(&state.at_rest_identity.to_public(), &secret)
        .map_err(|e| ServerError::Internal(format!("cannot encrypt totp secret: {e}")))?;

    TotpSecretRepository::new(&state.pool)
        .upsert_pending(session.user_id, &ciphertext)
        .await?;

    Ok(Json(EnrollTotpResponse { otpauth_url }))
}

#[derive(Deserialize)]
pub struct ConfirmTotpRequest {
    totp_code: String,
}

/// `POST /v1/auth/totp/confirm` - **step 2 of 2**. DPoP-authenticated,
/// same session gating as `enroll`. Looks up the account's *pending*
/// secret (`find_pending_by_user_id`) - `ServerError::NotFound` if there
/// isn't one (nothing to confirm). A wrong code is rejected
/// (`ServerError::TotpInvalid`) and leaves the pending row exactly as it
/// was - a caller can simply retry with the correct code, no state is
/// lost or reset by a failed attempt. An expired pending secret
/// (`pending_expires_at` already passed) is rejected as
/// `ServerError::TotpEnrollmentExpired`, distinguishable from a wrong
/// code so a client can tell the user to re-enroll rather than just
/// retype the code. Only a real, current, valid code
/// (`Totp::check_current`) reaches `TotpSecretRepository::confirm`, which
/// re-checks pending/expiry atomically and activates the secret.
pub async fn confirm(
    State(state): State<AppState>,
    session: AuthenticatedSession,
    Json(req): Json<ConfirmTotpRequest>,
) -> Result<axum::http::StatusCode, ServerError> {
    let user = UserRepository::new(&state.pool)
        .find_by_id(session.user_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    let totp_secrets = TotpSecretRepository::new(&state.pool);
    let pending = totp_secrets
        .find_pending_by_user_id(session.user_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    let is_expired = pending
        .pending_expires_at
        .is_none_or(|expires_at| expires_at <= chrono::Utc::now());
    if is_expired {
        return Err(ServerError::TotpEnrollmentExpired);
    }

    let secret = age::decrypt(state.at_rest_identity.as_ref(), &pending.secret_ciphertext)
        .map_err(|e| ServerError::Internal(format!("cannot decrypt totp secret: {e}")))?;
    let totp = build_totp(secret, &user.email)
        .map_err(|e| ServerError::Internal(format!("totp builder rejected stored input: {e}")))?;
    let step = totp
        .check_current(&req.totp_code)
        .ok_or(ServerError::TotpInvalid)?;

    let confirmed = totp_secrets.confirm(session.user_id, step as i64).await?;
    if !confirmed {
        // The code was valid, but the pending row expired or was already
        // confirmed/replaced between the check above and this atomic
        // write - a genuine, if narrow, race, not a wrong code.
        return Err(ServerError::TotpEnrollmentExpired);
    }

    Ok(axum::http::StatusCode::NO_CONTENT)
}

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri};
use broauth_opaque::OpaqueRecord;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dpop::verify_fresh_dpop_proof;
use crate::error::ServerError;
use crate::repository::{
    FlowCorrelationRepository, SessionRepository, TotpSecretRepository, UserRepository,
};
use crate::state::AppState;
use crate::util::base64_decode;

/// Business logic (lockout thresholds), deliberately not in the repository
/// layer - `UserRepository`'s own doc comment says queries only.
const MAX_FAILED_LOGIN_ATTEMPTS: i32 = 5;
const LOCKOUT_DURATION_SECONDS: i64 = 900;
const SESSION_LIFETIME_SECONDS: i64 = 3600;

#[derive(Deserialize)]
pub struct LoginStartRequest {
    email: String,
    opaque_message1: String,
}

#[derive(Serialize)]
pub struct LoginStartResponse {
    login_id: Uuid,
    opaque_message2: String,
}

/// Same real deviation from the original docs/API_DESIGN.md shape as
/// register/start (see routes::register): `credential_identifier` is an
/// explicit out-of-band argument to opaque-ke's API, not embedded in
/// `opaque_message1`, so `email` is a required field here too.
///
/// This handler runs the *exact same* `server_login_start` call whether or
/// not `req.email` has an account - `record` is `None` in the no-account
/// case, and opaque-ke itself produces a plausible-looking response either
/// way (see broauth-opaque::login's own doc comment). No branch here ever
/// distinguishes the two cases before this call.
pub async fn login_start(
    State(state): State<AppState>,
    Json(req): Json<LoginStartRequest>,
) -> Result<Json<LoginStartResponse>, ServerError> {
    let users = UserRepository::new(&state.pool);
    let user = users.find_by_email(&req.email).await?;

    let request_bytes = base64_decode(&req.opaque_message1)?;
    let record = user
        .as_ref()
        .map(|u| OpaqueRecord::from_bytes(u.opaque_envelope.clone()));

    let mut rng = rand::rngs::OsRng;
    let (response_bytes, server_login_state) = broauth_opaque::server_login_start(
        &mut rng,
        &state.issuer.opaque_server_config,
        record.as_ref(),
        &request_bytes,
        req.email.as_bytes(),
    )?;

    let login_id = FlowCorrelationRepository::new(&state.pool)
        .insert_login(user.map(|u| u.id), &server_login_state)
        .await?;

    Ok(Json(LoginStartResponse {
        login_id,
        opaque_message2: crate::util::base64_encode(&response_bytes),
    }))
}

#[derive(Deserialize)]
pub struct LoginFinishRequest {
    login_id: Uuid,
    opaque_message3: String,
    /// Present only when the account has TOTP enrolled
    /// (`routes::totp::enroll`) - checked *alongside* OPAQUE, never as a
    /// replacement for it (docs/NEXT_PHASE_PLAN.md Phase 3's own
    /// requirement): this field is only even inspected after
    /// `server_login_finish` has already succeeded, below.
    #[serde(default)]
    totp_code: Option<String>,
}

#[derive(Serialize)]
pub struct LoginFinishResponse {
    session_id: Uuid,
}

/// Requires a fresh DPoP proof on this very request (checked through the
/// same `verify_fresh_dpop_proof` the `AuthenticatedSession` extractor
/// uses) - its `jkt` becomes the new session's binding, so a session is
/// never created unbound to a key the client just proved possession of.
///
/// Anti-enumeration: `server_login_finish`'s own result is the *only*
/// authority for whether authentication succeeded (never the client's
/// self-reported success from its own `client_login_finish`). Both "wrong
/// password" and "no such account" return the identical
/// `ServerError::AuthenticationFailed` - see the match below, which never
/// branches on which case it is before returning. Known, stated residual
/// limitation (docs/DESIGN_DELTA.md): the "no such account" path skips the
/// `increment_failed_login_attempts` database write, since there is no row
/// to update - a real timing difference under adversarial measurement, not
/// eliminated here, same tradeoff most production systems accept rather
/// than synthesizing a fake row to write to.
/// Thin wrapper around `login_finish_attempt` so `auth_attempts_total`
/// (docs/RUNBOOK.md) is incremented exactly once per real call to this
/// route, labeled by outcome, no matter which check inside the real body
/// (OPAQUE, lockout, TOTP) produced it - one HTTP call here is one
/// authentication attempt.
pub async fn login_finish(
    state: State<AppState>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    req: Json<LoginFinishRequest>,
) -> Result<Json<LoginFinishResponse>, ServerError> {
    let result = login_finish_attempt(state, headers, method, uri, req).await;
    let outcome = if result.is_ok() { "success" } else { "failure" };
    crate::metrics::AUTH_ATTEMPTS_TOTAL
        .with_label_values(&[outcome])
        .inc();
    result
}

async fn login_finish_attempt(
    State(state): State<AppState>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Json(req): Json<LoginFinishRequest>,
) -> Result<Json<LoginFinishResponse>, ServerError> {
    let dpop_header = headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::DpopInvalid)?;
    let verified_dpop = verify_fresh_dpop_proof(
        dpop_header,
        method.as_str(),
        uri.path(),
        state.dpop_validity_seconds,
        &state.pool,
    )
    .await?;

    let (correlated_user_id, server_login_state) = FlowCorrelationRepository::new(&state.pool)
        .take_login(req.login_id)
        .await?
        .ok_or(ServerError::AuthenticationFailed)?;

    let finalization_bytes = base64_decode(&req.opaque_message3)?;
    let finish_result =
        broauth_opaque::server_login_finish(server_login_state, &finalization_bytes);

    let users = UserRepository::new(&state.pool);
    let user_id = match (correlated_user_id, finish_result) {
        (Some(uid), Ok(_session_key)) => uid,
        (Some(uid), Err(_)) => {
            let attempts = users.increment_failed_login_attempts(uid).await?;
            if attempts >= MAX_FAILED_LOGIN_ATTEMPTS {
                let locked_until = Utc::now() + chrono::Duration::seconds(LOCKOUT_DURATION_SECONDS);
                users.set_locked_until(uid, locked_until).await?;
            }
            return Err(ServerError::AuthenticationFailed);
        }
        (None, _) => return Err(ServerError::AuthenticationFailed),
    };

    let user = users
        .find_by_id(user_id)
        .await?
        .ok_or(ServerError::AuthenticationFailed)?;

    // Lockout is only ever revealed *after* a correct password has already
    // been proven above - telling an unauthenticated caller "this account is
    // locked" before that would itself be an enumeration + DoS oracle.
    if user.account_status == "disabled" {
        return Err(ServerError::AccountDisabled);
    }
    if let Some(locked_until) = user.locked_until
        && locked_until > Utc::now()
    {
        return Err(ServerError::AccountLocked);
    }

    // TOTP as a second factor *alongside* OPAQUE, not a replacement -
    // only reached after `server_login_finish` has already proven
    // password knowledge, the same "prove the first factor before
    // revealing anything about the second" ordering `AccountLocked`/
    // `AccountDisabled` above already follow. Only a *confirmed* secret
    // gates login (`find_confirmed_by_user_id`) - a pending, never-proven
    // secret must never lock a user out (docs/DESIGN_DELTA.md's TOTP
    // confirmation-flow fix).
    if let Some(totp_row) = TotpSecretRepository::new(&state.pool)
        .find_confirmed_by_user_id(user_id)
        .await?
    {
        let code = req.totp_code.as_deref().ok_or(ServerError::TotpRequired)?;
        let secret = age::decrypt(state.at_rest_identity.as_ref(), &totp_row.secret_ciphertext)
            .map_err(|e| ServerError::Internal(format!("cannot decrypt totp secret: {e}")))?;
        let totp = crate::totp::build_totp(secret, &user.email).map_err(|e| {
            ServerError::Internal(format!("totp builder rejected stored input: {e}"))
        })?;
        let step = totp.check_current(code).ok_or(ServerError::TotpInvalid)?;
        let claimed = TotpSecretRepository::new(&state.pool)
            .try_claim_step(user_id, step as i64)
            .await?;
        if !claimed {
            return Err(ServerError::TotpInvalid);
        }
    }

    users.reset_failed_login_attempts(user_id).await?;

    let sessions = SessionRepository::new(&state.pool);
    let expires_at = Utc::now() + chrono::Duration::seconds(SESSION_LIFETIME_SECONDS);
    let session_id = sessions
        .create(user_id, &verified_dpop.jkt, expires_at)
        .await?;

    Ok(Json(LoginFinishResponse { session_id }))
}

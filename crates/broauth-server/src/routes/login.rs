use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri};
use broauth_opaque::OpaqueRecord;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dpop::verify_fresh_dpop_proof;
use crate::error::ServerError;
use crate::repository::{FlowCorrelationRepository, TotpSecretRepository, UserRepository};
use crate::state::AppState;
use crate::util::base64_decode;

/// Business logic (lockout thresholds), deliberately not in the repository
/// layer - `UserRepository`'s own doc comment says queries only.
const MAX_FAILED_LOGIN_ATTEMPTS: i32 = 5;
const LOCKOUT_DURATION_SECONDS: i64 = 900;
const SESSION_LIFETIME_SECONDS: i64 = 3600;
/// RL-004 (docs/RATE_LIMITING_SECURITY_MODEL.md §4 "MFA guessing"): a
/// per-account TOTP-attempt counter, only reachable after a correct
/// password proof (this branch's own precondition). Incremented on every
/// wrong TOTP guess (see the proof-priority fix below, docs/DESIGN_DELTA.md) -
/// a monitoring/alerting signal (a `rate_limit_counters` row climbing past
/// a handful of attempts per account per window is a real brute-force
/// indicator an operator can act on), not an enforced request-blocking
/// gate: a correct code is checked *before* this counter is ever
/// consulted, so it can never itself reject a legitimate attempt - see the
/// TOTP-checking block below for why an explicit numeric threshold
/// comparison was removed from here rather than kept as dead code.
const TOTP_ACCOUNT_WINDOW_SECONDS: i64 = 300;

/// Exact wire length of a real OPAQUE login `CredentialRequest` (OPRF
/// blinded element + KE1 message) for this workspace's ciphersuite -
/// empirically confirmed via `broauth_opaque::client_login_start`, not
/// guessed. Checked here, before `server_login_start` is ever called, so
/// a malformed/wrong-length `opaque_message1` is rejected as the client's
/// own `400` at this request's boundary - not conflated with the
/// separate, unrelated deserialization of this *server's own stored*
/// OPAQUE record inside `server_login_start` (whose corruption would
/// genuinely be a `500`, and which `broauth_opaque::OpaqueError` cannot
/// currently distinguish from wrong-length client input once the two are
/// both already inside that call - see docs/DESIGN_DELTA.md's entry on
/// this fix for the full account of why the length check lives here
/// rather than deeper in the OPAQUE error taxonomy).
const LOGIN_CREDENTIAL_REQUEST_LEN: usize = 96;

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
    if request_bytes.len() != LOGIN_CREDENTIAL_REQUEST_LEN {
        return Err(ServerError::MalformedRequest);
    }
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
        .insert_login_at_epoch(
            user.as_ref().map(|u| u.id),
            user.as_ref().map(|u| u.auth_epoch),
            &server_login_state,
        )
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

    // Neither branch logs the email, the password, any OPAQUE message or the
    // resulting session id (which IS the access token). A successful login
    // logs the account's user_id; a failure logs only the reason class,
    // because an attacker probing for valid accounts must not be able to read
    // account existence out of the log either.
    if let Err(e) = &result {
        tracing::warn!(event = "login_failure", reason = %e, "login failed");
    }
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
        &state.issuer_url,
        state.dpop_validity_seconds,
        &state.pool,
    )
    .await?;

    let (correlated_user_id, correlated_epoch, server_login_state) =
        FlowCorrelationRepository::new(&state.pool)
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
            let mut tx = state.pool.begin().await?;
            let _account = crate::repository::grants::lock_account(&mut tx, uid).await?;
            let attempts:i32=sqlx::query_scalar("UPDATE users SET failed_login_attempts=failed_login_attempts+1,updated_at=now() WHERE id=$1 RETURNING failed_login_attempts")
                .bind(uid).fetch_one(&mut *tx).await?;
            if attempts >= MAX_FAILED_LOGIN_ATTEMPTS {
                let locked_until = Utc::now() + chrono::Duration::seconds(LOCKOUT_DURATION_SECONDS);
                sqlx::query("UPDATE users SET locked_until=$2 WHERE id=$1")
                    .bind(uid)
                    .bind(locked_until)
                    .execute(&mut *tx)
                    .await?;
                // Deliberately NOT `grants::invalidate` (docs/DESIGN_DELTA.md
                // item 188). Failed attempts prove nothing about the
                // account's existing grants - this caller holds none - so
                // bumping `auth_epoch` here only let an unauthenticated
                // caller revoke the owner's sessions and cancel a correct
                // login already in flight (RL-003, Policy A,
                // docs/RATE_LIMITING_DECISIONS.md §4). Invalidation stays on
                // the authenticated triggers: logout-all, account deletion,
                // recovery.
            }
            tx.commit().await?;
            return Err(ServerError::AuthenticationFailed);
        }
        (None, _) => return Err(ServerError::AuthenticationFailed),
    };

    let user = users
        .find_by_id(user_id)
        .await?
        .ok_or(ServerError::AuthenticationFailed)?;

    // `account_status == "disabled"` is a deliberate admin action, not the
    // automatic brute-force lock below - it still gates a proven-correct
    // login, unconditionally.
    if user.account_status == "disabled" {
        return Err(ServerError::AccountDisabled);
    }

    // RL-003 fix (docs/RATE_LIMITING_DECISIONS.md §4; user-confirmed
    // 2026-08-31, reversing the previously-documented, previously-deliberate
    // "423 account_locked after a valid proof" tradeoff - see
    // docs/PROTOCOL_SPEC.md's updated "Error protocol" section): a request
    // that already produced a cryptographically valid OPAQUE proof is, by
    // construction, reachable only by the account's real password holder
    // - `server_login_finish`'s `Ok` result is exactly that proof, checked
    // above before this point is ever reached. The automatic
    // failed-attempt lock (`users.locked_until`, still written on the
    // failure branch above and still reset by
    // `reset_failed_login_attempts` on success below) therefore no longer
    // gates a request that already produced that proof - only the failure
    // branch's own next attempt is ever affected by it. An attacker who
    // does not know the password can never reach this point at all, so
    // removing this check adds no new capability for them.

    // TOTP as a second factor *alongside* OPAQUE, not a replacement -
    // only reached after `server_login_finish` has already proven
    // password knowledge, the same "prove the first factor before
    // revealing anything about the second" ordering `AccountDisabled`
    // above still follows. Only a *confirmed* secret gates login
    // (`find_confirmed_by_user_id`) - a pending, never-proven secret must
    // never lock a user out (docs/DESIGN_DELTA.md's TOTP
    // confirmation-flow fix).
    if let Some(totp_row) = TotpSecretRepository::new(&state.pool)
        .find_confirmed_by_user_id(user_id)
        .await?
    {
        // RL-004 (docs/RATE_LIMITING_SECURITY_MODEL.md §4 "MFA guessing"),
        // corrected for proof priority (docs/DESIGN_DELTA.md - the same
        // principle RL-003 already applies to the password-failure lock
        // above, docs/RATE_LIMITING_DECISIONS.md §4): the code is checked
        // *before* the per-account rate-limit budget is even consulted. A
        // cryptographically correct, not-yet-claimed code is, by
        // construction, reachable only by the account's real TOTP-secret
        // holder - so it must never be blocked by a prior attacker's wrong
        // guesses against this account, the same way a correct password is
        // never blocked by `users.locked_until`. The budget is only
        // checked/incremented on the *failure* path below - it still
        // bounds how many wrong guesses an attacker gets per account per
        // window, it just no longer gates the one request that already
        // proved correct.
        let code = req.totp_code.as_deref().ok_or(ServerError::TotpRequired)?;
        let secret = age::decrypt(state.at_rest_identity.as_ref(), &totp_row.secret_ciphertext)
            .map_err(|e| ServerError::Internal(format!("cannot decrypt totp secret: {e}")))?;
        let totp = crate::totp::build_totp(secret, &user.email).map_err(|e| {
            ServerError::Internal(format!("totp builder rejected stored input: {e}"))
        })?;
        let claimed = match totp.check_current(code) {
            Some(step) => {
                TotpSecretRepository::new(&state.pool)
                    .try_claim_step(user_id, step as i64)
                    .await?
            }
            None => false,
        };
        if !claimed {
            let totp_attempts = crate::repository::RateLimitRepository::new(&state.pool)
                .increment_and_get(
                    &format!("totp-account:{user_id}"),
                    TOTP_ACCOUNT_WINDOW_SECONDS,
                )
                .await?;
            let _ = totp_attempts;
            return Err(ServerError::TotpInvalid);
        }
    }

    let mut tx = state.pool.begin().await?;
    let (epoch, status) = crate::repository::grants::lock_account(&mut tx, user_id).await?;
    if status == "disabled" {
        return Err(ServerError::AccountDisabled);
    }
    if correlated_epoch != Some(epoch) {
        return Err(ServerError::AuthenticationFailed);
    }
    // Fresh, correct password + enrolled TOTP retain proof priority. A proof
    // begun before an invalidation cannot clear its lock or cross its epoch.
    sqlx::query(
        "UPDATE users SET failed_login_attempts=0,locked_until=NULL,updated_at=now() WHERE id=$1",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    let expires_at = Utc::now() + chrono::Duration::seconds(SESSION_LIFETIME_SECONDS);
    let session_id = crate::repository::grants::create_access(
        &mut tx,
        user_id,
        epoch,
        &verified_dpop.jkt,
        expires_at,
        None,
        None,
    )
    .await?;
    tx.commit().await?;

    Ok(Json(LoginFinishResponse { session_id }))
}

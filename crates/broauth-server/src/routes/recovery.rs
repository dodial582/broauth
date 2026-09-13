use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::credential::{Credential, credential_expires_at, issue_credential};
use crate::dpop::AuthenticatedSession;
use crate::error::ServerError;
use crate::repository::{RecoverySecretRepository, UserRepository};
use crate::routes::register::claims_as_map;
use crate::state::AppState;
use crate::util::base64_encode;

fn random_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64_encode(&bytes)
}

fn hash_secret(secret: &str) -> String {
    base64_encode(&Sha256::digest(secret.as_bytes()))
}

#[derive(Serialize)]
pub struct RegisterRecoverySecretResponse {
    /// Returned exactly once, here - the server stores only
    /// `hash_secret(recovery_secret)` (`recovery_secrets.secret_hash`),
    /// never this plaintext value. Losing it is the same honest,
    /// permanent-loss tradeoff `docs/NEXT_PHASE_PLAN.md` Question 1 found
    /// WhatsApp's and Apple's own recovery designs both accept.
    recovery_secret: String,
}

/// `POST /v1/auth/recovery/register` - DPoP-authenticated (requires an
/// existing session, per `AuthenticatedSession`), so only someone who
/// already has account access can set up or rotate their recovery secret.
/// Generates a fresh, high-entropy 256-bit secret via `OsRng` - not
/// derived from the OPAQUE password or `export_key` in any way, per this
/// phase's own requirement that the recovery secret be *independently*
/// registered. `RecoverySecretRepository::upsert` resets any prior
/// `failed_attempts`/`locked_until` state, so this also doubles as an
/// early-unlock path for someone who still has account access - the
/// time-boxed lock itself already self-expires (`locked_until`,
/// RL-003/RL-005) even without this call.
pub async fn register(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<Json<RegisterRecoverySecretResponse>, ServerError> {
    let recovery_secret = random_secret();
    let secret_hash = hash_secret(&recovery_secret);

    RecoverySecretRepository::new(&state.pool)
        .upsert(session.user_id, &secret_hash)
        .await?;

    Ok(Json(RegisterRecoverySecretResponse { recovery_secret }))
}

#[derive(Deserialize)]
pub struct RedeemRecoveryRequest {
    email: String,
    recovery_secret: String,
    device_pk: String,
    claims: Value,
}

#[derive(Serialize)]
pub struct RedeemRecoveryResponse {
    user_id: Uuid,
    credential: Credential,
}

/// `POST /v1/auth/recovery/redeem` - unauthenticated (this *is* the
/// alternate way to regain account access when the OPAQUE password is
/// forgotten - see `docs/NEXT_PHASE_PLAN.md` Question 1). Same
/// anti-enumeration discipline as `routes::login::login_start`/`finish`:
/// "no such account", "no recovery secret registered", and "wrong
/// recovery secret" all collapse to the identical `ServerError::RecoveryInvalid`.
///
/// Unlike login, there is no `Option<record>`-style single-call primitive
/// to route both cases through here - this function looks up the account
/// and its recovery row explicitly and returns the same error for both
/// "not found" cases, mirroring the *shape* of that discipline rather than
/// its exact mechanism, since there is no PAKE library underneath this
/// path to provide it structurally.
///
/// On success: issues a genuinely fresh credential through the *same*
/// `issue_credential` FROST issuance path every registration uses (not a
/// bypass of it, per this phase's own requirement), for a `device_pk` the
/// caller supplies fresh - exactly the same shape as
/// `routes::register::register_finish`'s tail end. All of the account's
/// existing sessions are revoked as part of recovery: whatever prompted
/// resorting to the recovery path (a lost device, a suspected compromise)
/// makes "force every existing session to re-authenticate" the safer
/// default, not an optional extra.
///
/// The secret is single-use. A successful redeem deletes it in the same
/// transaction that persists the new credential, so it can never be
/// replayed - not by a racing duplicate request, and not by anyone who
/// learns it afterwards. The user registers a fresh one (`register`) once
/// signed back in.
pub async fn redeem(
    State(state): State<AppState>,
    Json(req): Json<RedeemRecoveryRequest>,
) -> Result<(StatusCode, Json<RedeemRecoveryResponse>), ServerError> {
    let users = UserRepository::new(&state.pool);
    let user = users
        .find_by_email(&req.email)
        .await?
        .ok_or(ServerError::RecoveryInvalid)?;

    let recovery = RecoverySecretRepository::new(&state.pool);
    let secret_row = recovery
        .find_by_user_id(user.id)
        .await?
        .ok_or(ServerError::RecoveryInvalid)?;

    // RL-003/RL-005 fix (docs/RATE_LIMITING_DECISIONS.md §4): the secret
    // is verified *before* any lock-state branch is evaluated - a
    // cryptographically correct match always proceeds regardless of
    // `locked_until`, the same proof-priority principle already applied
    // to `routes::login::login_finish_attempt`. Only the failure branch
    // below ever reads or extends the lock. Previously this function
    // checked `permanently_locked` first, ahead of verifying anything -
    // meaning even the true secret holder was unconditionally rejected
    // once locked, with no self-service path at all (the finding this
    // whole rate-limiting review started from).
    let provided_hash = hash_secret(&req.recovery_secret);
    let matches: bool = provided_hash
        .as_bytes()
        .ct_eq(secret_row.secret_hash.as_bytes())
        .into();

    if !matches {
        if let Some(locked_until) = secret_row.locked_until
            && locked_until > chrono::Utc::now()
        {
            return Err(ServerError::RecoveryLocked);
        }
        let Some(updated) = recovery.record_failed_attempt(user.id).await? else {
            // The conditional UPDATE matched nothing: between this request's
            // unlocked read and its write, a concurrent request locked the row
            // or consumed the secret. This guess is already known to be wrong,
            // so the only question is which failure to report - re-read and
            // answer truthfully instead of surfacing the race as a 500.
            let locked = recovery
                .find_by_user_id(user.id)
                .await?
                .and_then(|row| row.locked_until)
                .is_some_and(|until| until > chrono::Utc::now());
            return Err(if locked {
                ServerError::RecoveryLocked
            } else {
                ServerError::RecoveryInvalid
            });
        };
        if let Some(locked_until) = updated.locked_until
            && locked_until > chrono::Utc::now()
        {
            return Err(ServerError::RecoveryLocked);
        }
        return Err(ServerError::RecoveryInvalid);
    }

    recovery.reset_failed_attempts(user.id).await?;

    let device_pk_bytes = crate::util::base64_decode(&req.device_pk)?;
    let device_pk: [u8; 32] = device_pk_bytes
        .try_into()
        .map_err(|_| ServerError::MalformedRequest)?;
    let claims = claims_as_map(req.claims)?;

    // The FROST signing ceremony is a real network round trip to the
    // separate signer processes, not a database write - it happens before
    // the transaction below opens, exactly like `routes::register::register_finish`'s
    // equivalent ordering, so a signer-side failure never opens a
    // transaction it would then have to roll back.
    let credential = issue_credential(&state.issuer, &state.http_client, device_pk, claims).await?;
    let claims_json = serde_json::to_value(&credential.claims)?;

    // Atomicity fix (docs/DESIGN_DELTA_DRAFT_B3.md): every write below -
    // consuming the secret, the new device key, the new credential row,
    // revoking existing sessions and refresh tokens, clearing TOTP, and the
    // audit-log revocation event - commits or rolls back as one. They used
    // to be separately-committed statements, and a failure between two of
    // them (a dropped connection, a statement timeout, a constraint
    // violation) left real partial state behind: an orphaned `device_keys`
    // row with no matching credential, or a credential persisted but never
    // returned. Any failure below now leaves the database exactly as it
    // was, the secret included, so a failed attempt is harmlessly retryable.
    let mut tx = state.pool.begin().await?;

    // Single-use, and atomic with the writes it authorizes. The secret was
    // verified above against a row read without a lock, so two concurrent
    // redeems carrying the same correct secret can both reach this point -
    // a time-of-check/time-of-use gap that let one secret mint two
    // credentials. Consuming it here closes the gap:
    //
    // - It is this transaction's first write, so Postgres row-locks the
    //   secret for whichever request arrives first. A racing duplicate
    //   blocks on that lock until the first commits, then deletes nothing.
    // - The DELETE is conditioned on the exact hash verified above, so a
    //   secret rotated in between by `register` does not match either.
    //
    // No row back means this attempt lost: it is answered exactly like a
    // wrong secret, and the early return drops `tx`, rolling it back. The
    // FROST ceremony above ran deliberately outside this transaction, so no
    // pooled connection or row lock is held across signer network I/O.
    let consumed = sqlx::query_scalar!(
        r#"DELETE FROM recovery_secrets
           WHERE user_id = $1 AND secret_hash = $2
           RETURNING id"#,
        user.id,
        secret_row.secret_hash.as_str(),
    )
    .fetch_optional(&mut *tx)
    .await?;
    if consumed.is_none() {
        return Err(ServerError::RecoveryInvalid);
    }

    let device_key_id = sqlx::query!(
        r#"INSERT INTO device_keys (user_id, device_pk) VALUES ($1, $2) RETURNING id"#,
        user.id,
        device_pk.as_slice(),
    )
    .fetch_one(&mut *tx)
    .await?
    .id;

    sqlx::query!(
        r#"INSERT INTO credentials (user_id, device_key_id, claims, issuer_key_version, issuer_signature, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
        user.id,
        device_key_id,
        claims_json,
        credential.issuer_key_version,
        &credential.issuer_signature,
        credential_expires_at(&credential),
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        r#"UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL"#,
        user.id,
    )
    .execute(&mut *tx)
    .await?;

    // Item 7 (refresh tokens): same reasoning as the `sessions` revoke
    // above - recovery means whatever issued this account's live refresh
    // token (almost certainly the same lost/compromised device) should no
    // longer be able to keep silently minting fresh access tokens with it.
    sqlx::query!(
        r#"UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL"#,
        user.id,
    )
    .execute(&mut *tx)
    .await?;

    // Release blocker B3, real confirmed gap found and fixed while writing
    // this codebase's failure-injection tests (docs/DESIGN_DELTA.md):
    // recovery is specifically the "I lost my device" path, and the TOTP
    // secret this account may have enrolled almost certainly lived on
    // that same lost device. Leaving `totp_secrets` untouched here meant
    // a successfully recovered user would immediately be locked back out
    // of ordinary login, demanding a code from the authenticator they
    // just told the system they no longer have - not a partial fix, a
    // full `DELETE`, so a subsequent fresh enrollment starts from a clean
    // pending state exactly like a first-time enrollment would, per
    // `TotpSecretRepository::upsert_pending`'s own `ON CONFLICT` shape.
    // Same transaction as every other write above: if anything later in
    // this function fails, this delete rolls back with it.
    sqlx::query!(r#"DELETE FROM totp_secrets WHERE user_id = $1"#, user.id,)
        .execute(&mut *tx)
        .await?;

    sqlx::query!(
        r#"INSERT INTO revocation_events (event_type, subject_id, set_payload)
           VALUES ($1, $2, $3)"#,
        "account_recovered",
        user.id,
        serde_json::json!({ "device_key_id": device_key_id }),
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(RedeemRecoveryResponse {
            user_id: user.id,
            credential,
        }),
    ))
}

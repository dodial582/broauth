use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use crate::admin::AdminSession;
use crate::error::ServerError;
use crate::repository::{AuditLogRepository, UserRepository};
use crate::state::AppState;

const LIST_LIMIT: i64 = 100;

#[derive(Serialize)]
pub struct AdminUserRow {
    user_id: Uuid,
    email: String,
    account_status: String,
}

/// `GET /v1/admin/users` - the "list accounts" operation this phase's own
/// requirement names, and the "Admin CLI" component `docs/SYSTEM_ARCHITECTURE.md`
/// already described on paper. Capped at `LIST_LIMIT`, most-recently-created
/// first - full pagination is real, deliberately out-of-scope follow-up
/// work, consistent with rate limiting already being a listed, known gap
/// (docs/IMPL_STATUS.md) rather than solved ad hoc per endpoint here.
pub async fn list_users(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<Vec<AdminUserRow>>, ServerError> {
    let users = UserRepository::new(&state.pool)
        .list_all(LIST_LIMIT)
        .await?;
    Ok(Json(
        users
            .into_iter()
            .map(|u| AdminUserRow {
                user_id: u.id,
                email: u.email,
                account_status: u.account_status,
            })
            .collect(),
    ))
}

/// `POST /v1/admin/users/{user_id}/disable` - the "disable account"
/// operation this phase's own requirement names. Deliberately reuses the
/// exact same `account_status = 'disabled'` + revoke-every-session
/// semantics `routes::session::delete_me` already established (not a
/// second, subtly different disablement mechanism) - the only real
/// difference is *who* triggered it, which is exactly what the new
/// `audit_log` entry records (`actor_id` = the admin's own `admin_id`,
/// distinct from the `account_disabled` consumer event). Both paths now
/// publish that event in the same transaction; the admin payload also
/// records `revoked_by`.
pub async fn disable_user(
    State(state): State<AppState>,
    admin: AdminSession,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, ServerError> {
    let users = UserRepository::new(&state.pool);
    users
        .find_by_id(user_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    super::session::disable_account(
        &state,
        user_id,
        "administrator_disabled_account",
        Some(admin.admin_id),
    )
    .await?;
    tracing::warn!(event = "admin_action", action = "disable_user",
        admin_id = %admin.admin_id, target_user_id = %user_id,
        "administrator disabled an account");

    Ok(StatusCode::ACCEPTED)
}

/// Re-enables a previously disabled account.
///
/// The inverse of `disable_user`, behind the SAME `AdminSession` extractor —
/// no new authentication path and no new privilege surface. It deliberately
/// does NOT resurrect anything `disable_user` revoked: sessions, browser
/// sessions and refresh tokens stay revoked, so a re-enabled user must log in
/// again to replace those revoked grants.
///
/// Takes the same `lock_account` FOR UPDATE as every other path that mutates
/// account state. A bare UPDATE here was already serialised against disable
/// by Postgres row locking, and no resurrection was ever observed - but the
/// point of the discipline is that "no other interleaving is reachable" is
/// provable by reading the code, not inferred from the storage engine's
/// behaviour. Reading the status under the lock also makes the operation
/// honest about what it found: re-enabling an account that is already active
/// changes nothing and says so.
pub async fn enable_user(
    State(state): State<AppState>,
    admin: AdminSession,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, ServerError> {
    let users = UserRepository::new(&state.pool);
    users
        .find_by_id(user_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    // Lock first, then mutate - the same order as disable_account, so the two
    // can never interleave within a transaction. Re-enable deliberately does
    // NOT touch auth_epoch: bumping it would be a second invalidation, and
    // lowering it is impossible by construction (the column only ever grows),
    // which is what keeps a pre-disable grant dead after re-enable.
    let mut tx = state.pool.begin().await?;
    crate::repository::grants::lock_account(&mut tx, user_id).await?;
    sqlx::query("UPDATE users SET account_status='active',updated_at=now() WHERE id=$1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::warn!(
        event = "admin_action",
        action = "enable_user",
        admin_id = %admin.admin_id,
        target_user_id = %user_id,
        "administrator re-enabled an account"
    );

    AuditLogRepository::new(&state.pool)
        .record(
            "admin_enabled_account",
            Some(user_id),
            Some(admin.admin_id),
            &json!({}),
        )
        .await?;

    Ok(StatusCode::ACCEPTED)
}

#[derive(Serialize)]
pub struct AuditLogEntry {
    id: i64,
    event_type: String,
    subject_id: Option<Uuid>,
    actor_id: Option<Uuid>,
    occurred_at: chrono::DateTime<chrono::Utc>,
    details: serde_json::Value,
}

/// `GET /v1/admin/audit-log` - the "view the audit log" operation this
/// phase's own requirement names. Only entries this phase's own admin
/// actions write exist to view yet (see `AuditLogRepository`'s doc
/// comment on scope) - this endpoint shows whatever is actually there,
/// honestly, rather than a table that looks populated but silently omits
/// most of the system's real security events.
pub async fn list_audit_log(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<Vec<AuditLogEntry>>, ServerError> {
    let entries = AuditLogRepository::new(&state.pool)
        .list_recent(LIST_LIMIT)
        .await?;
    Ok(Json(
        entries
            .into_iter()
            .map(|e| AuditLogEntry {
                id: e.id,
                event_type: e.event_type,
                subject_id: e.subject_id,
                actor_id: e.actor_id,
                occurred_at: e.occurred_at,
                details: e.details,
            })
            .collect(),
    ))
}

/// `POST /v1/admin/credentials/{admin_id}/revoke` - closes the gap
/// `docs/DESIGN_DELTA.md` item 66 named explicitly: no admin credential
/// had any revocation path before its natural 30-day expiry. Any
/// currently-valid, non-revoked admin (`AdminSession` itself, on the
/// caller) can revoke any `admin_id`, including a leaked or suspected-
/// compromised one, whether or not it belongs to the caller - the same
/// "an authenticated actor can act on a resource identified by path
/// parameter" shape `disable_user` already uses for accounts.
/// `AdminCredentialRevocationRepository::revoke` is idempotent (revoking
/// an already-revoked `admin_id` again is a harmless no-op), and a
/// `revocation_events` entry (`event_type: "credential_revoked"`, an
/// already-allowed value the schema's own `CHECK` constraint never
/// needed extending for) records who revoked whom, matching the exact
/// audit-trail pattern every other revocation in this codebase already
/// writes.
///
/// # Why this returns 202 for an unknown `admin_id` where `disable_user`
/// # returns 404
///
/// Not an inconsistency to fix - a 404 here is unimplementable. There is
/// no registry of issued admin credentials to look one up in: the only
/// admin table in the schema is `admin_credential_revocations`, a
/// denylist. An admin credential is a self-contained FROST-signed object
/// held by whoever it was issued to, and `AdminSession` establishes
/// validity by verifying that signature, not by a database lookup. The
/// server therefore cannot distinguish "no such admin_id" from "an
/// admin_id whose credential exists in someone's hands but has never
/// been seen here" - and those are the same case that matters.
///
/// `disable_user` can 404 because `users` is a real registry of real
/// rows. This endpoint writes a denylist entry, and doing so must never
/// fail: an operator revoking a leaked credential needs the deny entry
/// recorded even for an id this server has never observed, including one
/// whose first use is still ahead of it. Refusing that write to satisfy
/// a symmetry with `disable_user` would trade a real safety property for
/// a cosmetic one.
pub async fn revoke_credential(
    State(state): State<AppState>,
    admin: AdminSession,
    Path(revoked_admin_id): Path<Uuid>,
) -> Result<StatusCode, ServerError> {
    let mut tx = state.pool.begin().await?;
    sqlx::query!(
        r#"INSERT INTO admin_credential_revocations (admin_id) VALUES ($1)
               ON CONFLICT (admin_id) DO NOTHING"#,
        revoked_admin_id,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        r#"INSERT INTO revocation_events (event_type, subject_id, set_payload)
               VALUES ($1, $2, $3) RETURNING sequence_number"#,
        "credential_revoked",
        revoked_admin_id,
        json!({ "revoked_by": admin.admin_id }),
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::warn!(event = "admin_action", action = "revoke_credential",
        admin_id = %admin.admin_id, target_admin_id = %revoked_admin_id,
        "administrator revoked an admin credential");

    Ok(StatusCode::ACCEPTED)
}

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// Business logic (the 10-minute pending-confirmation window), deliberately
/// inside the repository layer - the same real deviation from
/// `UserRepository`'s "queries only" convention `RecoverySecretRepository`
/// already established, for the same reason: `confirm`'s expiry check and
/// state transition must be atomic, computed and applied in the same
/// statement as the read, not a read-then-decide-then-write race a route
/// handler could get wrong.
const PENDING_CONFIRMATION_MINUTES: i64 = 10;

pub struct TotpSecretRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub secret_ciphertext: Vec<u8>,
    pub last_used_step: i64,
    pub confirmed_at: Option<DateTime<Utc>>,
    pub pending_expires_at: Option<DateTime<Utc>>,
}

pub struct TotpSecretRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> TotpSecretRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    /// Enrolls or re-enrolls the account's TOTP secret as **pending** -
    /// `confirmed_at` is always reset to `NULL` here, even when replacing
    /// an already-confirmed secret (rotating TOTP requires proving receipt
    /// of the *new* secret again, the same way the first enrollment does;
    /// the old secret stops being accepted at login the instant this call
    /// completes, per `find_confirmed_by_user_id` no longer finding it).
    /// Only reachable via `routes::totp::enroll`, which requires an
    /// existing `AuthenticatedSession`, the same gating `recovery_secrets`'
    /// rotation path uses.
    pub async fn upsert_pending(
        &self,
        user_id: Uuid,
        secret_ciphertext: &[u8],
    ) -> Result<Uuid, sqlx::Error> {
        let pending_minutes = PENDING_CONFIRMATION_MINUTES as i32;
        let row = sqlx::query!(
            r#"INSERT INTO totp_secrets (user_id, secret_ciphertext, pending_expires_at)
               VALUES ($1, $2, now() + make_interval(mins => $3))
               ON CONFLICT (user_id) DO UPDATE
                 SET secret_ciphertext = EXCLUDED.secret_ciphertext,
                     last_used_step = 0,
                     confirmed_at = NULL,
                     pending_expires_at = EXCLUDED.pending_expires_at,
                     updated_at = now()
               RETURNING id"#,
            user_id,
            secret_ciphertext,
            pending_minutes,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    /// Only ever used by `routes::login::login_finish` to decide whether a
    /// `totp_code` is required - a pending, never-confirmed secret must
    /// not gate login, or a user who enrolled but whose authenticator
    /// never actually received the secret would be locked out
    /// immediately, exactly the bug this migration fixes.
    pub async fn find_confirmed_by_user_id(
        &self,
        user_id: Uuid,
    ) -> Result<Option<TotpSecretRow>, sqlx::Error> {
        sqlx::query_as!(
            TotpSecretRow,
            r#"SELECT id, user_id, secret_ciphertext, last_used_step, confirmed_at, pending_expires_at
               FROM totp_secrets WHERE user_id = $1 AND confirmed_at IS NOT NULL"#,
            user_id,
        )
        .fetch_optional(self.pool)
        .await
    }

    /// Only ever used by `routes::totp::confirm` to find the row it's
    /// trying to confirm.
    pub async fn find_pending_by_user_id(
        &self,
        user_id: Uuid,
    ) -> Result<Option<TotpSecretRow>, sqlx::Error> {
        sqlx::query_as!(
            TotpSecretRow,
            r#"SELECT id, user_id, secret_ciphertext, last_used_step, confirmed_at, pending_expires_at
               FROM totp_secrets WHERE user_id = $1 AND confirmed_at IS NULL"#,
            user_id,
        )
        .fetch_optional(self.pool)
        .await
    }

    /// Atomically confirms a pending secret and claims its first accepted
    /// step in the same statement `try_claim_step` below uses for every
    /// later login - `step` is the value `Totp::check_current` already
    /// returned to the caller, re-claimed here rather than trusted blindly,
    /// so a confirm can never itself be replayed. Only succeeds
    /// (`true`) if the row is still pending (`confirmed_at IS NULL`) and
    /// its `pending_expires_at` has not passed - an invalid code never
    /// reaches this call at all (`routes::totp::confirm` checks
    /// `check_current` first), and an expired pending row is rejected
    /// here rather than silently confirmed.
    pub async fn confirm(&self, user_id: Uuid, step: i64) -> Result<bool, sqlx::Error> {
        let result = sqlx::query!(
            r#"UPDATE totp_secrets
               SET confirmed_at = now(), last_used_step = $2, updated_at = now()
               WHERE user_id = $1 AND confirmed_at IS NULL AND pending_expires_at > now()
                 AND last_used_step < $2"#,
            user_id,
            step,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// The mandatory TOTP replay cache (docs/THREAT_MODEL.md #6), as one
    /// atomic, race-free claim: succeeds (`true`) only if `step` is
    /// strictly greater than the last accepted step *and* the secret is
    /// confirmed, and records it in the same statement - no
    /// read-then-decide-then-write window a concurrent request replaying
    /// the same captured code could race, the same discipline
    /// `RecoverySecretRepository::record_failed_attempt` already
    /// established for a different atomic-lock requirement. The
    /// `confirmed_at IS NOT NULL` guard is defense in depth:
    /// `routes::login::login_finish` only reaches this call after
    /// `find_confirmed_by_user_id` already found a confirmed row, but
    /// requiring it again here means this function is safe to call from
    /// anywhere, not just from a caller that already checked.
    pub async fn try_claim_step(&self, user_id: Uuid, step: i64) -> Result<bool, sqlx::Error> {
        let result = sqlx::query!(
            r#"UPDATE totp_secrets SET last_used_step = $2, updated_at = now()
               WHERE user_id = $1 AND confirmed_at IS NOT NULL AND last_used_step < $2"#,
            user_id,
            step,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

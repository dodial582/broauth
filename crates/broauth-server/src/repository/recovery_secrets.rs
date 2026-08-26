use sqlx::PgPool;
use uuid::Uuid;

/// Business logic (the attempt threshold), deliberately *inside* the
/// repository layer here - a real, deliberate deviation from every other
/// repository in this crate (`UserRepository`'s own doc comment says
/// "queries only... lockout thresholds, etc. live in the route handlers").
/// Permanent lockout must be atomic and impossible to bypass through a
/// route-handler bug: `record_failed_attempt` computes and applies the
/// lock in the *same* `UPDATE` statement that increments the counter, so
/// there is no read-then-decide-then-write window a concurrent request
/// could race. Login's temporary lockout tolerates that looser shape
/// because a temporary lock that's off-by-one-attempt self-corrects on
/// its own after `LOCKOUT_DURATION_SECONDS`; a permanent lock that's
/// off-by-one-attempt does not self-correct, ever - see
/// `docs/DESIGN_DELTA.md`'s recovery-secret entry for the full reasoning.
const MAX_RECOVERY_ATTEMPTS: i32 = 5;

pub struct RecoverySecretRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub secret_hash: String,
    pub failed_attempts: i32,
    pub permanently_locked: bool,
}

pub struct RecoverySecretRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> RecoverySecretRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    /// Registers or rotates the account's one recovery secret. Only
    /// reachable via `routes::recovery::register`, which requires an
    /// existing `AuthenticatedSession` - a permanently-locked-out user has
    /// no such session, so this is a real rotation path for a user who
    /// still has access, not a way to route around a permanent lock via a
    /// fresh row.
    pub async fn upsert(&self, user_id: Uuid, secret_hash: &str) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO recovery_secrets (user_id, secret_hash)
               VALUES ($1, $2)
               ON CONFLICT (user_id) DO UPDATE
                 SET secret_hash = EXCLUDED.secret_hash,
                     failed_attempts = 0,
                     permanently_locked = FALSE,
                     updated_at = now()
               RETURNING id"#,
            user_id,
            secret_hash,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    pub async fn find_by_user_id(
        &self,
        user_id: Uuid,
    ) -> Result<Option<RecoverySecretRow>, sqlx::Error> {
        sqlx::query_as!(
            RecoverySecretRow,
            r#"SELECT id, user_id, secret_hash, failed_attempts, permanently_locked
               FROM recovery_secrets WHERE user_id = $1"#,
            user_id,
        )
        .fetch_optional(self.pool)
        .await
    }

    /// Atomically increments the failed-attempt counter and, in the same
    /// statement, permanently locks the row once `MAX_RECOVERY_ATTEMPTS`
    /// is reached - `permanently_locked = (failed_attempts + 1 >= N)` is
    /// computed from the *post-increment* value inside the `UPDATE`
    /// itself, not read back and re-decided in a second round trip. A
    /// no-op (`0` rows affected) if the row is already permanently
    /// locked, since once locked no further write to this row's counters
    /// is meaningful; the caller (`routes::recovery::redeem`) checks
    /// `permanently_locked` up front and never reaches this call for an
    /// already-locked row.
    pub async fn record_failed_attempt(
        &self,
        user_id: Uuid,
    ) -> Result<RecoverySecretRow, sqlx::Error> {
        sqlx::query_as!(
            RecoverySecretRow,
            r#"UPDATE recovery_secrets
               SET failed_attempts = failed_attempts + 1,
                   permanently_locked = (failed_attempts + 1 >= $2),
                   updated_at = now()
               WHERE user_id = $1 AND permanently_locked = FALSE
               RETURNING id, user_id, secret_hash, failed_attempts, permanently_locked"#,
            user_id,
            MAX_RECOVERY_ATTEMPTS,
        )
        .fetch_one(self.pool)
        .await
    }

    /// Resets the counter on a successful redemption. Never touches
    /// `permanently_locked` - a row that reached the permanent lock stays
    /// locked even if, hypothetically, a later call presented the correct
    /// secret; this function is simply never called for a row already in
    /// that state (`routes::recovery::redeem` checks first).
    pub async fn reset_failed_attempts(&self, user_id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query!(
            r#"UPDATE recovery_secrets SET failed_attempts = 0, updated_at = now()
               WHERE user_id = $1"#,
            user_id,
        )
        .execute(self.pool)
        .await?;
        Ok(())
    }
}

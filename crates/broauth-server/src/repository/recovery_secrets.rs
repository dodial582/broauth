use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// Business logic (the attempt threshold and lock duration), deliberately
/// *inside* the repository layer here - a real, deliberate deviation from
/// every other repository in this crate (`UserRepository`'s own doc
/// comment says "queries only... lockout thresholds, etc. live in the
/// route handlers"). The lock must be atomic and impossible to bypass
/// through a route-handler bug: `record_failed_attempt` computes and
/// applies it in the *same* `UPDATE` statement that increments the
/// counter, so there is no read-then-decide-then-write window a
/// concurrent request could race.
const MAX_RECOVERY_ATTEMPTS: i32 = 5;
/// Same duration as login's `LOCKOUT_DURATION_SECONDS` - a placeholder
/// pending real security-posture guidance on whether recovery, given its
/// higher-stakes nature (full re-issuance of a credential), should use a
/// longer window (docs/RATE_LIMITING_DECISIONS.md §7 unresolved question
/// 4). Kept equal to login's for now rather than inventing an
/// unreviewed number.
const LOCKOUT_DURATION_SECONDS: i64 = 900;

pub struct RecoverySecretRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub secret_hash: String,
    pub failed_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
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
    /// existing `AuthenticatedSession` - someone currently locked out has
    /// no such session, so this is a real rotation path for a user who
    /// still has access, not a way to route around an active lock via a
    /// fresh row.
    pub async fn upsert(&self, user_id: Uuid, secret_hash: &str) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO recovery_secrets (user_id, secret_hash)
               VALUES ($1, $2)
               ON CONFLICT (user_id) DO UPDATE
                 SET secret_hash = EXCLUDED.secret_hash,
                     failed_attempts = 0,
                     locked_until = NULL,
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
            r#"SELECT id, user_id, secret_hash, failed_attempts, locked_until
               FROM recovery_secrets WHERE user_id = $1"#,
            user_id,
        )
        .fetch_optional(self.pool)
        .await
    }

    /// Atomically increments the failed-attempt counter and, in the same
    /// statement, sets a time-boxed lock once `MAX_RECOVERY_ATTEMPTS` is
    /// reached - `locked_until` is computed from the *post-increment*
    /// value inside the `UPDATE` itself, not read back and re-decided in
    /// a second round trip. A no-op (`0` rows affected -> `RowNotFound`)
    /// if the row is currently locked (`locked_until` still in the
    /// future), since a further failed guess against an already-locked
    /// row has nothing new to record; the caller (`routes::recovery::redeem`)
    /// checks the row's current lock state up front and never reaches
    /// this call for a currently-locked row.
    /// Records one wrong guess and returns the updated row - or `None` when
    /// the conditional UPDATE matched nothing. That happens under concurrency:
    /// between the caller's unlocked read and this write, another request
    /// locked the row, or a successful redeem consumed it. It used to be
    /// `fetch_one`, which turned that race into `RowNotFound` and a 500.
    pub async fn record_failed_attempt(
        &self,
        user_id: Uuid,
    ) -> Result<Option<RecoverySecretRow>, sqlx::Error> {
        let candidate_locked_until =
            Utc::now() + chrono::Duration::seconds(LOCKOUT_DURATION_SECONDS);
        sqlx::query_as!(
            RecoverySecretRow,
            r#"UPDATE recovery_secrets
               SET failed_attempts = failed_attempts + 1,
                   locked_until = CASE WHEN failed_attempts + 1 >= $2
                                        THEN $3
                                        ELSE locked_until
                                   END,
                   updated_at = now()
               WHERE user_id = $1 AND (locked_until IS NULL OR locked_until <= now())
               RETURNING id, user_id, secret_hash, failed_attempts, locked_until"#,
            user_id,
            MAX_RECOVERY_ATTEMPTS,
            candidate_locked_until,
        )
        .fetch_optional(self.pool)
        .await
    }

    /// Resets the counter and clears the lock on a successful redemption -
    /// called only when the presented secret has *already* been verified
    /// correct (`routes::recovery::redeem`'s own ordering), regardless of
    /// whatever lock state existed beforehand: a cryptographically valid
    /// secret is only ever producible by the true holder (RL-003,
    /// docs/RATE_LIMITING_SECURITY_MODEL.md §5/§6), so honoring it
    /// unconditionally introduces no new capability for anyone else.
    pub async fn reset_failed_attempts(&self, user_id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query!(
            r#"UPDATE recovery_secrets SET failed_attempts = 0, locked_until = NULL, updated_at = now()
               WHERE user_id = $1"#,
            user_id,
        )
        .execute(self.pool)
        .await?;
        Ok(())
    }
}

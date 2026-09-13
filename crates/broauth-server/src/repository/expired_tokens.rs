//! Deletes token rows long past their expiry, so these tables stop growing
//! without bound.
//!
//! `sessions`, `refresh_tokens`, `authorization_codes` and `browser_sessions`
//! gain a row for every login, refresh, authorization and browser sign-in, and
//! nothing ever deleted one. An expired row authorizes nothing - every lookup
//! already requires `expires_at > now()` - so past a retention window it is
//! only growth.
//!
//! **What is kept.** The audit trail lives in `revocation_events` and
//! `audit_log`, and neither holds a foreign key into these tables: a
//! revocation event records the subject's id as plain data, so it outlives
//! the row it revoked. Nothing references these four tables at all, so a
//! delete cascades nowhere. What is lost is the expired row itself - when a
//! token was issued, to which key and client - once it is more than
//! [`EXPIRED_TOKEN_RETENTION_SECONDS`] past expiry.
use sqlx::PgPool;

/// How long an expired token row is kept before deletion: seven days. Long
/// enough to answer "was this token issued, when, and to which key?" during
/// an incident investigation; past that, only growth.
pub const EXPIRED_TOKEN_RETENTION_SECONDS: i64 = 7 * 24 * 3600;

/// Most rows one delete statement removes. A single unbatched statement over
/// a large backlog - load testing has put over a million rows in `sessions`
/// (docs/PRODUCT_READINESS.md) - would hold its locks and write-ahead log for
/// its whole duration.
pub const EXPIRED_TOKEN_DELETE_BATCH: i64 = 5_000;

/// Most batches per table per sweep. A backlog drains over successive sweeps
/// instead of one sweep running unbounded.
pub const EXPIRED_TOKEN_MAX_BATCHES_PER_TICK: u32 = 20;

/// The tables the sweep ages out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiredTokenTable {
    Sessions,
    RefreshTokens,
    AuthorizationCodes,
    BrowserSessions,
}

impl ExpiredTokenTable {
    pub const ALL: [Self; 4] = [
        Self::Sessions,
        Self::RefreshTokens,
        Self::AuthorizationCodes,
        Self::BrowserSessions,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Sessions => "sessions",
            Self::RefreshTokens => "refresh_tokens",
            Self::AuthorizationCodes => "authorization_codes",
            Self::BrowserSessions => "browser_sessions",
        }
    }
}

pub struct ExpiredTokenRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> ExpiredTokenRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    /// Deletes up to `batch` rows from `table` that expired more than
    /// `retention_seconds` ago, and returns how many went.
    ///
    /// `FOR UPDATE SKIP LOCKED` in the selection: rows another transaction
    /// holds - a concurrent sweep on another replica, or a revocation touching
    /// an expired session - are skipped rather than waited on, so the sweep
    /// never blocks live work and two replicas never contend.
    pub async fn delete_expired_batch(
        &self,
        table: ExpiredTokenTable,
        retention_seconds: i64,
        batch: i64,
    ) -> Result<u64, sqlx::Error> {
        let retention = retention_seconds as f64;
        let result = match table {
            ExpiredTokenTable::Sessions => {
                sqlx::query!(
                    r#"DELETE FROM sessions WHERE id IN (
                           SELECT id FROM sessions
                           WHERE expires_at < now() - (interval '1 second' * $1::float8)
                           LIMIT $2 FOR UPDATE SKIP LOCKED)"#,
                    retention,
                    batch,
                )
                .execute(self.pool)
                .await?
            }
            ExpiredTokenTable::RefreshTokens => {
                sqlx::query!(
                    r#"DELETE FROM refresh_tokens WHERE id IN (
                           SELECT id FROM refresh_tokens
                           WHERE expires_at < now() - (interval '1 second' * $1::float8)
                           LIMIT $2 FOR UPDATE SKIP LOCKED)"#,
                    retention,
                    batch,
                )
                .execute(self.pool)
                .await?
            }
            ExpiredTokenTable::AuthorizationCodes => {
                sqlx::query!(
                    r#"DELETE FROM authorization_codes WHERE code IN (
                           SELECT code FROM authorization_codes
                           WHERE expires_at < now() - (interval '1 second' * $1::float8)
                           LIMIT $2 FOR UPDATE SKIP LOCKED)"#,
                    retention,
                    batch,
                )
                .execute(self.pool)
                .await?
            }
            ExpiredTokenTable::BrowserSessions => {
                sqlx::query!(
                    r#"DELETE FROM browser_sessions WHERE id IN (
                           SELECT id FROM browser_sessions
                           WHERE expires_at < now() - (interval '1 second' * $1::float8)
                           LIMIT $2 FOR UPDATE SKIP LOCKED)"#,
                    retention,
                    batch,
                )
                .execute(self.pool)
                .await?
            }
        };
        Ok(result.rows_affected())
    }
}

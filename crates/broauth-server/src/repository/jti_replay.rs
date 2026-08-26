use sqlx::PgPool;

/// Replaces the in-process `JtiReplayCache` (docs/AUDIT_NOTES.md's
/// broauth-server section, consolidated gap list item 8) so replay
/// protection is shared across every `broauth-server` instance, not
/// reset per-process.
pub struct JtiReplayRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> JtiReplayRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    /// Returns `true` and records `jti` if this is the first time it has
    /// been seen; `false` (does not record again) if it is a replay.
    /// Atomic - `INSERT ... ON CONFLICT DO NOTHING` never races with a
    /// concurrent call for the same `jti`, on this instance or any other
    /// sharing this database.
    pub async fn check_and_record(&self, jti: &str) -> Result<bool, sqlx::Error> {
        let result = sqlx::query!(
            r#"INSERT INTO dpop_jti_replay (jti) VALUES ($1) ON CONFLICT (jti) DO NOTHING"#,
            jti,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Deletes every row older than `retention_seconds` and returns how
    /// many were removed. Safe to call at any retention value the caller
    /// chooses, but only *meaningful* at `AppState::dpop_validity_seconds`
    /// specifically (docs/DESIGN_DELTA.md's pruning entry has the full
    /// argument): a row older than that window can never again pass
    /// `dpop::verify_fresh_dpop_proof`'s own freshness check regardless of
    /// whether it still exists in this table, so deleting it destroys no
    /// real replay protection.
    ///
    /// Binds `retention_seconds` as `float8` and multiplies against a
    /// literal one-second interval, rather than `make_interval(secs => ...)`,
    /// deliberately avoiding the pitfall a real BUG 1 fix earlier in this
    /// project's history already hit once (`docs/DESIGN_DELTA.md` item 72):
    /// `make_interval`'s named arguments are `int`-typed, not `bigint`/`f64`,
    /// and binding the wrong numeric type there previously caused a real
    /// runtime 500. `interval * float8` has no such int-only constraint,
    /// and `repository::rate_limit_counters::RateLimitRepository` already
    /// proves this exact `f64`-into-Postgres binding pattern works.
    pub async fn prune_older_than(&self, retention_seconds: i64) -> Result<u64, sqlx::Error> {
        let result = sqlx::query!(
            r#"DELETE FROM dpop_jti_replay
               WHERE seen_at < now() - (interval '1 second' * $1::float8)"#,
            retention_seconds as f64,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

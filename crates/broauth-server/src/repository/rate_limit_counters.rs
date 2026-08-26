use sqlx::PgPool;

/// Replaces `tower::limit::RateLimitLayer`'s in-process counter state
/// (docs/DESIGN_DELTA.md's rate-limiting entries) so every
/// `broauth-server` instance enforces one shared budget per bucket, not
/// an independent one each.
pub struct RateLimitRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> RateLimitRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    /// Atomically increments `bucket`'s counter for the fixed window
    /// `window_seconds` wide that contains the current moment, and
    /// returns the post-increment count - the caller compares this
    /// against its own limit. `window_start` is computed here, in SQL,
    /// as `now()` floor-divided by `window_seconds` and aligned to the
    /// Unix epoch, so every instance computes the identical window
    /// boundary for the same real moment without any explicit
    /// coordination between them.
    pub async fn increment_and_get(
        &self,
        bucket: &str,
        window_seconds: i64,
    ) -> Result<i64, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO rate_limit_counters (bucket, window_start, count)
               VALUES (
                   $1,
                   to_timestamp(floor(extract(epoch FROM now()) / $2::float8) * $2::float8),
                   1
               )
               ON CONFLICT (bucket, window_start) DO UPDATE
                 SET count = rate_limit_counters.count + 1
               RETURNING count"#,
            bucket,
            window_seconds as f64,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.count)
    }
}

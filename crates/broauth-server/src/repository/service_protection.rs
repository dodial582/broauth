use sqlx::{PgConnection, PgPool};

/// The service-protection layer's storage (docs/RATE_LIMITING_DECISIONS.md
/// revision 2 §2/§3) - a continuous-refill token bucket per resource
/// class, replacing the old `"...:global"` fixed-window bucket in
/// `rate_limit_counters` (docs/RATE_LIMITING_SECURITY_MODEL.md RL-002).
pub struct ServiceProtectionRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> ServiceProtectionRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    /// Atomically refills `resource_class`'s bucket for the elapsed time
    /// since its last touch (capped at `capacity`), then consumes one
    /// token *only if* at least one is available - a single `UPDATE ...
    /// FROM (refill computed once, in a CTE) ... RETURNING` statement, so
    /// there is no read-then-decide-then-write window a concurrent caller
    /// could race, and no intermediate negative-token state to reason
    /// about (an earlier version of this function used a
    /// decrement-then-compensate-if-rejected shape specifically to avoid
    /// a second round trip; reworked to this CTE form instead, since a
    /// single unconditional statement that cannot go negative is easier
    /// to prove correct than one that can and relies on a second
    /// statement to restore it - matching this task's own instruction not
    /// to optimize away round trips before correctness is established).
    ///
    /// The bucket row is created, at full capacity, on first use for a
    /// given `resource_class` - an idempotent `INSERT ... ON CONFLICT DO
    /// NOTHING` ahead of the real atomic update; racing this
    /// initialization is harmless; whichever concurrent caller's insert
    /// wins, every caller converges on the same "row exists" state before
    /// the real consume attempt runs.
    pub async fn try_consume(
        &self,
        resource_class: &str,
        capacity: f64,
        refill_per_second: f64,
    ) -> Result<bool, sqlx::Error> {
        let mut conn = self.pool.acquire().await?;
        Self::try_consume_on(&mut conn, resource_class, capacity, refill_per_second).await
    }

    /// `try_consume` on a caller-supplied connection. Production passes a
    /// pooled autocommit connection, so each statement sees its own `now()`
    /// exactly as before. A test may pass a connection inside an open
    /// transaction, where Postgres freezes `now()` at the transaction's start:
    /// that is how the refill arithmetic is checked deterministically, with no
    /// wall-clock time leaking in between statements (DESIGN_DELTA #175).
    pub async fn try_consume_on(
        conn: &mut PgConnection,
        resource_class: &str,
        capacity: f64,
        refill_per_second: f64,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query!(
            r#"INSERT INTO service_protection_buckets (resource_class, tokens, updated_at)
               VALUES ($1, $2, now())
               ON CONFLICT (resource_class) DO NOTHING"#,
            resource_class,
            capacity,
        )
        .execute(&mut *conn)
        .await?;

        let row = sqlx::query!(
            r#"WITH refilled AS (
                   SELECT resource_class,
                          LEAST(
                              $2::float8,
                              tokens + extract(epoch FROM (now() - updated_at)) * $3::float8
                          ) AS available
                   FROM service_protection_buckets
                   WHERE resource_class = $1
                   FOR UPDATE
               )
               UPDATE service_protection_buckets AS b
               SET tokens = CASE WHEN refilled.available >= 1.0
                                  THEN refilled.available - 1.0
                                  ELSE refilled.available
                             END,
                   updated_at = now()
               FROM refilled
               WHERE b.resource_class = refilled.resource_class
               RETURNING (refilled.available >= 1.0) AS "admitted!""#,
            resource_class,
            capacity,
            refill_per_second,
        )
        .fetch_one(&mut *conn)
        .await?;

        Ok(row.admitted)
    }
}

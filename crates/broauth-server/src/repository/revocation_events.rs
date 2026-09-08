use sqlx::PgPool;
use uuid::Uuid;

/// One row of the `?since=` feed. `set_payload` is deliberately absent: a
/// consumer needs to know *that* a subject was revoked and when, not the full
/// Security Event Token, and the feed's whole disclosure surface is what it
/// returns.
pub struct RevocationEventRow {
    pub sequence_number: i64,
    pub event_type: String,
    pub subject_id: Uuid,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
}

pub struct RevocationEventRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> RevocationEventRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn record(
        &self,
        event_type: &str,
        subject_id: Uuid,
        set_payload: &serde_json::Value,
    ) -> Result<i64, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO revocation_events (event_type, subject_id, set_payload)
               VALUES ($1, $2, $3) RETURNING sequence_number"#,
            event_type,
            subject_id,
            set_payload,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.sequence_number)
    }

    /// Events strictly after `since`, oldest first, at most `limit`.
    ///
    /// `sequence_number` is a `BIGSERIAL` and therefore **monotonic but not
    /// contiguous** - a rolled-back transaction consumes a value that no row
    /// ever carries. Consumers must treat the cursor as opaque and must not
    /// infer loss from a gap.
    pub async fn since(
        &self,
        since: i64,
        limit: i64,
    ) -> Result<Vec<RevocationEventRow>, sqlx::Error> {
        sqlx::query_as!(
            RevocationEventRow,
            r#"SELECT sequence_number, event_type, subject_id, occurred_at
               FROM revocation_events
               WHERE sequence_number > $1
               ORDER BY sequence_number ASC
               LIMIT $2"#,
            since,
            limit,
        )
        .fetch_all(self.pool)
        .await
    }

    /// Deletes `session_superseded` rows older than `retention_seconds`.
    ///
    /// **Only that event type.** This table is an append-only SSF-style
    /// publication and audit trail, and what "delete" means against it is an
    /// open question with possible retention obligations
    /// (docs/DESIGN_SUMMARY.md item 5). `session_superseded` records a token
    /// rotation, not a security event, and is the only reason the table grows
    /// without bound - ~27.8 rows/s, ~2.4M/day, at the documented 100k
    /// target. Every security revocation type is retained forever.
    pub async fn prune_supersessions_older_than(
        &self,
        retention_seconds: i64,
    ) -> Result<u64, sqlx::Error> {
        let result = sqlx::query!(
            r#"DELETE FROM revocation_events
               WHERE event_type = 'session_superseded'
                 AND occurred_at < now() - make_interval(secs => $1::double precision)"#,
            retention_seconds as f64,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// `(oldest, newest)` sequence numbers currently in the table, or `None`
    /// when it is empty. Used to tell a consumer whether its cursor is still
    /// inside the retained window and whether it is ahead of the feed.
    pub async fn bounds(&self) -> Result<Option<(i64, i64)>, sqlx::Error> {
        let row = sqlx::query!(
            r#"SELECT MIN(sequence_number) AS "min", MAX(sequence_number) AS "max"
               FROM revocation_events"#
        )
        .fetch_one(self.pool)
        .await?;
        Ok(match (row.min, row.max) {
            (Some(a), Some(b)) => Some((a, b)),
            _ => None,
        })
    }
}

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

pub struct SessionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub dpop_jkt: String,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub struct SessionRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> SessionRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(
        &self,
        user_id: Uuid,
        dpop_jkt: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO sessions (user_id, dpop_jkt, expires_at) VALUES ($1, $2, $3) RETURNING id"#,
            user_id,
            dpop_jkt,
            expires_at,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    /// Only ever returns a row that is both unrevoked and unexpired - this is
    /// the DPoP middleware's session lookup, so an expired-but-not-yet-
    /// garbage-collected row must never be treated as authenticating.
    pub async fn find_active_by_jkt(&self, jkt: &str) -> Result<Option<SessionRow>, sqlx::Error> {
        sqlx::query_as!(
            SessionRow,
            r#"SELECT id, user_id, dpop_jkt, expires_at, revoked_at FROM sessions
               WHERE dpop_jkt = $1 AND revoked_at IS NULL AND expires_at > now()"#,
            jkt,
        )
        .fetch_optional(self.pool)
        .await
    }

    pub async fn revoke(&self, id: Uuid) -> Result<u64, sqlx::Error> {
        let result = sqlx::query!(
            r#"UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL"#,
            id,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    pub async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, sqlx::Error> {
        let result = sqlx::query!(
            r#"UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL"#,
            user_id,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Live count of active (unrevoked, unexpired) sessions - the same
    /// predicate `find_active_by_jkt` uses, minus the `dpop_jkt` filter.
    /// Used only by `GET /metrics`' `active_sessions_total` gauge
    /// (`metrics::ACTIVE_SESSIONS_TOTAL`), queried fresh at every scrape
    /// rather than tracked as an in-process counter - see that gauge's own
    /// doc comment for why.
    pub async fn count_active(&self) -> Result<i64, sqlx::Error> {
        let row = sqlx::query!(
            r#"SELECT COUNT(*) AS "count!" FROM sessions WHERE revoked_at IS NULL AND expires_at > now()"#
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.count)
    }
}

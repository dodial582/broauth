use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

pub struct BrowserSessionRow {
    pub user_id: Uuid,
}

pub struct BrowserSessionRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> BrowserSessionRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(
        &self,
        user_id: Uuid,
        expires_at: DateTime<Utc>,
    ) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO browser_sessions (user_id, expires_at) VALUES ($1, $2) RETURNING id"#,
            user_id,
            expires_at,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    /// Only ever returns a row that is still unexpired - the same
    /// unexpired-only contract `SessionRepository::find_active_by_jkt`
    /// already follows for the DPoP-bound session table.
    pub async fn find_active(&self, id: Uuid) -> Result<Option<BrowserSessionRow>, sqlx::Error> {
        sqlx::query_as!(
            BrowserSessionRow,
            r#"SELECT user_id FROM browser_sessions WHERE id = $1 AND expires_at > now()"#,
            id,
        )
        .fetch_optional(self.pool)
        .await
    }
}

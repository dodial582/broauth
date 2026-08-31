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
    /// unexpired-only contract `SessionRepository::find_active_by_id`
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

    /// Real, live-discovered gap, closed here: this repository had no way
    /// to invalidate a row at all before this method existed - `disable_user`/
    /// `delete_me` revoked every `sessions` row but a live `broauth_session`
    /// cookie kept working regardless, since `/v1/oidc/authorize`'s cookie
    /// fast-path only ever checked `expires_at`, never `account_status`.
    /// Deletes rather than soft-revokes (no `revoked_at` column exists on
    /// this table, unlike `sessions` - this table's own migration
    /// comment already describes it as "a deliberate, second, *weaker*
    /// session concept" with no other consumer that would need a
    /// still-present-but-revoked row for audit purposes).
    pub async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, sqlx::Error> {
        let result = sqlx::query!(
            r#"DELETE FROM browser_sessions WHERE user_id = $1"#,
            user_id
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

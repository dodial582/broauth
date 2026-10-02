use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(sqlx::FromRow)]
pub struct UserRow {
    pub auth_epoch: i64,
    pub id: Uuid,
    pub email: String,
    pub opaque_envelope: Vec<u8>,
    pub account_status: String,
    pub failed_login_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
}

/// Queries only - no business logic (lockout thresholds, etc. live in the
/// route handlers that call these, per this task's own build-order
/// instruction).
pub struct UserRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> UserRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, email: &str, opaque_envelope: &[u8]) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO users (email, opaque_envelope) VALUES ($1, $2) RETURNING id"#,
            email,
            opaque_envelope,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    pub async fn find_by_email(&self, email: &str) -> Result<Option<UserRow>, sqlx::Error> {
        sqlx::query_as::<_, UserRow>(
            "SELECT id,email,opaque_envelope,account_status,failed_login_attempts,locked_until,auth_epoch FROM users WHERE email = $1",
        ).bind(email)
        .fetch_optional(self.pool)
        .await
    }

    pub async fn find_by_id(&self, id: Uuid) -> Result<Option<UserRow>, sqlx::Error> {
        sqlx::query_as::<_, UserRow>(
            "SELECT id,email,opaque_envelope,account_status,failed_login_attempts,locked_until,auth_epoch FROM users WHERE id = $1",
        ).bind(id)
        .fetch_optional(self.pool)
        .await
    }

    pub async fn increment_failed_login_attempts(&self, id: Uuid) -> Result<i32, sqlx::Error> {
        let row = sqlx::query!(
            r#"UPDATE users SET failed_login_attempts = failed_login_attempts + 1, updated_at = now()
               WHERE id = $1 RETURNING failed_login_attempts"#,
            id,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.failed_login_attempts)
    }

    pub async fn set_locked_until(
        &self,
        id: Uuid,
        locked_until: DateTime<Utc>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query!(
            r#"UPDATE users SET locked_until = $2, updated_at = now() WHERE id = $1"#,
            id,
            locked_until,
        )
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// Sets `account_status` with NO user lock held.
    ///
    /// Test fixtures only. Every production path that changes account state
    /// takes `grants::lock_account` FOR UPDATE first and mutates inside that
    /// transaction (`routes/session.rs::disable_account`,
    /// `routes/admin.rs::enable_user`), so that the ordering against
    /// concurrent issuance is provable from the code rather than inferred
    /// from row-locking behaviour. Do not call this from a route.
    pub async fn set_account_status(&self, id: Uuid, status: &str) -> Result<(), sqlx::Error> {
        sqlx::query!(
            r#"UPDATE users SET account_status = $2, updated_at = now() WHERE id = $1"#,
            id,
            status,
        )
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// Most-recent-first, capped at `limit` - `routes::admin::list_users`
    /// hardcodes a small, fixed cap for the same reason
    /// `AuditLogRepository::list_recent` does.
    pub async fn list_all(&self, limit: i64) -> Result<Vec<UserRow>, sqlx::Error> {
        sqlx::query_as::<_, UserRow>(
            "SELECT id,email,opaque_envelope,account_status,failed_login_attempts,locked_until,auth_epoch FROM users ORDER BY created_at DESC LIMIT $1",
        ).bind(limit)
        .fetch_all(self.pool)
        .await
    }

    pub async fn reset_failed_login_attempts(&self, id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query!(
            r#"UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = now()
               WHERE id = $1"#,
            id,
        )
        .execute(self.pool)
        .await?;
        Ok(())
    }
}

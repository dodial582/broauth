use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

pub struct RefreshTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub client_id: String,
    pub dpop_jkt: String,
    pub scope: String,
    /// RFC 8707 resource the original authorization named, carried so a
    /// refresh can neither drop nor change the audience. `None` = first-party.
    pub resource: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub struct RefreshTokenRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> RefreshTokenRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(
        &self,
        user_id: Uuid,
        client_id: &str,
        dpop_jkt: &str,
        scope: &str,
        resource: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO refresh_tokens (user_id, client_id, dpop_jkt, scope, resource, expires_at)
               VALUES ($1, $2, $3, $4, $5, $6) RETURNING id"#,
            user_id,
            client_id,
            dpop_jkt,
            scope,
            resource,
            expires_at,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    /// Only ever returns a row that is both unrevoked and unexpired -
    /// same "no expired-but-not-yet-pruned row authenticates" invariant
    /// `SessionRepository::find_active_by_id` already enforces.
    pub async fn find_active_by_id(
        &self,
        id: Uuid,
    ) -> Result<Option<RefreshTokenRow>, sqlx::Error> {
        sqlx::query_as!(
            RefreshTokenRow,
            r#"SELECT id, user_id, client_id, dpop_jkt, scope, resource, expires_at, revoked_at
               FROM refresh_tokens
               WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()"#,
            id,
        )
        .fetch_optional(self.pool)
        .await
    }

    /// Called alongside `SessionRepository::revoke_all_for_user` and
    /// `BrowserSessionRepository::revoke_all_for_user` at every account-
    /// disable/recovery-redemption call site - a live refresh token left
    /// unrevoked would let a disabled/recovered-away-from account keep
    /// silently minting fresh access tokens indefinitely.
    pub async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, sqlx::Error> {
        let result = sqlx::query!(
            r#"UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL"#,
            user_id,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

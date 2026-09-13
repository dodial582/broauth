use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

pub struct AuthorizationCodeRow {
    pub client_id: String,
    pub user_id: Uuid,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scope: String,
    pub nonce: Option<String>,
    /// RFC 8707 resource indicator from `/authorize`; `None` = first-party.
    pub resource: Option<String>,
    pub expires_at: DateTime<Utc>,
}

pub struct AuthorizationCodeRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> AuthorizationCodeRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        code: &str,
        client_id: &str,
        user_id: Uuid,
        redirect_uri: &str,
        code_challenge: &str,
        code_challenge_method: &str,
        scope: &str,
        nonce: Option<&str>,
        resource: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query!(
            r#"INSERT INTO authorization_codes
                 (code, client_id, user_id, redirect_uri, code_challenge, code_challenge_method, scope, nonce, resource, expires_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"#,
            code,
            client_id,
            user_id,
            redirect_uri,
            code_challenge,
            code_challenge_method,
            scope,
            nonce,
            resource,
            expires_at,
        )
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// Atomically marks the code consumed and returns its row in one
    /// `UPDATE ... RETURNING`, not a separate check-then-write - a
    /// concurrent second consume attempt on the same code can never both
    /// see it as valid, unlike a read-then-write pattern would allow.
    /// Returns `None` for a code that doesn't exist, was already consumed,
    /// or has expired - the caller (routes::oidc::token) does not need to
    /// distinguish which, since all three mean "this code cannot be used."
    pub async fn consume(&self, code: &str) -> Result<Option<AuthorizationCodeRow>, sqlx::Error> {
        sqlx::query_as!(
            AuthorizationCodeRow,
            r#"UPDATE authorization_codes
               SET consumed_at = now()
               WHERE code = $1 AND consumed_at IS NULL AND expires_at > now()
               RETURNING client_id, user_id, redirect_uri, code_challenge, code_challenge_method, scope, nonce, resource, expires_at"#,
            code,
        )
        .fetch_optional(self.pool)
        .await
    }
}

use sqlx::PgPool;
use thiserror::Error;

pub struct OAuthClientRow {
    pub client_id: String,
    pub client_secret_hash: Option<String>,
    pub redirect_uris: Vec<String>,
}

/// Distinguishes a genuine cross-client redirect_uri collision (see
/// `idx_oauth_client_redirect_uris_uri`, docs/DESIGN_DELTA.md item 53) from
/// any other database failure, so `routes::oidc::register` can report the
/// RFC 7591 `invalid_redirect_uri` error code specifically rather than a
/// generic `server_error`.
#[derive(Debug, Error)]
pub enum OAuthClientCreateError {
    #[error("redirect_uri already registered to another client")]
    DuplicateRedirectUri,

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Postgres's `unique_violation` SQLSTATE - the real, documented code
/// (not guessed) for a `UNIQUE INDEX` conflict.
const UNIQUE_VIOLATION: &str = "23505";

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|e| e.code())
        .is_some_and(|code| code == UNIQUE_VIOLATION)
}

pub struct OAuthClientRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> OAuthClientRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn find_by_id(&self, client_id: &str) -> Result<Option<OAuthClientRow>, sqlx::Error> {
        let client = sqlx::query!(
            r#"SELECT client_id, client_secret_hash FROM oauth_clients WHERE client_id = $1"#,
            client_id,
        )
        .fetch_optional(self.pool)
        .await?;
        let Some(client) = client else {
            return Ok(None);
        };

        let redirect_uris = sqlx::query_scalar!(
            r#"SELECT redirect_uri FROM oauth_client_redirect_uris WHERE client_id = $1 ORDER BY redirect_uri"#,
            client_id,
        )
        .fetch_all(self.pool)
        .await?;

        Ok(Some(OAuthClientRow {
            client_id: client.client_id,
            client_secret_hash: client.client_secret_hash,
            redirect_uris,
        }))
    }

    /// Registers a new client and every one of its redirect URIs
    /// atomically in one transaction - either all the URIs are claimed or
    /// none are; a partially-registered client (some URIs recorded, some
    /// not, because a later one collided) would be a real correctness
    /// bug, not a cosmetic one. A collision on the database's own
    /// `idx_oauth_client_redirect_uris_uri` unique index surfaces as
    /// `OAuthClientCreateError::DuplicateRedirectUri`, not a generic
    /// database error - the caller needs to tell the two apart.
    pub async fn create(
        &self,
        client_id: &str,
        client_secret_hash: Option<&str>,
        redirect_uris: &[String],
    ) -> Result<(), OAuthClientCreateError> {
        let mut tx = self.pool.begin().await?;

        sqlx::query!(
            r#"INSERT INTO oauth_clients (client_id, client_secret_hash) VALUES ($1, $2)"#,
            client_id,
            client_secret_hash,
        )
        .execute(&mut *tx)
        .await?;

        for uri in redirect_uris {
            sqlx::query!(
                r#"INSERT INTO oauth_client_redirect_uris (client_id, redirect_uri) VALUES ($1, $2)"#,
                client_id,
                uri,
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                if is_unique_violation(&e) {
                    OAuthClientCreateError::DuplicateRedirectUri
                } else {
                    OAuthClientCreateError::Database(e)
                }
            })?;
        }

        tx.commit().await?;
        Ok(())
    }
}

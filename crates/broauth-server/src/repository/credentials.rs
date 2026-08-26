use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

pub struct CredentialRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_key_id: Uuid,
    pub suite_id: String,
    pub claims: serde_json::Value,
    pub issuer_key_version: i32,
    pub issuer_signature: Vec<u8>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub struct CredentialRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> CredentialRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        user_id: Uuid,
        device_key_id: Uuid,
        claims: &serde_json::Value,
        issuer_key_version: i32,
        issuer_signature: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO credentials (user_id, device_key_id, claims, issuer_key_version, issuer_signature, expires_at)
               VALUES ($1, $2, $3, $4, $5, $6) RETURNING id"#,
            user_id,
            device_key_id,
            claims,
            issuer_key_version,
            issuer_signature,
            expires_at,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }
}

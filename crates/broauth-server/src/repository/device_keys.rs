use sqlx::PgPool;
use uuid::Uuid;

pub struct DeviceKeyRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> DeviceKeyRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, user_id: Uuid, device_pk: &[u8]) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO device_keys (user_id, device_pk) VALUES ($1, $2) RETURNING id"#,
            user_id,
            device_pk,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    pub async fn touch_last_seen(&self, id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query!(
            r#"UPDATE device_keys SET last_seen_at = now() WHERE id = $1"#,
            id
        )
        .execute(self.pool)
        .await?;
        Ok(())
    }
}

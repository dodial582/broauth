use sqlx::PgPool;
use uuid::Uuid;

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
}

//! Lock order: user -> DPoP key/grant -> publication lock. No signer I/O while
//! holding a transaction. All production issuance checks the captured epoch.
use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub async fn lock_account(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<(i64, String), sqlx::Error> {
    sqlx::query_as("SELECT auth_epoch,account_status FROM users WHERE id=$1 FOR UPDATE")
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
}

pub async fn invalidate(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    event: &str,
    payload: serde_json::Value,
) -> Result<(), sqlx::Error> {
    // Caller holds the user lock, shared by every production issuance path.
    sqlx::query("UPDATE users SET auth_epoch=auth_epoch+1,updated_at=now() WHERE id=$1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    for sql in [
        "DELETE FROM browser_sessions WHERE user_id=$1",
        "DELETE FROM authorization_codes WHERE user_id=$1",
        "DELETE FROM login_flow_correlation WHERE user_id=$1",
    ] {
        sqlx::query(sql).bind(user_id).execute(&mut **tx).await?;
    }
    sqlx::query(
        "INSERT INTO revocation_events(event_type,subject_id,set_payload) VALUES ($1,$2,$3)",
    )
    .bind(event)
    .bind(user_id)
    .bind(payload)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn create_access(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    epoch: i64,
    jkt: &str,
    expiry: DateTime<Utc>,
    audience: Option<&str>,
    grant: Option<Uuid>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("INSERT INTO sessions(user_id,auth_epoch,dpop_jkt,expires_at,audience,refresh_token_id) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id")
        .bind(user_id).bind(epoch).bind(jkt).bind(expiry).bind(audience).bind(grant)
        .fetch_one(&mut **tx).await
}

/// Called before accepting traffic. The supplied UUID lives outside database
/// backups; operators MUST replace it for every restore. Database-only markers
/// roll back with a backup and cannot detect arbitrary administrative restores.
pub async fn ensure_feed_generation(
    pool: &sqlx::PgPool,
    generation: Uuid,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let current: Uuid = sqlx::query_scalar(
        "SELECT generation FROM revocation_feed_state WHERE singleton FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    if current != generation {
        let users: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM users ORDER BY id FOR UPDATE")
            .fetch_all(&mut *tx)
            .await?;
        for user in users {
            invalidate(
                &mut tx,
                user,
                "logout",
                serde_json::json!({"reason":"feed_generation_changed"}),
            )
            .await?;
        }
        sqlx::query("UPDATE revocation_feed_state SET generation=$1 WHERE singleton")
            .bind(generation)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

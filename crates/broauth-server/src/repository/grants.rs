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

/// Refuse to start if the feed moved BACKWARDS while this coordinator was
/// down - the case the in-memory mark in `AppState::feed_watermark` cannot
/// see, and the case the generation check misses whenever an operator
/// restores a backup without rotating the generation file (the stored
/// generation then comes back from the dump unchanged and still matches
/// every consumer's).
///
/// The mark has to live somewhere a database restore cannot roll back, so it
/// is a file under `SECRETS_DIR` - storage both deployments already give the
/// coordinator (a volume in Compose, the `coordinator-secrets` PVC in
/// Kubernetes) and which no `pg_dump` touches.
///
/// **Trade-offs, stated rather than hidden.** (1) Each replica keeps its own
/// file, so a replica started with a fresh volume has no mark and cannot
/// detect anything - the check is per-replica, not global. (2) A DELIBERATE
/// rebuild (truncating the feed on purpose) now requires the operator to
/// remove this file, which is the same discipline problem the generation
/// file has - but the default is now fail-closed instead of silently
/// serving a rewound feed. (3) Pruning old events is safe: it lowers the
/// minimum sequence number, never the maximum. (4) The file records what
/// this deployment has **served**, not merely what existed at its last
/// start: `routes::oidc::revocations::spawn_watermark_persist_task` flushes
/// the in-memory mark every `WATERMARK_FLUSH_SECONDS`. A startup-only mark
/// would miss the ordinary case entirely - a backup taken while the
/// coordinator runs is restored above the value recorded at its last boot,
/// so `live > recorded` and it would start. The residual window is one
/// flush interval: if the process is killed within it, up to that much
/// served progress is unrecorded, and a restore to a point inside that
/// window is not caught at the next start. None of this replaces rotating
/// the generation file, which is correct unconditionally.
///
/// Returns the live maximum, which seeds `AppState::feed_watermark`.
pub async fn ensure_feed_not_rewound(
    pool: &sqlx::PgPool,
    path: &std::path::Path,
    generation_rotated: bool,
) -> Result<i64, String> {
    let live: i64 =
        sqlx::query_scalar("SELECT coalesce(max(sequence_number),0) FROM revocation_events")
            .fetch_one(pool)
            .await
            .map_err(|e| format!("cannot read the revocation feed's high-water mark: {e}"))?;
    let recorded: i64 = match std::fs::read_to_string(path) {
        Ok(text) => text.trim().parse().map_err(|_| {
            format!(
                "{} does not contain a number; refusing to guess",
                path.display()
            )
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    // A rotation IS the operator saying the feed starts again here, and it
    // has just revoked every grant, so the old mark no longer describes
    // anything. Reset it rather than refusing to start - otherwise doing the
    // documented thing after a restore would wedge the deployment shut.
    if generation_rotated {
        std::fs::write(path, format!("{live}\n"))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        return Ok(live);
    }
    if live < recorded {
        return Err(format!(
            "the revocation feed has moved BACKWARDS: this deployment has \
             served sequence {recorded}, the database now holds only \
             {live}. A restore or rebuild happened. Put a FRESH UUID in \
             the generation file (which revokes every live grant and \
             forces every consumer to rebuild) and restart. If this \
             truncation was deliberate, delete {} first.",
            path.display()
        ));
    }
    if live > recorded {
        std::fs::write(path, format!("{live}\n"))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(live)
}

/// Called before accepting traffic. The supplied UUID lives outside database
/// backups; operators MUST replace it for every restore. Database-only markers
/// roll back with a backup and cannot detect arbitrary administrative restores.
/// Returns `true` if the generation CHANGED - i.e. the operator declared a
/// new feed identity and every grant was just revoked as a result. The caller
/// uses that to reset the rewind mark: rotation is the sanctioned way to say
/// "this feed starts again here", and without the reset a deployment that
/// correctly rotated after a restore could never start (the mark would still
/// exceed the restored maximum, forever).
pub async fn ensure_feed_generation(
    pool: &sqlx::PgPool,
    generation: Uuid,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let current: Uuid = sqlx::query_scalar(
        "SELECT generation FROM revocation_feed_state WHERE singleton FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    let rotated = current != generation;
    if rotated {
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
    tx.commit().await?;
    Ok(rotated)
}

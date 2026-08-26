use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// The `audit_log` table (migration `0006_audit_log.sql`) existed with no
/// code reading or writing it anywhere in this crate until Phase 3
/// (docs/NEXT_PHASE_PLAN.md) - a real, pre-existing gap, not something
/// this phase introduced. Scope, honestly: only admin-initiated actions
/// (`routes::admin::disable_user`) write here in this phase.
/// Retroactively also logging every existing security event (login,
/// registration, DPoP replay rejection, `revocation_events` entries) here
/// too is a real, deliberately out-of-scope follow-up, not an oversight -
/// `revocation_events` already covers a materially overlapping but
/// distinct purpose (SSF-style external event publication, per
/// `docs/SYSTEM_ARCHITECTURE.md`'s Revocation Service), and conflating
/// the two tables' purposes in this same pass would be real scope creep
/// beyond what this phase asked for.
pub struct AuditLogRow {
    pub id: i64,
    pub event_type: String,
    pub subject_id: Option<Uuid>,
    pub actor_id: Option<Uuid>,
    pub occurred_at: DateTime<Utc>,
    pub details: serde_json::Value,
}

pub struct AuditLogRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> AuditLogRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn record(
        &self,
        event_type: &str,
        subject_id: Option<Uuid>,
        actor_id: Option<Uuid>,
        details: &serde_json::Value,
    ) -> Result<i64, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO audit_log (event_type, subject_id, actor_id, details)
               VALUES ($1, $2, $3, $4) RETURNING id"#,
            event_type,
            subject_id,
            actor_id,
            details,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    /// Most-recent-first, capped at `limit` rows - `routes::admin::list_audit_log`
    /// hardcodes a small, fixed cap rather than accepting an
    /// unbounded/caller-supplied one, consistent with rate limiting
    /// already being a listed, known gap for this codebase's endpoints in
    /// general (docs/IMPL_STATUS.md) rather than solved ad hoc per
    /// endpoint here.
    pub async fn list_recent(&self, limit: i64) -> Result<Vec<AuditLogRow>, sqlx::Error> {
        sqlx::query_as!(
            AuditLogRow,
            r#"SELECT id, event_type, subject_id, actor_id, occurred_at, details
               FROM audit_log ORDER BY occurred_at DESC LIMIT $1"#,
            limit,
        )
        .fetch_all(self.pool)
        .await
    }
}

use sqlx::PgPool;
use uuid::Uuid;

/// One repository per table, queries only, matching the convention every
/// other repository in this crate follows. Existence of a row for a
/// given `admin_id` means that admin credential is revoked - there is no
/// "present but not revoked" row state, since admin credential
/// *issuance* is never tracked in this database at all (`bin/admin-setup.rs`
/// runs entirely offline, writing files an operator holds), only
/// revocation is.
pub struct AdminCredentialRevocationRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> AdminCredentialRevocationRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    /// Idempotent - revoking an already-revoked `admin_id` a second time
    /// is a no-op, not an error, the same forgiving shape
    /// `SessionRepository::revoke`'s `WHERE revoked_at IS NULL` guard
    /// gives for an already-revoked session (there it's silently a
    /// zero-row update; here, `ON CONFLICT DO NOTHING`).
    pub async fn revoke(&self, admin_id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query!(
            r#"INSERT INTO admin_credential_revocations (admin_id) VALUES ($1)
               ON CONFLICT (admin_id) DO NOTHING"#,
            admin_id,
        )
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// `admin::AdminSession` calls this directly, the same way
    /// `SessionRepository::find_active_by_jkt` checks `revoked_at IS NULL`
    /// inline as part of its own lookup - a dedicated, checked lookup at
    /// validation time, not a query against `revocation_events` (see this
    /// migration's own comment for why that table is never the actual
    /// authorization source of truth in this codebase).
    pub async fn is_revoked(&self, admin_id: Uuid) -> Result<bool, sqlx::Error> {
        let row = sqlx::query!(
            r#"SELECT 1 AS "present!" FROM admin_credential_revocations WHERE admin_id = $1"#,
            admin_id,
        )
        .fetch_optional(self.pool)
        .await?;
        Ok(row.is_some())
    }
}

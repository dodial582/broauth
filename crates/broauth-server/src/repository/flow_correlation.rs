use broauth_opaque::ServerLoginState;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::ServerError;

/// Replaces the in-process `FlowCorrelation` (docs/AUDIT_NOTES.md's
/// broauth-server section) so a `register/start`/`login/start` call and
/// the matching `.../finish` call can land on *different*
/// `broauth-server` instances behind a load balancer and still find the
/// same correlation state - the "take" semantics (delete-and-return, so a
/// correlation id is usable exactly once) are unchanged from the original
/// in-process design, just now atomic across instances via a real
/// `DELETE ... RETURNING` instead of a single process's mutex.
pub struct FlowCorrelationRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> FlowCorrelationRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn insert_registration(&self, email: &str) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO registration_flow_correlation (email) VALUES ($1) RETURNING id"#,
            email,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    pub async fn take_registration(&self, id: Uuid) -> Result<Option<String>, sqlx::Error> {
        let row = sqlx::query!(
            r#"DELETE FROM registration_flow_correlation WHERE id = $1 RETURNING email"#,
            id,
        )
        .fetch_optional(self.pool)
        .await?;
        Ok(row.map(|r| r.email))
    }

    /// `user_id: None` means "no account exists for the email in this
    /// login attempt" - carried through explicitly (not a sentinel UUID),
    /// exactly as the original in-process `FlowCorrelation` did.
    /// `state.serialize()` is real, already-shipped `opaque-ke` wire
    /// format (`ServerLogin::serialize`), not a new encoding invented for
    /// this table.
    pub async fn insert_login(
        &self,
        user_id: Option<Uuid>,
        state: &ServerLoginState,
    ) -> Result<Uuid, sqlx::Error> {
        let serialized = state.serialize();
        let row = sqlx::query!(
            r#"INSERT INTO login_flow_correlation (user_id, server_login_state)
               VALUES ($1, $2) RETURNING id"#,
            user_id,
            serialized,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    /// `ServerLoginState::deserialize` failing on a row this same
    /// repository wrote is an internal error (corrupted data, not a
    /// caller mistake) - surfaced as `ServerError::Internal` rather than
    /// silently treated as "no such correlation," which would misreport
    /// data corruption as an ordinary expired/unknown login attempt.
    pub async fn take_login(
        &self,
        id: Uuid,
    ) -> Result<Option<(Option<Uuid>, ServerLoginState)>, ServerError> {
        let row = sqlx::query!(
            r#"DELETE FROM login_flow_correlation WHERE id = $1
               RETURNING user_id, server_login_state"#,
            id,
        )
        .fetch_optional(self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let state = ServerLoginState::deserialize(&row.server_login_state).map_err(|e| {
            ServerError::Internal(format!(
                "corrupted login_flow_correlation.server_login_state for {id}: {e}"
            ))
        })?;
        Ok(Some((row.user_id, state)))
    }
}

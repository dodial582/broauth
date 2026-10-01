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
/// How long an OPAQUE `start`/`finish` pair may take, in seconds.
///
/// Both `start` endpoints are unauthenticated and each leaves a correlation
/// row that only its `finish` removed. Without a limit, an abandoned flow
/// stayed finishable forever - an hour-old `login_id` still produced a
/// session - and every abandoned flow stayed in the table forever, so anyone
/// could grow it without bound.
///
/// Five minutes is generous. A flow is one client-side OPAQUE computation
/// between two requests, and a retry (a wrong TOTP code, a typo) starts over
/// from `start` in both the login page and the SDK. `take_*` refuse expired
/// rows exactly like unknown ones, and `prune_older_than` removes them.
pub const FLOW_CORRELATION_TTL_SECONDS: i64 = 300;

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
            r#"DELETE FROM registration_flow_correlation
               WHERE id = $1 AND created_at >= now() - (interval '1 second' * $2::float8)
               RETURNING email"#,
            id,
            FLOW_CORRELATION_TTL_SECONDS as f64,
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
        let epoch: Option<i64> = match user_id {
            Some(id) => {
                sqlx::query_scalar("SELECT auth_epoch FROM users WHERE id=$1")
                    .bind(id)
                    .fetch_optional(self.pool)
                    .await?
            }
            None => None,
        };
        self.insert_login_at_epoch(user_id, epoch, state).await
    }

    pub async fn insert_login_at_epoch(
        &self,
        user_id: Option<Uuid>,
        epoch: Option<i64>,
        state: &ServerLoginState,
    ) -> Result<Uuid, sqlx::Error> {
        sqlx::query_scalar("INSERT INTO login_flow_correlation(user_id,auth_epoch,server_login_state) VALUES ($1,$2,$3) RETURNING id")
            .bind(user_id).bind(epoch).bind(state.serialize()).fetch_one(self.pool).await
    }

    /// `ServerLoginState::deserialize` failing on a row this same
    /// repository wrote is an internal error (corrupted data, not a
    /// caller mistake) - surfaced as `ServerError::Internal` rather than
    /// silently treated as "no such correlation," which would misreport
    /// data corruption as an ordinary expired/unknown login attempt.
    pub async fn take_login(
        &self,
        id: Uuid,
    ) -> Result<Option<(Option<Uuid>, Option<i64>, ServerLoginState)>, ServerError> {
        let row:Option<(Option<Uuid>,Option<i64>,Vec<u8>)>=sqlx::query_as("DELETE FROM login_flow_correlation WHERE id=$1 AND created_at>=now()-(interval '1 second' * $2::float8) RETURNING user_id,auth_epoch,server_login_state")
            .bind(id).bind(FLOW_CORRELATION_TTL_SECONDS as f64).fetch_optional(self.pool).await?;
        let Some((user_id, epoch, bytes)) = row else {
            return Ok(None);
        };
        let state = ServerLoginState::deserialize(&bytes).map_err(|e| {
            ServerError::Internal(format!(
                "corrupted login_flow_correlation.server_login_state for {id}: {e}"
            ))
        })?;
        Ok(Some((user_id, epoch, state)))
    }

    /// Deletes correlation rows older than `ttl_seconds` from both tables and
    /// returns how many went. `take_*` already refuse such rows; this is what
    /// stops abandoned flows accumulating. The cutoff is the exact complement
    /// of the one `take_*` accept, so no row is ever both finishable and
    /// prunable.
    pub async fn prune_older_than(&self, ttl_seconds: i64) -> Result<u64, sqlx::Error> {
        let registrations = sqlx::query!(
            r#"DELETE FROM registration_flow_correlation
               WHERE created_at < now() - (interval '1 second' * $1::float8)"#,
            ttl_seconds as f64,
        )
        .execute(self.pool)
        .await?
        .rows_affected();
        let logins = sqlx::query!(
            r#"DELETE FROM login_flow_correlation
               WHERE created_at < now() - (interval '1 second' * $1::float8)"#,
            ttl_seconds as f64,
        )
        .execute(self.pool)
        .await?
        .rows_affected();
        Ok(registrations + logins)
    }
}

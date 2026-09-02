use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

pub struct SessionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub dpop_jkt: String,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub struct SessionRepository<'a> {
    pool: &'a PgPool,
}

impl<'a> SessionRepository<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(
        &self,
        user_id: Uuid,
        dpop_jkt: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO sessions (user_id, dpop_jkt, expires_at) VALUES ($1, $2, $3) RETURNING id"#,
            user_id,
            dpop_jkt,
            expires_at,
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.id)
    }

    /// The access-token-carries-authorization-weight lookup (`ath`
    /// finding, `docs/SECURITY_INVARIANTS.md` #10,
    /// `docs/PROTOCOL_CONFORMANCE.md`): `AuthenticatedSession` looks a
    /// session up by the token *value* the caller actually presented in
    /// `Authorization`, not merely by whichever key signed the
    /// accompanying DPoP proof - a prior design (`find_active_by_jkt`,
    /// removed) let any fresh proof from an active key succeed regardless
    /// of what (if anything) was presented as the access token. Only ever
    /// returns a row that is both unrevoked and unexpired - an
    /// expired-but-not-yet-garbage-collected row must never be treated as
    /// authenticating.
    pub async fn find_active_by_id(&self, id: Uuid) -> Result<Option<SessionRow>, sqlx::Error> {
        sqlx::query_as!(
            SessionRow,
            r#"SELECT id, user_id, dpop_jkt, expires_at, revoked_at FROM sessions
               WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()"#,
            id,
        )
        .fetch_optional(self.pool)
        .await
    }

    pub async fn revoke(&self, id: Uuid) -> Result<u64, sqlx::Error> {
        let result = sqlx::query!(
            r#"UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL"#,
            id,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    pub async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, sqlx::Error> {
        let result = sqlx::query!(
            r#"UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL"#,
            user_id,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// `idx_sessions_dpop_jkt` (this table's own partial unique index) allows
    /// at most one *active* session per DPoP key at a time - real, expected
    /// behavior for a fresh `authorization_code` exchange, but a genuine
    /// footgun for `grant_type=refresh_token`: a real client that persists
    /// one long-lived device DPoP key (very common, RFC 9449 never requires
    /// rotating it) would otherwise hit a raw unique-violation `500` the
    /// moment it refreshes while its previous access token from that same
    /// key is still active - which, for a typical refresh cadence, is most
    /// of the time. Called by `routes::oidc::token::refresh_token_grant`
    /// immediately before minting the new session: refreshing legitimately
    /// replaces the prior access token from that same client instance, so
    /// revoking it first is the correct semantic, not a workaround.
    pub async fn revoke_by_dpop_jkt(&self, dpop_jkt: &str) -> Result<u64, sqlx::Error> {
        let result = sqlx::query!(
            r#"UPDATE sessions SET revoked_at = now() WHERE dpop_jkt = $1 AND revoked_at IS NULL"#,
            dpop_jkt,
        )
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Live count of active (unrevoked, unexpired) sessions - the same
    /// predicate `find_active_by_id` uses, minus the `id` filter.
    /// Used only by `GET /metrics`' `active_sessions_total` gauge
    /// (`metrics::ACTIVE_SESSIONS_TOTAL`), queried fresh at every scrape
    /// rather than tracked as an in-process counter - see that gauge's own
    /// doc comment for why.
    pub async fn count_active(&self) -> Result<i64, sqlx::Error> {
        let row = sqlx::query!(
            r#"SELECT COUNT(*) AS "count!" FROM sessions WHERE revoked_at IS NULL AND expires_at > now()"#
        )
        .fetch_one(self.pool)
        .await?;
        Ok(row.count)
    }
}

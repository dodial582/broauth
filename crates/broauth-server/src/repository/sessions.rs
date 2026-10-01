use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(sqlx::FromRow)]
pub struct SessionRow {
    pub auth_epoch: i64,
    pub refresh_token_id: Option<Uuid>,
    pub id: Uuid,
    pub user_id: Uuid,
    pub dpop_jkt: String,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// RFC 8707 audience: the resource server this access token was issued
    /// for. `None` is a first-party token whose audience is the issuer itself
    /// (migrations/0027_audience_restriction.sql).
    pub audience: Option<String>,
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
        audience: Option<&str>,
    ) -> Result<Uuid, sqlx::Error> {
        let row = sqlx::query!(
            r#"INSERT INTO sessions (user_id, dpop_jkt, expires_at, audience,auth_epoch) SELECT $1,$2,$3,$4,auth_epoch FROM users WHERE id=$1 RETURNING id"#,
            user_id,
            dpop_jkt,
            expires_at,
            audience,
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
    /// returns a row that is unrevoked, unexpired, and belongs to a user who
    /// is not disabled - an
    /// expired-but-not-yet-garbage-collected row must never be treated as
    /// authenticating.
    pub async fn find_active_by_id(&self, id: Uuid) -> Result<Option<SessionRow>, sqlx::Error> {
        sqlx::query_as::<_, SessionRow>("SELECT s.id,s.user_id,s.dpop_jkt,s.expires_at,s.revoked_at,s.audience,s.auth_epoch,s.refresh_token_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.account_status='active' AND s.auth_epoch=u.auth_epoch AND (u.locked_until IS NULL OR u.locked_until<=now())").bind(id)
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

    /// `revoke_by_dpop_jkt` immediately followed by `create` for the same
    /// key - what `routes::oidc::token::refresh_token_grant` needs - but
    /// safe under real concurrent callers presenting the *same* persisted
    /// key at once (a client's own retry-on-timeout, or a foreground and
    /// background refresh racing each other), which the two-call sequence
    /// on its own is not: revoke and create are separate statements, not
    /// one transaction, so two concurrent callers can both pass their own
    /// revoke and then collide on `idx_sessions_dpop_jkt`'s partial unique
    /// index at insert time. Live-reproduced, not theorized: 11 of 15
    /// truly-concurrent refreshes of one persisted key against a real
    /// running deployment came back as raw `500`s before this fix (see
    /// `docs/DESIGN_DELTA.md`'s entry for this item) - the one-active-
    /// session invariant itself never broke, but the *losing* caller in
    /// each collision got an opaque `server_error` instead of a token,
    /// with no OAuth-meaningful way to know it should just retry.
    ///
    /// A first attempt at this fix retried on `unique_violation` (revoke
    /// again, which now finds the winner's just-inserted row, then insert
    /// again), bounded to a handful of attempts. Measured, not assumed,
    /// to be insufficient: under 8-way genuine concurrency it still left
    /// 3 of 8 callers erroring, since an unlucky caller can need up to
    /// N-1 retries to reach the front of the queue and a small fixed
    /// bound starves it - the honest fix isn't a bigger magic number, it's
    /// not racing in the first place.
    ///
    /// `pg_advisory_xact_lock` on a hash of `dpop_jkt`, held for this
    /// transaction's lifetime (released automatically on commit or
    /// rollback), fully serializes concurrent callers for that one key
    /// only; callers for different keys never contend at all, since the
    /// lock is per-key, not table-wide. The second caller for the same key
    /// simply waits for the first's transaction to commit, then its own
    /// revoke correctly finds the first's already-committed row: no
    /// unique-violation window ever opens, so there is nothing to retry
    /// around and no attempt count to tune.
    pub async fn revoke_and_create(
        &self,
        dpop_jkt: &str,
        user_id: Uuid,
        expires_at: DateTime<Utc>,
        audience: Option<&str>,
    ) -> Result<Uuid, sqlx::Error> {
        let mut tx = self.pool.begin().await?;

        sqlx::query!(
            r#"SELECT pg_advisory_xact_lock(hashtextextended($1, 0))"#,
            dpop_jkt,
        )
        .execute(&mut *tx)
        .await?;

        let superseded = sqlx::query!(
            r#"UPDATE sessions SET revoked_at = now()
               WHERE dpop_jkt = $1 AND revoked_at IS NULL
               RETURNING id, user_id"#,
            dpop_jkt,
        )
        .fetch_all(&mut *tx)
        .await?;

        // The revocation feed must carry this, and it must be written in the
        // SAME transaction as the revocation itself.
        //
        // Written outside the transaction, the event could be lost after the
        // revocation committed (a resource server then caches a dead token
        // with nothing to invalidate it - the failure this whole change
        // exists to close), or land before the revocation committed (a
        // consumer invalidates, re-introspects, is told the token is still
        // active, and re-caches it - the same hole by a different route).
        // Either way the feed would be lying about the database. Inside the
        // transaction there is no ordering to get wrong: the sequence number
        // becomes visible exactly when `revoked_at` does.
        //
        // Only when something was actually superseded. A first login for this
        // key revokes nothing, and emitting an event for it would be a false
        // positive that costs every consumer a cache flush for that subject.
        for old in &superseded {
            sqlx::query!(
                r#"INSERT INTO revocation_events (event_type, subject_id, set_payload)
                   VALUES ('session_superseded', $1, $2)"#,
                old.user_id,
                serde_json::json!({
                    "superseded_session_ids":
                        vec![old.id.to_string()],
                    "reason": "refresh",
                }),
            )
            .execute(&mut *tx)
            .await?;
        }

        let row = sqlx::query!(
            r#"INSERT INTO sessions (user_id, dpop_jkt, expires_at, audience,auth_epoch) SELECT $1,$2,$3,$4,auth_epoch FROM users WHERE id=$1 RETURNING id"#,
            user_id,
            dpop_jkt,
            expires_at,
            audience,
        )
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(row.id)
    }

    /// Live count of unrevoked, unexpired session rows. Unlike the
    /// authentication lookup, this gauge does not filter disabled accounts.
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

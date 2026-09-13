//! Real, database-backed test for `repository::jti_replay::JtiReplayRepository::prune_older_than`
//! (docs/DESIGN_DELTA.md's pruning entry, closing the residual named in
//! item 84 and `docs/AUDIT_NOTES.md` item 8). Inserts rows with explicit,
//! backdated `seen_at` timestamps directly - `JtiReplayRepository::check_and_record`
//! always stamps `now()`, so it cannot produce an already-old row on its
//! own - then calls the pruning function directly (no background task, no
//! `Router`) and confirms only rows past the retention window are removed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use broauth_server::repository::JtiReplayRepository;
use chrono::Utc;
use sqlx::PgPool;

#[sqlx::test]
async fn prune_older_than_deletes_only_rows_past_the_retention_window(
    pool: PgPool,
) -> sqlx::Result<()> {
    let retention_seconds: i64 = 60;

    let old_jti = "old-jti-should-be-pruned";
    let recent_jti = "recent-jti-should-survive";

    // Well past the retention window - a DPoP proof carrying this jti
    // could not possibly still pass `dpop::verify_fresh_dpop_proof`'s own
    // freshness check, so this row has no remaining purpose.
    let old_seen_at = Utc::now() - chrono::Duration::seconds(retention_seconds + 30);
    // Well within the retention window - still real, live replay
    // protection, must not be touched.
    let recent_seen_at = Utc::now() - chrono::Duration::seconds(retention_seconds - 30);

    sqlx::query!(
        "INSERT INTO dpop_jti_replay (jti, seen_at) VALUES ($1, $2)",
        old_jti,
        old_seen_at,
    )
    .execute(&pool)
    .await?;

    sqlx::query!(
        "INSERT INTO dpop_jti_replay (jti, seen_at) VALUES ($1, $2)",
        recent_jti,
        recent_seen_at,
    )
    .execute(&pool)
    .await?;

    let deleted = JtiReplayRepository::new(&pool)
        .prune_older_than(retention_seconds)
        .await
        .unwrap();
    assert_eq!(
        deleted, 1,
        "exactly the one row older than the retention window must be deleted"
    );

    let remaining: Vec<String> = sqlx::query_scalar!("SELECT jti FROM dpop_jti_replay")
        .fetch_all(&pool)
        .await?;
    assert_eq!(
        remaining,
        vec![recent_jti.to_string()],
        "the recent row must survive pruning, the old one must not remain"
    );

    // A second sweep with nothing left to prune is a real, exercised path
    // (`prune::spawn_dpop_jti_prune_task` logs this at debug level every
    // time it happens), not just an assumed-safe no-op.
    let deleted_again = JtiReplayRepository::new(&pool)
        .prune_older_than(retention_seconds)
        .await
        .unwrap();
    assert_eq!(deleted_again, 0, "nothing left to prune on a second sweep");

    Ok(())
}

/// Abandoned OPAQUE flows are swept once past their TTL; live ones are kept.
/// Rows are inserted directly with backdated `created_at` - the `start`
/// endpoints always stamp `now()`.
#[sqlx::test]
async fn flow_correlation_prune_deletes_only_flows_past_their_ttl(
    pool: PgPool,
) -> sqlx::Result<()> {
    use broauth_server::repository::FlowCorrelationRepository;
    use broauth_server::repository::flow_correlation::FLOW_CORRELATION_TTL_SECONDS as TTL;

    let insert_registration = |age_seconds: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, uuid::Uuid>(
                "INSERT INTO registration_flow_correlation (email, created_at) \
                 VALUES ($1, now() - (interval '1 second' * $2::float8)) RETURNING id",
            )
            .bind(format!("flow-{age_seconds}@example.com"))
            .bind(age_seconds as f64)
            .fetch_one(&pool)
            .await
        }
    };
    let insert_login = |age_seconds: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, uuid::Uuid>(
                "INSERT INTO login_flow_correlation (user_id, server_login_state, created_at) \
                 VALUES (NULL, $1, now() - (interval '1 second' * $2::float8)) RETURNING id",
            )
            .bind(vec![7u8; 16])
            .bind(age_seconds as f64)
            .fetch_one(&pool)
            .await
        }
    };

    insert_registration(TTL + 60).await?;
    let live_registration = insert_registration(TTL - 60).await?;
    insert_login(TTL + 60).await?;
    let live_login = insert_login(TTL - 60).await?;

    let deleted = FlowCorrelationRepository::new(&pool)
        .prune_older_than(TTL)
        .await
        .unwrap();
    assert_eq!(
        deleted, 2,
        "exactly the two flows past the TTL must be swept"
    );

    let registrations: Vec<uuid::Uuid> =
        sqlx::query_scalar("SELECT id FROM registration_flow_correlation")
            .fetch_all(&pool)
            .await?;
    let logins: Vec<uuid::Uuid> = sqlx::query_scalar("SELECT id FROM login_flow_correlation")
        .fetch_all(&pool)
        .await?;
    assert_eq!(registrations, vec![live_registration]);
    assert_eq!(logins, vec![live_login]);
    Ok(())
}

/// Counters for long-finished windows are swept; the live window is untouched
/// and keeps counting from where it was.
#[sqlx::test]
async fn rate_limit_counter_prune_deletes_only_long_finished_windows(
    pool: PgPool,
) -> sqlx::Result<()> {
    use broauth_server::rate_limit::{
        LOGIN_RATE_WINDOW_SECONDS, RATE_LIMIT_COUNTER_RETENTION_SECONDS,
    };
    use broauth_server::repository::RateLimitRepository;

    let bucket = "login:/v1/auth/login/start:198.51.100.7";
    let repo = RateLimitRepository::new(&pool);
    for _ in 0..3 {
        repo.increment_and_get(bucket, LOGIN_RATE_WINDOW_SECONDS)
            .await?;
    }
    sqlx::query(
        "INSERT INTO rate_limit_counters (bucket, window_start, count) \
         VALUES ($1, now() - (interval '1 second' * $2::float8), 5)",
    )
    .bind(bucket)
    .bind((RATE_LIMIT_COUNTER_RETENTION_SECONDS + 60) as f64)
    .execute(&pool)
    .await?;

    let deleted = repo
        .prune_windows_older_than(RATE_LIMIT_COUNTER_RETENTION_SECONDS)
        .await
        .unwrap();
    assert_eq!(deleted, 1, "only the long-finished window may be swept");

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM rate_limit_counters")
        .fetch_one(&pool)
        .await?;
    assert_eq!(rows, 1, "the live window's counter must survive the sweep");
    assert_eq!(
        repo.increment_and_get(bucket, LOGIN_RATE_WINDOW_SECONDS)
            .await?,
        4,
        "the live window must keep counting from where it was"
    );
    Ok(())
}

/// Inserts one row into each token table with `expires_at` offset by
/// `expires_in_seconds` (negative = already expired), returning the ids.
async fn insert_token_rows(
    pool: &PgPool,
    user_id: uuid::Uuid,
    tag: &str,
    expires_in_seconds: i64,
) -> sqlx::Result<(uuid::Uuid, uuid::Uuid, String, uuid::Uuid)> {
    let offset = expires_in_seconds as f64;
    let jkt = format!("jkt-{tag}");
    let session: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO sessions (user_id, dpop_jkt, expires_at) \
         VALUES ($1, $2, now() + (interval '1 second' * $3::float8)) RETURNING id",
    )
    .bind(user_id)
    .bind(&jkt)
    .bind(offset)
    .fetch_one(pool)
    .await?;
    let refresh: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO refresh_tokens (user_id, client_id, dpop_jkt, scope, expires_at) \
         VALUES ($1, 'gc-client', $2, 'openid', now() + (interval '1 second' * $3::float8)) \
         RETURNING id",
    )
    .bind(user_id)
    .bind(&jkt)
    .bind(offset)
    .fetch_one(pool)
    .await?;
    let code = format!("code-{tag}");
    sqlx::query(
        "INSERT INTO authorization_codes \
         (code, client_id, user_id, redirect_uri, code_challenge, code_challenge_method, scope, expires_at) \
         VALUES ($1, 'gc-client', $2, 'https://rp.example/cb', 'challenge', 'S256', 'openid', \
                 now() + (interval '1 second' * $3::float8))",
    )
    .bind(&code)
    .bind(user_id)
    .bind(offset)
    .execute(pool)
    .await?;
    let browser: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO browser_sessions (user_id, expires_at) \
         VALUES ($1, now() + (interval '1 second' * $2::float8)) RETURNING id",
    )
    .bind(user_id)
    .bind(offset)
    .fetch_one(pool)
    .await?;
    Ok((session, refresh, code, browser))
}

async fn seed_user_and_client(pool: &PgPool) -> sqlx::Result<uuid::Uuid> {
    let user_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, opaque_envelope) VALUES ('gc@example.com', '\\x00') RETURNING id",
    )
    .fetch_one(pool)
    .await?;
    sqlx::query("INSERT INTO oauth_clients (client_id) VALUES ('gc-client')")
        .execute(pool)
        .await?;
    Ok(user_id)
}

/// Expired token rows are deleted once they are past the retention window -
/// and only then. Rows that expired recently (kept for incident forensics)
/// and live rows are untouched, in every table. The revocation events and
/// audit-log entries that mention a deleted row survive it: they carry no
/// foreign key into these tables, so there is nothing to cascade.
#[sqlx::test]
async fn expired_token_sweep_deletes_only_long_expired_rows_and_keeps_the_audit_trail(
    pool: PgPool,
) -> sqlx::Result<()> {
    use broauth_server::repository::expired_tokens::{
        EXPIRED_TOKEN_RETENTION_SECONDS as KEEP, ExpiredTokenRepository, ExpiredTokenTable,
    };

    let user_id = seed_user_and_client(&pool).await?;
    let (old_session, old_refresh, old_code, old_browser) =
        insert_token_rows(&pool, user_id, "long-expired", -(KEEP + 3600)).await?;
    insert_token_rows(&pool, user_id, "recently-expired", -(KEEP - 3600)).await?;
    insert_token_rows(&pool, user_id, "live", 3600).await?;

    sqlx::query(
        "INSERT INTO revocation_events (event_type, subject_id, set_payload) VALUES ('logout', $1, '{}')",
    )
    .bind(old_session)
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO audit_log (event_type, subject_id, details) VALUES ('disable_user', $1, '{}')",
    )
    .bind(user_id)
    .execute(&pool)
    .await?;

    let repo = ExpiredTokenRepository::new(&pool);
    for table in [
        ExpiredTokenTable::Sessions,
        ExpiredTokenTable::RefreshTokens,
        ExpiredTokenTable::AuthorizationCodes,
        ExpiredTokenTable::BrowserSessions,
    ] {
        let deleted = repo.delete_expired_batch(table, KEEP, 1000).await.unwrap();
        assert_eq!(
            deleted, 1,
            "{table:?}: exactly the one long-expired row must go"
        );
    }

    for (table, all_rows, by_id, gone) in [
        (
            "sessions",
            "SELECT count(*) FROM sessions",
            "SELECT count(*) FROM sessions WHERE id = $1",
            old_session,
        ),
        (
            "refresh_tokens",
            "SELECT count(*) FROM refresh_tokens",
            "SELECT count(*) FROM refresh_tokens WHERE id = $1",
            old_refresh,
        ),
        (
            "browser_sessions",
            "SELECT count(*) FROM browser_sessions",
            "SELECT count(*) FROM browser_sessions WHERE id = $1",
            old_browser,
        ),
    ] {
        let remaining: i64 = sqlx::query_scalar(all_rows).fetch_one(&pool).await?;
        assert_eq!(
            remaining, 2,
            "{table}: recently expired and live rows must remain"
        );
        let still_there: i64 = sqlx::query_scalar(by_id)
            .bind(gone)
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            still_there, 0,
            "{table}: the long-expired row must be deleted"
        );
    }
    let codes: Vec<String> =
        sqlx::query_scalar("SELECT code FROM authorization_codes ORDER BY code")
            .fetch_all(&pool)
            .await?;
    assert!(
        !codes.contains(&old_code),
        "the long-expired authorization code must be deleted"
    );
    assert_eq!(codes.len(), 2);

    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM revocation_events WHERE subject_id = $1")
            .bind(old_session)
            .fetch_one(&pool)
            .await?;
    let audit: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE subject_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await?;
    assert_eq!(
        events, 1,
        "the revocation event must outlive the session it revoked"
    );
    assert_eq!(audit, 1, "audit-log entries must be untouched by the sweep");
    Ok(())
}

/// A large backlog is cleared in bounded batches, never one unbounded delete:
/// a single statement over a million expired sessions would hold locks and
/// write-ahead log for its whole duration.
#[sqlx::test]
async fn expired_token_sweep_works_in_bounded_batches(pool: PgPool) -> sqlx::Result<()> {
    use broauth_server::repository::expired_tokens::{
        EXPIRED_TOKEN_RETENTION_SECONDS as KEEP, ExpiredTokenRepository, ExpiredTokenTable,
    };

    let user_id = seed_user_and_client(&pool).await?;
    for i in 0..25 {
        sqlx::query(
            "INSERT INTO sessions (user_id, dpop_jkt, expires_at) \
             VALUES ($1, $2, now() - (interval '1 second' * $3::float8))",
        )
        .bind(user_id)
        .bind(format!("batch-jkt-{i}"))
        .bind((KEEP + 60) as f64)
        .execute(&pool)
        .await?;
    }
    let repo = ExpiredTokenRepository::new(&pool);
    let mut batches = Vec::new();
    loop {
        let deleted = repo
            .delete_expired_batch(ExpiredTokenTable::Sessions, KEEP, 10)
            .await
            .unwrap();
        batches.push(deleted);
        if deleted == 0 {
            break;
        }
    }
    assert_eq!(
        batches,
        vec![10, 10, 5, 0],
        "each batch must be capped at the batch size"
    );
    Ok(())
}

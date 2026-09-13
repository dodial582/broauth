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

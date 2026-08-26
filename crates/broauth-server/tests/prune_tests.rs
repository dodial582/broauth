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

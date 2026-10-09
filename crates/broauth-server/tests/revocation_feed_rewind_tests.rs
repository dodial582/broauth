//! The two backstops that catch a database restore nobody remembered to
//! declare: the durable high-water mark (`ensure_feed_not_rewound`, checked at
//! startup) and the sticky in-memory mark (`409 feed_moved_backwards`, checked
//! on every feed request).
//!
//! Why these need their own tests rather than relying on the deployment drill
//! in `scripts/revocation-restore-drill.sh`: the drill proves the property
//! end-to-end with real containers and a real `pg_dump`, which is the only way
//! to show the file survives a restore - but it is not run by `cargo test`, so
//! nothing would stop a refactor from quietly removing either check. These run
//! every time.
//!
//! What is deliberately NOT asserted here: that detection repairs anything. A
//! restore resurrects `revoked_at`, so the grants are live again whatever the
//! feed says. Only rotating the generation revokes them. See
//! `docs/OPERATIONS.md` §6.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicI64;

use broauth_server::state::{DurableMark, FeedMark};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use broauth_server::repository::grants::ensure_feed_not_rewound;
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

mod common;

const FEED_TOKEN: &str = "rewind-tests-feed-token";

/// A unique path under Cargo's own per-target temp directory. Not `/tmp`
/// directly: this one is namespaced to the test target and cleaned with it.
fn mark_path(name: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("feed-marks");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(format!("{name}-{}", Uuid::new_v4()))
}

async fn append_events(pool: &PgPool, n: usize) -> i64 {
    for _ in 0..n {
        sqlx::query(
            "INSERT INTO revocation_events(event_type,subject_id,set_payload) \
             VALUES ('logout',$1,'{}')",
        )
        .bind(Uuid::new_v4())
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query_scalar("SELECT coalesce(max(sequence_number),0) FROM revocation_events")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The case the generation check cannot see. A `pg_dump` carries the stored
/// generation back with the data, so after a restore it still equals what
/// every consumer is sending and `feed_generation_mismatch` never fires. The
/// only local evidence left is that the feed now holds LESS than this
/// deployment has already served.
#[sqlx::test]
async fn a_feed_below_the_recorded_mark_refuses_to_start(pool: PgPool) {
    let path = mark_path("rewound");
    std::fs::write(&path, "7\n").unwrap();

    let live = append_events(&pool, 2).await;
    assert!(live < 7, "fixture must leave the feed below the mark");

    let err = ensure_feed_not_rewound(&pool, &path, false)
        .await
        .expect_err("a feed below the recorded mark must refuse to start");
    assert!(
        err.contains("moved BACKWARDS"),
        "the operator has to be able to tell what happened: {err}"
    );
    assert!(err.contains("FRESH UUID"), "and what to do about it: {err}");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap().trim(),
        "7",
        "a refusal must not lower the mark - the next start would then succeed"
    );
}

/// Rotating the generation IS the operator declaring the feed starts again
/// here, and it revokes every live grant on the way through. Without this the
/// documented recovery would be blocked by the very check meant to prompt it,
/// and the deployment would be wedged shut.
#[sqlx::test]
async fn rotating_the_generation_resets_the_mark(pool: PgPool) {
    let path = mark_path("rotated");
    std::fs::write(&path, "7\n").unwrap();
    let live = append_events(&pool, 2).await;

    let served = ensure_feed_not_rewound(&pool, &path, true)
        .await
        .expect("rotation must clear a stale mark, not refuse");
    assert_eq!(served, live);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap().trim(),
        live.to_string(),
        "the mark must now describe the restored feed"
    );
}

/// Ordinary operation: the feed grew, so record where it got to.
#[sqlx::test]
async fn an_advancing_feed_records_its_maximum(pool: PgPool) {
    let path = mark_path("advancing");
    let live = append_events(&pool, 3).await;

    let served = ensure_feed_not_rewound(&pool, &path, false)
        .await
        .expect("a feed that only grew must start");
    assert_eq!(served, live);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap().trim(),
        live.to_string()
    );
}

/// Pruning lowers the MINIMUM sequence number and never the maximum, so a
/// pruned feed must not look like a restored one.
#[sqlx::test]
async fn pruning_the_oldest_events_is_not_a_rewind(pool: PgPool) {
    let path = mark_path("pruned");
    let live = append_events(&pool, 4).await;
    ensure_feed_not_rewound(&pool, &path, false).await.unwrap();

    sqlx::query("DELETE FROM revocation_events WHERE sequence_number < $1")
        .bind(live)
        .execute(&pool)
        .await
        .unwrap();

    ensure_feed_not_rewound(&pool, &path, false)
        .await
        .expect("retention pruning must not be mistaken for a restore");
}

/// A mark that cannot be parsed is not evidence of anything, and guessing
/// either direction is wrong: guessing low serves a rewound feed, guessing
/// high wedges a healthy one. Refuse and say so.
#[sqlx::test]
async fn an_unparseable_mark_is_refused_not_guessed(pool: PgPool) {
    let path = mark_path("corrupt");
    std::fs::write(&path, "not a number\n").unwrap();

    let err = ensure_feed_not_rewound(&pool, &path, false)
        .await
        .expect_err("an unreadable mark must not be silently ignored");
    assert!(err.contains("refusing to guess"), "{err}");
}

async fn feed_request(app: &axum::Router, since: i64) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/oidc/revocations?since={since}"))
                .header("authorization", format!("Bearer {FEED_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

async fn app_with_mark(pool: PgPool, mark: i64) -> (axum::Router, common::SignerGuard) {
    app_with_durable_mark(pool, mark, None).await
}

async fn app_with_durable_mark(
    pool: PgPool,
    mark: i64,
    durable: Option<&std::path::Path>,
) -> (axum::Router, common::SignerGuard) {
    let (issuer, http_client, guard) = common::spawn_test_issuer().await;
    let state = AppState {
        policy: Default::default(),
        pool,
        issuer: Arc::new(issuer),
        issuer_url: "https://broauth.test".to_string(),
        revocation_feed_token: Some(FEED_TOKEN.to_string()),
        feed_watermark: Arc::new(FeedMark {
            highest: AtomicI64::new(mark),
            durable: std::sync::Mutex::new(durable.map(|path| DurableMark {
                path: path.to_path_buf(),
                written: mark,
            })),
            ..Default::default()
        }),
        resource_servers: Default::default(),
        http_client,
        at_rest_identity: Arc::new(age::x25519::Identity::generate()),
        dpop_validity_seconds: 60,
        dpop_prune_interval_seconds: 300,
        trusted_proxy_ips: Arc::new(Vec::new()),
        trusted_proxy_hops: 1,
        cors_allowed_origins: Arc::new(Vec::new()),
        rate_limits: Default::default(),
    };
    (router(state), guard)
}

/// The running-process half of the same property, and the one that protects a
/// consumer whose cursor sits at or BELOW the restored maximum - the case
/// `cursor_ahead_of_feed` cannot reach, because that cursor is not ahead of
/// anything.
#[sqlx::test]
async fn a_feed_below_the_in_memory_mark_answers_409(pool: PgPool) {
    let live = append_events(&pool, 3).await;
    let (app, _signers) = app_with_mark(pool, live + 100).await;

    let (status, body) = feed_request(&app, 0).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "feed_moved_backwards");
    assert_eq!(body["highest_served"], live + 100);
    assert_eq!(body["newest_available"], live);
}

/// Sticky: new events pushing the sequence back up must NOT clear the
/// conflict. Everything the restore lost is still missing, so resolving
/// itself would mean serving a feed with a hole in it.
#[sqlx::test]
async fn the_conflict_does_not_clear_itself_as_the_feed_catches_up(pool: PgPool) {
    let live = append_events(&pool, 2).await;
    let (app, _signers) = app_with_mark(pool.clone(), live + 2).await;

    assert_eq!(feed_request(&app, 0).await.0, StatusCode::CONFLICT);
    append_events(&pool, 5).await; // now past the mark again
    let (status, body) = feed_request(&app, 0).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a rewound feed must stay refused until an operator intervenes: {body}"
    );
}

/// The control. Without it the two tests above would pass just as well
/// against an endpoint that answered 409 to everything.
#[sqlx::test]
async fn an_intact_feed_still_serves(pool: PgPool) {
    append_events(&pool, 3).await;
    let (app, _signers) = app_with_mark(pool, 0).await;

    let (status, body) = feed_request(&app, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["events"].as_array().unwrap().len(), 3);
}

/// The window this closes: with a periodic flush, a coordinator killed
/// between serving a sequence number and the next flush left no record that
/// it had served it, so a restore to a point inside that window started
/// cleanly. The mark must therefore be on disk by the time the response
/// exists, not shortly afterwards.
#[sqlx::test]
async fn the_mark_is_durable_before_the_response_is_served(pool: PgPool) {
    let path = mark_path("writethrough");
    std::fs::write(&path, "0\n").unwrap();
    let live = append_events(&pool, 3).await;
    let (app, _signers) = app_with_durable_mark(pool, 0, Some(&path)).await;

    let (status, body) = feed_request(&app, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Read immediately: no sleep, no flush interval to wait out. If this
    // needs a pause to pass, the guarantee is not the one being claimed.
    assert_eq!(
        std::fs::read_to_string(&path).unwrap().trim(),
        live.to_string(),
        "the served maximum must already be on disk"
    );
}

/// Only an ADVANCE writes. Many consumers polling the same maximum - the
/// normal steady state - must not each pay for a write.
#[sqlx::test]
async fn polling_the_same_maximum_does_not_rewrite_the_mark(pool: PgPool) {
    let path = mark_path("norewrite");
    std::fs::write(&path, "0\n").unwrap();
    append_events(&pool, 2).await;
    let (app, _signers) = app_with_durable_mark(pool, 0, Some(&path)).await;

    assert_eq!(feed_request(&app, 0).await.0, StatusCode::OK);
    let first = std::fs::metadata(&path).unwrap().modified().unwrap();
    // `since=0` each time, because a cursor above zero must carry the
    // generation or the feed answers 409 by design - see the module docs.
    for _ in 0..5 {
        assert_eq!(feed_request(&app, 0).await.0, StatusCode::OK);
    }
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        first,
        "a poll that advances nothing must not touch the file"
    );
}

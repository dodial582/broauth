//! DPoP proof replay under real concurrency (RFC 9449 §11.1).
//!
//! `JtiReplayRepository::check_and_record` claims atomicity from a single
//! `INSERT ... ON CONFLICT (jti) DO NOTHING` on the primary key. Before
//! DESIGN_DELTA #175 nothing exercised that claim with simultaneous requests:
//! every replay test presented the second copy after the first had finished.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use broauth_server::repository::JtiReplayRepository;
use sqlx::PgPool;

#[sqlx::test]
async fn simultaneous_presentations_of_one_jti_admit_exactly_one(pool: PgPool) {
    const RACERS: usize = 64;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(RACERS));
    let mut handles = Vec::with_capacity(RACERS);
    for _ in 0..RACERS {
        let pool = pool.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            JtiReplayRepository::new(&pool)
                .check_and_record("the-same-jti-presented-64-times-at-once")
                .await
                .unwrap()
        }));
    }
    let mut admitted = 0;
    for h in handles {
        if h.await.unwrap() {
            admitted += 1;
        }
    }
    assert_eq!(
        admitted, 1,
        "{admitted} of {RACERS} simultaneous presentations of one jti were accepted - \
         exactly one may be; every other is a replay"
    );
}

#[sqlx::test]
async fn distinct_jtis_presented_simultaneously_are_all_admitted(pool: PgPool) {
    let mut handles = Vec::new();
    for i in 0..32 {
        let pool = pool.clone();
        handles.push(tokio::spawn(async move {
            JtiReplayRepository::new(&pool)
                .check_and_record(&format!("distinct-jti-{i}"))
                .await
                .unwrap()
        }));
    }
    for h in handles {
        assert!(
            h.await.unwrap(),
            "a fresh jti must never be treated as a replay"
        );
    }
}

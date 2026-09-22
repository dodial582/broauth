//! Does the *shipped default* service-protection sizing actually support the
//! deployment it claims to? `docs/FROST_SCALE_REPORT.md` §2 found that it did
//! not: the global "cheap" bucket refilled at ~4.17/s against a 100k-user
//! refresh floor of ~28/s, so the limiter - not FROST, not Postgres - was the
//! binding constraint on the whole deployment, by about 6.7x.
//!
//! These tests pin both halves of the fix, against
//! `RateLimitConfig::default()` itself rather than any test-local numbers,
//! so that lowering a default back under the documented floor fails here:
//!
//! 1. the sustained refresh floor is admitted indefinitely, and
//! 2. the bucket still sheds load - it did not become a formality.
//!
//! **Why these drive the repository directly** instead of the real router,
//! unlike `rate_limit_tests.rs`/`rate_limit_redesign_tests.rs` (which stay on
//! deliberately small values, see their `TEST_RATE_LIMITS`): a 160/s valve
//! cannot be exercised by a caller slower than 160/s, and a sequential
//! in-process HTTP loop is not reliably faster than that on every machine.
//! Driving the bucket directly and controlling `updated_at` - the only input
//! to its refill arithmetic - makes the result deterministic rather than a
//! function of how fast the test host happens to be. The routing and
//! middleware wiring these values flow through is already covered by the two
//! files above; what is unproven without this file is whether the *numbers*
//! support 100k users.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use broauth_server::rate_limit::RateLimitConfig;
use broauth_server::repository::ServiceProtectionRepository;
use sqlx::PgPool;

/// The 100k-user refresh floor `docs/FROST_SCALE_REPORT.md` measures against:
/// 100_000 active users / 3600s access-token lifetime = 27.8, rounded up.
const REFRESH_FLOOR_PER_SECOND: u32 = 28;

/// Moves a bucket's `updated_at` back by `seconds`, which is exactly how the
/// refill term (`extract(epoch FROM (now() - updated_at)) * refill`) sees a
/// real second of elapsed wall-clock time - without spending one.
async fn advance_clock(pool: &PgPool, resource_class: &str, seconds: f64) {
    sqlx::query(
        "UPDATE service_protection_buckets
         SET updated_at = updated_at - make_interval(secs => $2)
         WHERE resource_class = $1",
    )
    .bind(resource_class)
    .bind(seconds)
    .execute(pool)
    .await
    .unwrap();
}

async fn set_tokens(pool: &PgPool, resource_class: &str, tokens: f64) {
    sqlx::query(
        "UPDATE service_protection_buckets
         SET tokens = $2, updated_at = now()
         WHERE resource_class = $1",
    )
    .bind(resource_class)
    .bind(tokens)
    .execute(pool)
    .await
    .unwrap();
}

/// Drains a bucket to empty AND pins `updated_at` into the future, so the very
/// next `try_consume` sees a non-positive elapsed and cannot refill a token
/// before the check. Without this, at the shipped 160/s refill even the ~7ms
/// of inter-statement latency routine on a CI Postgres service container
/// refills one token, and a "drained" bucket spuriously admits - the exact
/// flake that failed CI on this test. The next `set_tokens`/`advance_clock`
/// overwrites `updated_at`, so the future stamp never leaks into later checks.
async fn empty_and_freeze(pool: &PgPool, resource_class: &str) {
    sqlx::query(
        "UPDATE service_protection_buckets
         SET tokens = 0, updated_at = now() + interval '1 hour'
         WHERE resource_class = $1",
    )
    .bind(resource_class)
    .execute(pool)
    .await
    .unwrap();
}

/// The property the shipped defaults previously failed: a 100k-user
/// deployment's steady refresh load must pass the global cheap bucket
/// indefinitely, not just until an initial burst allowance is spent.
///
/// Sustaining for 30 simulated seconds rather than asserting
/// `refill >= 28` directly is the point - a token bucket whose refill is
/// under the offered rate drains monotonically, so it would admit the early
/// seconds and only then begin rejecting. Anything that survives 30 full
/// seconds at the floor with a bucket still at capacity is stable, not
/// merely slow to fail.
#[sqlx::test]
async fn cheap_class_defaults_admit_the_100k_refresh_floor_indefinitely(
    pool: PgPool,
) -> sqlx::Result<()> {
    let config = RateLimitConfig::default();
    let repo = ServiceProtectionRepository::new(&pool);

    for second in 0..30u32 {
        advance_clock(&pool, "cheap", 1.0).await;
        for request in 0..REFRESH_FLOOR_PER_SECOND {
            let admitted = repo
                .try_consume(
                    "cheap",
                    config.service_cheap_capacity,
                    config.service_cheap_refill_per_second,
                )
                .await?;
            assert!(
                admitted,
                "the shipped default cheap-class sizing (capacity {}, refill {}/s) \
                 rejected request {request} of second {second} at the documented \
                 100k-user refresh floor of {REFRESH_FLOOR_PER_SECOND}/s - this is \
                 the exact failure docs/FROST_SCALE_REPORT.md Sec.2 found at the \
                 old ~4.17/s refill",
                config.service_cheap_capacity, config.service_cheap_refill_per_second,
            );
        }
    }

    // Stability, not just survival: at 28/s offered against a 160/s refill the
    // bucket should still be pinned at capacity after 30 seconds, having never
    // drawn down its burst allowance at all.
    let tokens: f64 = sqlx::query_scalar(
        "SELECT tokens FROM service_protection_buckets WHERE resource_class = $1",
    )
    .bind("cheap")
    .fetch_one(&pool)
    .await?;
    assert!(
        tokens > config.service_cheap_capacity * 0.9,
        "after 30s at the refresh floor the bucket should sit near capacity \
         ({}), not be drawing down its burst allowance - found {tokens}",
        config.service_cheap_capacity,
    );
    Ok(())
}

/// The other half: raising the ceiling for real traffic must not turn the
/// valve off. A caller that has already exhausted the burst allowance is
/// rejected, and one sustaining a rate above the refill keeps being rejected
/// - which is what "sheds load" means for a token bucket.
#[sqlx::test]
async fn cheap_class_defaults_still_shed_a_flood_past_the_sustained_ceiling(
    pool: PgPool,
) -> sqlx::Result<()> {
    let config = RateLimitConfig::default();
    let repo = ServiceProtectionRepository::new(&pool);

    // Create the row, then stand in for a flood that has already drained the
    // burst allowance. Draining by direct write rather than by issuing
    // `capacity` real consumes is deliberate: the loop would take real time,
    // during which the bucket legitimately refills, making "is it empty yet"
    // a race against the test host's own speed.
    repo.try_consume(
        "cheap",
        config.service_cheap_capacity,
        config.service_cheap_refill_per_second,
    )
    .await?;
    empty_and_freeze(&pool, "cheap").await;

    let admitted = repo
        .try_consume(
            "cheap",
            config.service_cheap_capacity,
            config.service_cheap_refill_per_second,
        )
        .await?;
    assert!(
        !admitted,
        "an exhausted cheap bucket must reject - if the shipped defaults \
         cannot reject at all, the service-protection layer is a formality \
         and the deployment has no shed-load valve"
    );

    // One second of refill must buy exactly one second of budget - not an
    // unbounded amount. This is what bounds a sustained flood: an attacker
    // offering more than `service_cheap_refill_per_second` gets the excess
    // shed, forever, no matter how long they keep going.
    //
    // Checked on a FROZEN clock (DESIGN_DELTA #175): setup and every consume
    // run in one transaction, where Postgres fixes `now()` at the
    // transaction's start, so exactly 1.0s of refill is available and no
    // wall-clock time leaks in while the loop runs. That makes the assertion
    // exact. (An earlier version ran on the wall clock with a 2x bound and
    // flaked on a loaded CI runner: 351 admitted against 320, run
    // 35648013255.) Real-time behaviour is pinned separately, in
    // `cheap_class_refill_on_the_wall_clock_is_bounded_by_measured_elapsed_time`.
    let ceiling = config.service_cheap_refill_per_second;
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE service_protection_buckets
         SET tokens = 0, updated_at = now() - interval '1 second'
         WHERE resource_class = 'cheap'",
    )
    .execute(&mut *tx)
    .await?;
    let mut admitted_after_one_second = 0u32;
    for _ in 0..(ceiling as u32 * 3) {
        if ServiceProtectionRepository::try_consume_on(
            &mut tx,
            "cheap",
            config.service_cheap_capacity,
            config.service_cheap_refill_per_second,
        )
        .await?
        {
            admitted_after_one_second += 1;
        } else {
            break;
        }
    }
    tx.rollback().await?;

    assert_eq!(
        admitted_after_one_second, ceiling as u32,
        "exactly one second of refill at {ceiling}/s must admit exactly {ceiling} - \
         more means the bucket is not metering recovery at its configured rate"
    );
    Ok(())
}

/// The same refill on the REAL clock, as production runs it: wall-clock time
/// passes during the loop and legitimately refills more tokens, so the bound
/// is computed from the elapsed time actually measured rather than guessed.
/// It fails if the bucket refills faster than its configured rate on real
/// time, and cannot flake on a slow host, because a slow host simply measures
/// a longer elapsed time.
#[sqlx::test]
async fn cheap_class_refill_on_the_wall_clock_is_bounded_by_measured_elapsed_time(
    pool: PgPool,
) -> sqlx::Result<()> {
    let config = RateLimitConfig::default();
    let repo = ServiceProtectionRepository::new(&pool);
    let ceiling = config.service_cheap_refill_per_second;
    repo.try_consume(
        "cheap",
        config.service_cheap_capacity,
        config.service_cheap_refill_per_second,
    )
    .await?;

    let started = std::time::Instant::now();
    set_tokens(&pool, "cheap", 0.0).await;
    advance_clock(&pool, "cheap", 1.0).await;
    let mut admitted = 0u32;
    for _ in 0..(ceiling as u32 * 10) {
        if repo
            .try_consume(
                "cheap",
                config.service_cheap_capacity,
                config.service_cheap_refill_per_second,
            )
            .await?
        {
            admitted += 1;
        } else {
            break;
        }
    }
    let elapsed = started.elapsed().as_secs_f64();

    // Tokens available = 1s of refill + everything refilled since `started`
    // (plus a small allowance for host/DB clock granularity). Each admission
    // costs one token.
    let upper = (ceiling * (1.0 + elapsed + 0.05)).floor() as u32 + 1;
    assert!(
        admitted >= ceiling as u32,
        "one second of refill must admit at least {ceiling}, got {admitted}"
    );
    assert!(
        admitted <= upper,
        "admitted {admitted} in {elapsed:.3}s, but at {ceiling}/s at most {upper} \
         tokens can have refilled - the bucket refills faster than configured"
    );
    Ok(())
}

/// The expensive class exists so real FROST ceremonies cannot be driven at
/// cheap-class rates. Its shipped default was ~0.33/s, which cannot onboard
/// a large user base at all; this pins the sizing that replaced it against
/// the same launch-onboarding arithmetic documented on `RateLimitConfig`.
#[sqlx::test]
async fn expensive_class_defaults_admit_a_real_onboarding_rate(pool: PgPool) -> sqlx::Result<()> {
    let config = RateLimitConfig::default();
    let repo = ServiceProtectionRepository::new(&pool);

    // 10% of a 100k base onboarding across a 4-hour window: 10_000 / 14_400 =
    // 0.69/s. Rounded up to a whole request per second, sustained.
    for second in 0..30u32 {
        advance_clock(&pool, "expensive", 1.0).await;
        let admitted = repo
            .try_consume(
                "expensive",
                config.service_expensive_capacity,
                config.service_expensive_refill_per_second,
            )
            .await?;
        assert!(
            admitted,
            "the expensive class rejected a single registration in second \
             {second}; at the shipped 0.33/s default a launch onboarding \
             10% of a 100k base in 4 hours (0.69/s) could not complete"
        );
    }
    Ok(())
}

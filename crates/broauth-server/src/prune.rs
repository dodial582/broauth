//! Background maintenance for tables whose rows become provably useless
//! after a bounded amount of time - `dpop_jti_replay`, and the
//! `session_superseded` rows in `revocation_events`
//! (docs/DESIGN_DELTA.md's pruning entry, closing the residual named in
//! item 84 and `docs/AUDIT_NOTES.md` item 8). A row in that table can
//! only ever matter while a DPoP proof carrying its `jti` could still
//! pass `dpop::verify_fresh_dpop_proof`'s freshness check; once a row is
//! older than `AppState::dpop_validity_seconds`, deleting it destroys no
//! real replay protection, because the freshness check would already
//! reject that jti's proof on `iat` alone, before the database is ever
//! consulted.

use std::time::Duration;

use sqlx::PgPool;

use crate::rate_limit::RATE_LIMIT_COUNTER_RETENTION_SECONDS;
use crate::repository::expired_tokens::{
    EXPIRED_TOKEN_DELETE_BATCH, EXPIRED_TOKEN_MAX_BATCHES_PER_TICK,
    EXPIRED_TOKEN_RETENTION_SECONDS, ExpiredTokenRepository, ExpiredTokenTable,
};
use crate::repository::flow_correlation::FLOW_CORRELATION_TTL_SECONDS;
use crate::repository::{
    FlowCorrelationRepository, JtiReplayRepository, RateLimitRepository, RevocationEventRepository,
};

/// Spawns a detached `tokio` task that sweeps `dpop_jti_replay` every
/// `interval_seconds`, deleting rows older than `retention_seconds`, for
/// as long as the process runs. Fire-and-forget by design - the returned
/// `JoinHandle` is not awaited anywhere, mirroring how `axum::serve` itself
/// runs the request-handling future to completion independently: neither
/// task blocks the other, and a request in flight never waits on a prune
/// sweep (nor vice versa). If the deletion query itself fails (a transient
/// connection problem, for instance), the error is logged and the loop
/// keeps running on the same interval - a failed prune sweep shrinks a
/// table by one fewer sweep's worth of rows, not a reason to take the
/// whole server down.
pub fn spawn_dpop_jti_prune_task(
    pool: PgPool,
    interval_seconds: u64,
    retention_seconds: i64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_seconds));
        // The first tick fires immediately (tokio::time::interval's own
        // documented behavior); harmless here (an empty or near-empty
        // table prunes to nothing in microseconds), and means a
        // long-running process never waits a full interval before its
        // first sweep.
        loop {
            ticker.tick().await;
            match JtiReplayRepository::new(&pool)
                .prune_older_than(retention_seconds)
                .await
            {
                Ok(0) => tracing::debug!("dpop_jti_replay prune: 0 rows deleted"),
                Ok(deleted) => tracing::info!("dpop_jti_replay prune: {deleted} rows deleted"),
                Err(e) => tracing::error!("dpop_jti_replay prune failed: {e}"),
            }
        }
    })
}

/// Sweeps `session_superseded` rows out of `revocation_events`, same
/// fire-and-forget shape as the `dpop_jti_replay` task above.
///
/// The retention window is what a feed consumer may be offline for and still
/// catch up by cursor. Past it, the consumer is told to rebuild
/// (`409 cursor_behind_retention`) rather than silently handed a page that
/// skips the events it missed - a revocation feed that drops events quietly
/// fails open, which is worse than having no feed.
pub fn spawn_revocation_event_prune_task(
    pool: PgPool,
    interval_seconds: u64,
    retention_seconds: i64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_seconds));
        loop {
            ticker.tick().await;
            match RevocationEventRepository::new(&pool)
                .prune_supersessions_older_than(retention_seconds)
                .await
            {
                Ok(0) => tracing::debug!("revocation_events prune: 0 rows deleted"),
                Ok(deleted) => tracing::info!("revocation_events prune: {deleted} rows deleted"),
                Err(e) => tracing::error!("revocation_events prune failed: {e}"),
            }
        }
    })
}

/// Sweeps the rows that unauthenticated traffic creates and nothing else ever
/// removed: expired OPAQUE start/finish correlation rows, and rate-limit
/// counters for long-finished windows. Without it, anyone could grow
/// `login_flow_correlation` and `registration_flow_correlation` by calling
/// `start` and never finishing, and ordinary traffic grew `rate_limit_counters`
/// by one row per client, per route, per minute, forever.
///
/// Both sweeps are indexed range deletes (`migrations/0025`), and each is safe
/// against live use: `take_*` already refuse flows past the same TTL, and
/// counter retention outlives every window.
pub fn spawn_ephemeral_state_prune_task(
    pool: PgPool,
    interval_seconds: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_seconds));
        loop {
            ticker.tick().await;
            match FlowCorrelationRepository::new(&pool)
                .prune_older_than(FLOW_CORRELATION_TTL_SECONDS)
                .await
            {
                Ok(0) => tracing::debug!("flow_correlation prune: 0 rows deleted"),
                Ok(deleted) => tracing::info!("flow_correlation prune: {deleted} rows deleted"),
                Err(e) => tracing::error!("flow_correlation prune failed: {e}"),
            }
            match RateLimitRepository::new(&pool)
                .prune_windows_older_than(RATE_LIMIT_COUNTER_RETENTION_SECONDS)
                .await
            {
                Ok(0) => tracing::debug!("rate_limit_counters prune: 0 rows deleted"),
                Ok(deleted) => tracing::info!("rate_limit_counters prune: {deleted} rows deleted"),
                Err(e) => tracing::error!("rate_limit_counters prune failed: {e}"),
            }
        }
    })
}

/// Deletes token rows more than `EXPIRED_TOKEN_RETENTION_SECONDS` past expiry
/// from `sessions`, `refresh_tokens`, `authorization_codes` and
/// `browser_sessions` - see `repository::expired_tokens` for what is kept
/// (the revocation and audit trail) and what is not.
///
/// Each table is cleared in batches of `EXPIRED_TOKEN_DELETE_BATCH`, at most
/// `EXPIRED_TOKEN_MAX_BATCHES_PER_TICK` per sweep, so a large backlog drains
/// over successive sweeps instead of one sweep holding locks for minutes.
pub fn spawn_expired_token_prune_task(
    pool: PgPool,
    interval_seconds: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_seconds));
        loop {
            ticker.tick().await;
            let repo = ExpiredTokenRepository::new(&pool);
            for table in ExpiredTokenTable::ALL {
                let mut deleted = 0u64;
                for _ in 0..EXPIRED_TOKEN_MAX_BATCHES_PER_TICK {
                    match repo
                        .delete_expired_batch(
                            table,
                            EXPIRED_TOKEN_RETENTION_SECONDS,
                            EXPIRED_TOKEN_DELETE_BATCH,
                        )
                        .await
                    {
                        Ok(batch) => {
                            deleted += batch;
                            if batch < EXPIRED_TOKEN_DELETE_BATCH as u64 {
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::error!("{} expired-token prune failed: {e}", table.name());
                            break;
                        }
                    }
                }
                if deleted == 0 {
                    tracing::debug!("{} expired-token prune: 0 rows deleted", table.name());
                } else {
                    tracing::info!(
                        "{} expired-token prune: {deleted} rows deleted",
                        table.name()
                    );
                }
            }
        }
    })
}

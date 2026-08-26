//! Background maintenance for tables whose rows become provably useless
//! after a bounded amount of time - currently just `dpop_jti_replay`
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

use crate::repository::JtiReplayRepository;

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

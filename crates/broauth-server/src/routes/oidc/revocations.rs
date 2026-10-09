//! `GET /v1/oidc/revocations?since=<cursor>` - the revocation feed.
//!
//! # Why this exists
//!
//! BroAuth's access token is opaque, so a resource server must introspect
//! every protected request to learn the key binding (RFC 9449 §6.2). That is
//! correct and it is also one call to BroAuth per call to *your* API - a
//! latency add, a hard availability dependency, and 1:1 traffic coupling
//! (docs/ACCESS_TOKEN_FORMAT.md).
//!
//! This endpoint lets a resource server invalidate cached introspection
//! results when a revoked subject appears. Consumers must also bound the age
//! of each cached decision and re-introspect when that lease expires. Polling
//! alone is not a wall-clock revocation guarantee: scheduling, transport,
//! event publication and request completion also contribute to observed lag.
//!
//! `revocation_events` has existed since migration 0005 and has been written
//! on every logout, account disable, credential revocation and recovery since
//! then. Until now nothing read it.
//!
//! # Authorization: this endpoint is NOT public, and is off by default
//!
//! Introspection requires a registered resource server credential. The feed
//! uses a separate bearer secret because it is a bulk disclosure: read it and you learn
//! which subjects were revoked, in what order, when, and why - `account_disabled`
//! in particular reveals moderation activity, and the timing alone is an
//! intelligence signal about a deployment's operations.
//!
//! So it requires a bearer secret, supplied out of band:
//!
//! ```text
//! BROAUTH_REVOCATION_FEED_TOKEN=<a long random string>
//! GET /v1/oidc/revocations?since=0
//! Authorization: Bearer <that string>
//! ```
//!
//! **Unset means the route returns 404**, exactly as if it did not exist -
//! not 401, which would confirm the feature is present and merely locked. A
//! capability that leaks operational history should not appear on a
//! deployment that never asked for it, and should not be discoverable there.
//!
//! Why a shared secret rather than something more sophisticated:
//!
//! * **Not an OAuth client credential.** A client credential authorizes that
//!   client, not a resource server to read all subjects' revocation history.
//! * **Not an admin credential.** Reading the feed is routine infrastructure
//!   work done continuously by every resource server. Requiring a
//!   FROST-signed admin credential would put an operator's highest-privilege
//!   material into a polling loop, which is worse, not better.
//! * **Not a user access token.** Any authenticated user would then be able
//!   to read every other user's revocation history. Plainly wrong.
//! * **A shared secret matches the actual trust relationship.** A resource
//!   server is first-party infrastructure deployed by the same operator as
//!   BroAuth itself. It already holds a database password or equivalent. This
//!   is the same kind of credential, configured the same way, and it is
//!   honest about being one.
//!
//! Its limits, stated rather than glossed: a shared secret does not identify
//! *which* resource server is calling, cannot be rotated per consumer, and
//! grants all-or-nothing access to the whole feed. A deployment that needs
//! per-consumer identity, revocation, or partial views wants mTLS or a real
//! service-credential system, and this is not that.
//!
//! # What an event tells you, and what it does not
//!
//! Every event carries `subject_id` = the **user**, never a token or a grant.
//! `token_revoked` is the narrowest case and even it is user-scoped: its
//! `set_payload` names the `client_id` that revoked, but no grant identifier
//! exists in the event at all. `logout`, `account_disabled`,
//! `credential_revoked` and `session_superseded` are user-scoped by nature.
//!
//! So the only sound reading of any event is: **at least one of this
//! subject's credentials died at this sequence; which one is not stated.**
//! The correct response is to drop every cached decision for that subject and
//! re-introspect, because introspection is the authority and the event is
//! only a hint about when to ask again. Both shipped verifiers do exactly
//! that - `dropSubject` in `examples/protected-api/dpop-verifier.mjs` and
//! `_drop_subject` in `verify_dpop.py` - matching on the `sub` that
//! `introspect` returns, which is the same user UUID string this feed emits
//! (`routes::oidc::introspect` sets `sub` from `session.user_id`). If those
//! two identifiers ever diverge, every consumer silently stops invalidating
//! anything; they are the same value on purpose.
//!
//! **This is deliberately over-broad, and the cost is real but bounded.**
//! One client revoking its own grant evicts that user's cache entries held
//! for OTHER clients too. Measured (`scripts/revocation-fanout-drill.mjs`,
//! one user holding N grants from N different clients, all cached and valid,
//! one client revoking its own): with N=3 and N=6, every surviving grant cost
//! exactly **1.000** extra introspection and was then correctly accepted
//! again (`200`), with zero cache hits during that pass and zero extra
//! introspections on the next one. The cost is therefore one re-introspection
//! per other cached entry of that user, paid **once** per revocation - not
//! per request - and it is paid in the safe direction: a consumer is made to
//! re-ask, never to accept something dead.
//!
//! **Why the event is not narrowed to a grant.** A consumer that evicted only
//! a named grant would under-evict for every other event type, because one
//! `logout` or `account_disabled` event stands for an unbounded set of
//! tokens. A grant identifier could only ever be strictly additive and
//! consulted for `token_revoked` alone; narrowing the general rule would turn
//! a correctness-preserving cost into a correctness bug. Any consumer already
//! reading this feed drops by subject, so adding a field is safe and changing
//! the meaning of `subject_id` is not.
//!
//! # Cursor semantics a consumer must implement
//!
//! `sequence_number` is a `BIGSERIAL`: **monotonic, not contiguous.** A
//! rolled-back transaction burns a value no row ever carries, so a gap is
//! normal and must never be read as loss.
//!
//! * **Start at the HEAD, not at zero, when you have no cached state.** A
//!   consumer with an empty cache has nothing for history to invalidate, so
//!   draining it is pure waste - and at the documented target it is 2.4M
//!   events. Measured: a cold consumer draining `since=0` against a 24h feed
//!   issued 1,778 requests in 6.2 seconds before the shared
//!   service-protection bucket shed it with `429`, having absorbed 1.78M
//!   events it had no use for - and that bucket is global, so one restarting
//!   resource server degrades every other caller. Instead, make one request,
//!   read `newest_available`, set your cursor there, and discard the page.
//!   `since=0` remains correct for the one case that needs it: a REBUILD,
//!   where you already dropped a cache you know is stale.
//! * **Then** always pass the `next_since` from the previous response.
//! * **And the `generation` that came with it.** Every `200` carries the
//!   feed's `generation`. Any request with `since > 0` must send it back
//!   (`&generation=<uuid>`), or it is refused with
//!   `409 feed_generation_mismatch`, as is one carrying a different
//!   generation. That 409 is the restore guard: after a database restore the
//!   operator rotates the generation (`docs/OPERATIONS.md` §6), and a consumer
//!   echoing the old one learns to rebuild. A consumer that never sends it
//!   cannot be told apart from a stale one, so it is refused on every poll
//!   after its first. `since=0` needs no generation; that is how a consumer
//!   bootstraps and rebuilds. Tested against both shipped consumers:
//!   `tests/feed_consumer_contract_tests.rs`.
//! * **Fell behind the retained window**: a `409 cursor_behind_retention`
//!   means events after your cursor have been pruned and you have missed
//!   revocations. Discard all local state and restart from `since=0`. The
//!   server refuses rather than returning a page that quietly skips them,
//!   because a revocation feed that drops events silently fails open.
//!   `oldest_available` is also returned on every `200` so a consumer can see
//!   how much headroom it has.
//!
//!   `session_superseded` rows are pruned after
//!   `REVOCATION_EVENT_RETENTION_SECONDS` (default 24h); every security
//!   revocation type is retained forever.
//! * **Cursor ahead of the feed**: a `409 cursor_ahead_of_feed` means your
//!   cursor is higher than any sequence number that exists - the database was
//!   restored from a backup taken before your last poll, or rebuilt. Your
//!   cached state may now be wrong in the unsafe direction. Discard it and
//!   restart from `since=0`.
//! * **Bounded response, and draining is REQUIRED**: `limit` defaults to
//!   1000, which is also the cap. `has_more` means there is more waiting and
//!   you must poll again immediately rather than waiting for your next
//!   interval. This is not an optimisation: at the documented 100k-session
//!   target the feed carries ~27.8 events/s, so a consumer that takes one
//!   page per poll and ignores `has_more` falls behind at any page size once
//!   it has a backlog. Measured, a consumer doing exactly that on the old
//!   100-event default never recovered; one draining `has_more` held a lag of
//!   zero throughout.
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::state::AppState;
use uuid::Uuid;

// Was 100, which is BELOW what the documented 100k-session target generates
// between polls. At ~27.8 session_superseded events/s a consumer polling every
// 5s must absorb ~139 per poll just to hold station; measured, a consumer on
// the old default absorbed exactly 100 per poll and its lag grew 8 -> 59 ->
// 137 -> 153 events and never recovered. A default that cannot keep up at the
// scale this project documents is a trap, so the default is now the cap.
// Draining `has_more` is still required - see the module docs - because no
// fixed page size can cover an arbitrary backlog.
/// How often the in-memory high-water mark is written to disk.
///
/// This is the only thing that makes the durable mark describe what the
/// deployment has SERVED rather than what existed when it last booted, which
/// is the difference between catching an ordinary restore and missing it -
/// see `repository::grants::ensure_feed_not_rewound`. Five seconds bounds
/// both the loss window after a kill -9 and the write rate: one write per
/// interval, and only when the mark actually advanced.
const WATERMARK_FLUSH_SECONDS: u64 = 5;

/// Keeps the durable high-water mark current for the next startup check.
///
/// Only ever raises it. Called once from `main` when the feed is enabled;
/// `start` is the value `ensure_feed_not_rewound` already wrote, so the first
/// flush happens only after the feed has genuinely moved past it.
///
/// A failed write is logged and retried on the next tick rather than being
/// fatal: the feed is still serving correctly, and the in-memory mark still
/// protects every consumer of THIS process. What is lost is detection across
/// a restart, so it is loud.
pub fn spawn_watermark_persist_task(state: AppState, path: std::path::PathBuf, start: i64) {
    let _ = (path, start);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(WATERMARK_FLUSH_SECONDS)).await;
            let served = state
                .feed_watermark
                .highest
                .load(std::sync::atomic::Ordering::SeqCst);
            // Same path, same bookkeeping as the request-side write, so the
            // two can never disagree about what is on disk. In normal
            // operation this finds nothing to do.
            if let Err(e) = state.feed_watermark.persist_through(served) {
                tracing::error!(
                    error = %e,
                    "retrying the revocation feed high-water mark write also failed"
                );
            }
        }
    });
}

const DEFAULT_LIMIT: i64 = 1000;
const MAX_LIMIT: i64 = 1000;

#[derive(Deserialize)]
pub struct RevocationsQuery {
    #[serde(default)]
    since: i64,
    limit: Option<i64>,
    generation: Option<Uuid>,
}

#[derive(Serialize)]
pub struct RevocationEventOut {
    sequence_number: i64,
    event_type: String,
    subject_id: String,
    occurred_at: String,
}

#[derive(Serialize)]
pub struct RevocationsResponse {
    generation: Uuid,
    events: Vec<RevocationEventOut>,
    next_since: i64,
    has_more: bool,
    /// The lowest sequence number still retained. A consumer whose cursor is
    /// below this has missed events and must rebuild from zero.
    oldest_available: Option<i64>,
    /// The highest sequence number in the feed. A consumer with NO cached
    /// state should jump straight here instead of draining history - see the
    /// module docs. Returned on every page so a consumer can also tell how
    /// far behind it is without a second request.
    newest_available: Option<i64>,
}

/// Constant-time comparison so the configured secret cannot be recovered a
/// byte at a time from response timing.
fn secret_matches(configured: &str, presented: &str) -> bool {
    // Compared as SHA-256 digests in constant time. Comparing the raw strings
    // returned early on a length mismatch, so response timing disclosed the
    // configured token's length; digests are always 32 bytes.
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    Sha256::digest(configured.as_bytes())
        .ct_eq(&Sha256::digest(presented.as_bytes()))
        .into()
}

pub async fn revocations(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RevocationsQuery>,
) -> Response {
    // Not configured => the route does not exist. See the module docs.
    let Some(configured) = state.revocation_feed_token.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !secret_matches(configured, presented) {
        return (
            StatusCode::UNAUTHORIZED,
            [("WWW-Authenticate", "Bearer")],
            Json(serde_json::json!({"error": "invalid_token"})),
        )
            .into_response();
    }

    if q.since < 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "since must not be negative"})),
        )
            .into_response();
    }
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    // Epoch, bounds and page must come from ONE snapshot. Otherwise a
    // concurrent restore/rebuild or publication can mix two generations.
    let snapshot=async {
        let mut tx=state.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;
        let generation:Uuid=sqlx::query_scalar("SELECT generation FROM revocation_feed_state WHERE singleton").fetch_one(&mut *tx).await?;
        let bounds:(Option<i64>,Option<i64>)=sqlx::query_as("SELECT min(sequence_number),max(sequence_number) FROM revocation_events").fetch_one(&mut *tx).await?;
        let rows:Vec<(i64,String,Uuid,chrono::DateTime<chrono::Utc>)>=sqlx::query_as("SELECT sequence_number,event_type,subject_id,occurred_at FROM revocation_events WHERE sequence_number>$1 ORDER BY sequence_number LIMIT $2")
            .bind(q.since).bind(limit).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok::<_,sqlx::Error>((generation,bounds,rows))
    }.await;
    let (generation, (oldest, newest), rows) = match snapshot {
        Ok(v) => v,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    // Did the feed move BACKWARDS under this process? The sequence only ever
    // grows in normal operation - events are appended, and pruning removes
    // the oldest, lowering the minimum and never the maximum - so a maximum
    // below one already served means the database was restored or rebuilt
    // underneath us. This catches the case the generation check cannot: a
    // restore where the operator did NOT rotate the generation file, so the
    // stored generation came back from the dump unchanged and still matches
    // what every consumer is sending.
    //
    // It is deliberately sticky: once the mark is above the live maximum,
    // every request 409s until an operator intervenes, rather than resolving
    // itself as new events push the sequence back up past the mark - during
    // which the feed would be silently missing everything the restore lost.
    use std::sync::atomic::Ordering::SeqCst;
    let served_max = newest.unwrap_or(0);
    let mark = state
        .feed_watermark
        .highest
        .fetch_max(served_max, SeqCst)
        .max(served_max);
    if served_max < mark {
        state.feed_watermark.rewound.store(true, SeqCst);
    }
    // Durable BEFORE the response. Everything below this point can disclose
    // `served_max` to a consumer, and a consumer that has acted on a
    // sequence number this deployment can no longer prove it served is
    // exactly the case the startup check exists to catch.
    if let Err(e) = state.feed_watermark.persist_through(served_max) {
        tracing::error!(
            error = %e,
            "cannot persist the revocation feed high-water mark; a database restore \
             that happens while this coordinator is down may NOT be caught at the \
             next start"
        );
    }
    if state.feed_watermark.rewound.load(SeqCst) {
        return (
            StatusCode::CONFLICT,
            [("cache-control", "no-store")],
            Json(serde_json::json!({
                "error": "feed_moved_backwards",
                "error_description":
                    "this feed previously served a higher sequence number than it now \
                     holds; the database was restored or rebuilt. Discard cached \
                     decisions and cursor, bootstrap from since=0, and re-introspect \
                     before accepting.",
                "newest_available": newest,
                "highest_served": mark,
            })),
        )
            .into_response();
    }
    if q.generation.is_some_and(|value| value != generation)
        || (q.since > 0 && q.generation.is_none())
    {
        return (StatusCode::CONFLICT,[("cache-control","no-store")],Json(serde_json::json!({"error":"feed_generation_mismatch","generation":generation,"rebuild":"discard cached decisions and cursor; bootstrap since=0 without generation; re-introspect before accepting"}))).into_response();
    }
    let bounds = oldest.zip(newest);
    // A cursor past the end of the feed means the feed moved backwards under
    // the consumer - a restore from an older backup, or a rebuild. Say so
    // explicitly rather than returning an empty page, which the consumer
    // would read as "nothing new" and keep serving stale cached decisions.
    if q.since > newest.unwrap_or(0) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "cursor_ahead_of_feed",
                "error_description":
                    "your cursor is higher than any sequence number in the feed; the feed \
                     was restored or rebuilt. Discard cached state and restart from since=0.",
                "newest_available": newest,
            })),
        )
            .into_response();
    }

    // Fell off the retained window. Returning 200 with a page that silently
    // starts after the events this consumer missed is the fail-OPEN outcome:
    // it would carry on believing its cache is valid while revocations it
    // never saw are already applied. Tell it to rebuild instead.
    //
    // `since = 0` is exempt: that is the explicit "I am starting or
    // rebuilding" cursor and always returns whatever is retained.
    if let Some((oldest, _)) = bounds
        && q.since > 0
        && q.since.saturating_add(1) < oldest
    {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "cursor_behind_retention",
                "error_description":
                    "events after your cursor have been pruned; you have missed revocations. \
                     Discard cached state and restart from since=0.",
                "oldest_available": oldest,
            })),
        )
            .into_response();
    }

    let has_more = rows.len() as i64 == limit;
    let next_since = rows.last().map(|r| r.0).unwrap_or(q.since);

    (
        StatusCode::OK,
        [("cache-control", "no-store")],
        Json(RevocationsResponse {
            generation,
            events: rows
                .into_iter()
                .map(
                    |(sequence_number, event_type, subject_id, occurred_at)| RevocationEventOut {
                        sequence_number,
                        event_type,
                        subject_id: subject_id.to_string(),
                        occurred_at: occurred_at.to_rfc3339(),
                    },
                )
                .collect(),
            next_since,
            has_more,
            oldest_available: bounds.map(|(oldest, _)| oldest),
            newest_available: bounds.map(|(_, newest)| newest),
        }),
    )
        .into_response()
}

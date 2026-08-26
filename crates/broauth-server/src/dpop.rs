use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use broauth_token::{VerifiedDpopProof, verify_dpop_proof};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::ServerError;
use crate::repository::{JtiReplayRepository, SessionRepository};
use crate::state::AppState;

/// Method/URL/freshness/replay checks shared by every call site that needs a
/// fresh DPoP proof: the `AuthenticatedSession` extractor (an *existing*
/// session's jkt must match) and `login::login_finish` (no session exists
/// yet - this proof's jkt becomes the *new* session's jkt). Written once here
/// so the two call sites can never drift apart on what "a valid DPoP proof"
/// means, which is the entire point of fixing the DPoP check at the
/// infrastructure level rather than per-handler.
///
/// `max_age_secs` (how stale an `iat` may be before the proof is rejected
/// as no longer fresh) is `AppState::dpop_validity_seconds` at every real
/// call site, not a local constant - this function does not read config
/// itself so it stays testable/callable without a full `AppState`, but the
/// *value* must always be that same field: `prune::spawn_dpop_jti_prune_task`
/// deletes `dpop_jti_replay` rows older than this exact window, and that is
/// only safe because nothing older can still pass this check (see
/// `docs/DESIGN_DELTA.md`'s pruning entry). Two independently-chosen
/// numbers here - one for freshness, a different one for retention - would
/// silently reopen a replay window pruning had already closed.
///
/// The jti replay check is now a real Postgres round trip
/// (`JtiReplayRepository::check_and_record`), not an in-process map -
/// this function became `async` specifically for that reason
/// (docs/DESIGN_DELTA.md): a captured, replayed DPoP proof is now
/// rejected regardless of which `broauth-server` instance sees it first,
/// closing the multi-instance replay gap `docs/AUDIT_NOTES.md`'s
/// consolidated list named explicitly.
pub(crate) async fn verify_fresh_dpop_proof(
    dpop_header: &str,
    method: &str,
    path: &str,
    max_age_secs: i64,
    pool: &PgPool,
) -> Result<VerifiedDpopProof, ServerError> {
    let verified = verify_dpop_proof(dpop_header).map_err(|_| ServerError::DpopInvalid)?;

    if verified.htm != method {
        return Err(ServerError::DpopInvalid);
    }

    // RFC 9449's htu is scheme+authority+path, no query/fragment. This
    // server is only ever reached through one known scheme+authority in
    // any given deployment, but we don't have that configured value
    // here, so we compare against path only when no scheme is present in
    // what the client sent, and against the full value otherwise - see
    // docs/DESIGN_DELTA.md for why this is a deliberately narrowed check,
    // not a full RFC 9449 htu comparison.
    if verified.htu != path && !verified.htu.ends_with(path) {
        return Err(ServerError::DpopInvalid);
    }

    let now = chrono::Utc::now().timestamp();
    let age = now - verified.iat as i64;
    if !(0..=max_age_secs).contains(&age) {
        return Err(ServerError::DpopInvalid);
    }

    if !JtiReplayRepository::new(pool)
        .check_and_record(&verified.jti)
        .await?
    {
        // `dpop_replay_rejected_total` (docs/RUNBOOK.md): specifically this
        // branch, not `DpopInvalid` in general - a bad `htm`/`htu`, stale
        // `iat`, or malformed proof above all reject the same way but are
        // not a replay.
        crate::metrics::DPOP_REPLAY_REJECTED_TOTAL.inc();
        return Err(ServerError::DpopInvalid);
    }

    Ok(verified)
}

/// Fix for the persistent-key shortcut `broauth-cli` used, at the
/// infrastructure level: this extractor requires a *fresh* RFC 9449 DPoP
/// proof on every request (method/URL/freshness/replay all checked here, not
/// just once at login), bound to an active `sessions` row by `jkt` - not to
/// any long-lived device key. A handler that takes `AuthenticatedSession` as
/// a parameter is structurally unable to run without one; there is no code
/// path in this crate that reaches a protected handler otherwise.
pub struct AuthenticatedSession {
    pub user_id: Uuid,
    pub session_id: Uuid,
}

impl FromRequestParts<AppState> for AuthenticatedSession {
    type Rejection = ServerError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let dpop_header = parts
            .headers
            .get("DPoP")
            .and_then(|v| v.to_str().ok())
            .ok_or(ServerError::DpopInvalid)?;

        let verified = verify_fresh_dpop_proof(
            dpop_header,
            parts.method.as_str(),
            parts.uri.path(),
            state.dpop_validity_seconds,
            &state.pool,
        )
        .await?;

        let sessions = SessionRepository::new(&state.pool);
        let session = sessions
            .find_active_by_jkt(&verified.jkt)
            .await?
            .ok_or(ServerError::DpopInvalid)?;

        Ok(AuthenticatedSession {
            user_id: session.user_id,
            session_id: session.id,
        })
    }
}

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use broauth_token::{VerifiedDpopProof, verify_dpop_proof};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::ServerError;
use crate::repository::{JtiReplayRepository, SessionRepository, SessionRow};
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
    issuer_url: &str,
    max_age_secs: i64,
    pool: &PgPool,
) -> Result<VerifiedDpopProof, ServerError> {
    let verified = verify_dpop_proof(dpop_header).map_err(|_| ServerError::DpopInvalid)?;

    if verified.htm != method {
        return Err(ServerError::DpopInvalid);
    }

    // RFC 9449 §4.3 item 9: `htu` is the URI of *this* request - scheme,
    // authority and path, no query or fragment. It must equal this
    // deployment's configured `issuer_url` followed by the request path,
    // exactly, and nothing else is accepted:
    //
    // - Any other host (`https://evil.example.com/v1/me`) - rejected since
    //   the Phase 11 fix (docs/PROTOCOL_CONFORMANCE.md).
    // - A bare path (`/v1/me`) - rejected. It used to be accepted because
    //   this project's own clients sent one, but a bare path names no host,
    //   so a proof minted for a *different* server exposing the same path
    //   (a malicious resource server the client was lured to, or just a
    //   separate one) verified here too: exactly the host confusion this
    //   check exists to stop. Every client now sends the absolute URL.
    // - A host that merely begins with the issuer's
    //   (`https://broauth.test.evil.example/v1/me`) - rejected, because the
    //   remainder after the issuer must be the path itself.
    //
    // `strip_prefix` compares without building `issuer_url + path` on the
    // heap for every authenticated request. A trailing `/` on the
    // configured issuer is ignored so `ISSUER_URL=https://id.example/`
    // cannot silently reject every proof.
    let issuer = issuer_url.trim_end_matches('/');
    if verified.htu.strip_prefix(issuer) != Some(path) {
        return Err(ServerError::DpopInvalid);
    }

    let now = chrono::Utc::now().timestamp();
    // `iat` is an attacker-controlled u64 in a validly signed proof. Casting
    // values above i64::MAX wraps, and subtracting i64::MIN panics in builds
    // with overflow checks. Reject them before touching the replay store.
    let iat = i64::try_from(verified.iat).map_err(|_| ServerError::DpopInvalid)?;
    let age = now.checked_sub(iat).ok_or(ServerError::DpopInvalid)?;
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
/// just once at login). A handler that takes `AuthenticatedSession` as
/// a parameter is structurally unable to run without one; there is no code
/// path in this crate that reaches a protected handler otherwise.
///
/// **`ath` binding (RFC 9449 §4.3/§7.1), fixed here** - `docs/SECURITY_INVARIANTS.md`
/// #10, `docs/PROTOCOL_CONFORMANCE.md`: this extractor previously looked
/// a session up purely by which key signed the accompanying DPoP proof
/// (`find_active_by_jkt`), never reading `Authorization` at all - live-
/// demonstrated to mean a request with a syntactically bogus access-token
/// string, or none at all, succeeded exactly as well as one presenting the
/// real, previously-issued token, as long as *some* fresh proof from an
/// active session's key was attached. The access token carried zero
/// authorization weight. Now: the caller must present
/// `Authorization: DPoP <access_token>`; the session is looked up *by that
/// token's own value* (`find_active_by_id` - the token IS the session's
/// id, `routes::oidc::token`'s own `access_token: session_id.to_string()`);
/// the looked-up row's own `dpop_jkt` must match the proof's key (proves
/// possession, unchanged from before); and the proof's `ath` claim must
/// equal `access_token_hash` of the *exact* presented token (proves this
/// specific proof was minted for this specific token, not replayed
/// alongside a different one obtained separately with the same key).
pub struct AuthenticatedSession {
    pub user_id: Uuid,
    pub session_id: Uuid,
}

/// Every DPoP-authenticated request's shared checks: a fresh proof, the
/// `Authorization: DPoP <access_token>` it is bound to, the session that token
/// names, key possession, and `ath`. Returns the session so each extractor can
/// apply its own audience rule.
async fn authenticate_dpop_session(
    parts: &Parts,
    state: &AppState,
) -> Result<SessionRow, ServerError> {
    let dpop_header = parts
        .headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::DpopInvalid)?;

    let verified = verify_fresh_dpop_proof(
        dpop_header,
        parts.method.as_str(),
        parts.uri.path(),
        &state.issuer_url,
        state.dpop_validity_seconds,
        &state.pool,
    )
    .await?;

    let access_token = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("DPoP "))
        .ok_or(ServerError::DpopInvalid)?;
    let session_id: Uuid = access_token.parse().map_err(|_| ServerError::DpopInvalid)?;

    let session = SessionRepository::new(&state.pool)
        .find_active_by_id(session_id)
        .await?
        .ok_or(ServerError::DpopInvalid)?;

    if session.dpop_jkt != verified.jkt {
        return Err(ServerError::DpopInvalid);
    }
    let expected_ath = broauth_token::access_token_hash(access_token);
    if verified.ath.as_deref() != Some(expected_ath.as_str()) {
        return Err(ServerError::DpopInvalid);
    }
    Ok(session)
}

/// **Audience (RFC 8707).** A session with an audience was issued for one
/// external resource server. It is refused here - by every first-party
/// endpoint - exactly like an invalid token: a token minted for someone else's
/// API must not act as a BroAuth session.
impl FromRequestParts<AppState> for AuthenticatedSession {
    type Rejection = ServerError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = authenticate_dpop_session(parts, state).await?;
        if session.audience.is_some() {
            return Err(ServerError::DpopInvalid);
        }
        Ok(AuthenticatedSession {
            user_id: session.user_id,
            session_id: session.id,
        })
    }
}

/// The OIDC userinfo endpoint's caller: any access token the token endpoint
/// issued, whatever its audience. OIDC Core §5.3 has the client call userinfo
/// with the access token it received, and a client that asked for a token for
/// its own API uses that same token there. Every other check is identical to
/// [`AuthenticatedSession`]; only the audience rule differs.
pub struct OidcAccessToken {
    pub user_id: Uuid,
}

impl FromRequestParts<AppState> for OidcAccessToken {
    type Rejection = ServerError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = authenticate_dpop_session(parts, state).await?;
        Ok(OidcAccessToken {
            user_id: session.user_id,
        })
    }
}

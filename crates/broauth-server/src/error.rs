use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

/// One top-level error type for every handler, matching the format
/// docs/API_DESIGN.md specifies: `{ "error_code": "...", "message": "..." }`.
///
/// The `AuthenticationFailed` variant is the one carrying real security
/// weight: docs/PROTOCOL_SPEC.md's error protocol and this task's own
/// requirement both call for wrong-email and wrong-password to be completely
/// indistinguishable - same error_code, same message, same HTTP status, same
/// code path (see `routes::login` - both cases run through the identical
/// OPAQUE call with `Option<OpaqueRecord>` rather than branching before it).
/// There is deliberately only one variant for this, not a `WrongEmail` and a
/// `WrongPassword` that just happen to render the same - a second variant
/// would be a standing invitation for a future change to accidentally handle
/// them differently.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("authentication or registration failed")]
    AuthenticationFailed,

    #[error("malformed request")]
    MalformedRequest,

    /// Closes the coordinator-authorization-invariant gap
    /// docs/AUDIT_NOTES.md's "what an auditor should look at first" section
    /// names in the abstract: `admin_id` and `jkt` (unconditionally) and
    /// `role` set to exactly `"admin"` are the `claims` values
    /// `admin::AdminSession` trusts to grant admin authority, and
    /// `issue_credential`/`issue_credential_with_lifetime` sign whatever
    /// `claims` they are handed through a real FROST ceremony with no way
    /// to tell "issued by `bin/admin-setup.rs`" apart from "issued by the
    /// public, unauthenticated `register/finish`/`recovery/redeem`
    /// endpoints." Before this variant existed, a self-registered account
    /// (or anyone who obtained a recovery secret) could request
    /// `claims: {"role": "admin", ...}` and receive a genuinely, correctly
    /// FROST-signed admin credential back - a complete authentication
    /// bypass of the entire admin surface. Ordinary, non-admin `role`
    /// values (every existing registration already sends
    /// `claims: {"role": "user"}`) are unaffected. See
    /// `routes::register::claims_as_map` (the single choke point both
    /// public paths share) and docs/DESIGN_DELTA.md's
    /// coordinator-authorization-review entry for the full account.
    #[error("claims may not set a reserved key")]
    ReservedClaimKey,

    /// The permanent state `routes::session::delete_me` sets - a
    /// deliberate admin/owner action, distinct from the automatic
    /// failed-attempt lock (which, as of the RL-003 fix in
    /// `routes::login::login_finish_attempt`, never blocks a
    /// cryptographically proven-correct login at all, so has no error
    /// variant of its own left to construct - see
    /// docs/RATE_LIMITING_DECISIONS.md §4 and docs/PROTOCOL_SPEC.md's
    /// updated "Error protocol" section, which previously documented the
    /// now-retired `423 account_locked` code). Only ever returned *after*
    /// `server_login_finish` has already succeeded (see
    /// routes::login::login_finish) - revealing "this account was
    /// deleted" before proving password knowledge would be exactly the
    /// enumeration oracle this build's anti-enumeration requirement
    /// exists to prevent.
    #[error("account is disabled")]
    AccountDisabled,

    #[error("not found")]
    NotFound,

    /// Deliberately a *separate, distinguishable* case from
    /// `AuthenticationFailed` - registration conflicts are not the same
    /// security concern as the login-time email/password ambiguity this
    /// task calls for. Telling a registering client "that email is already
    /// registered" is normal, expected registration-flow behavior (every
    /// mainstream signup form does this); the anti-enumeration requirement
    /// is scoped to authentication, not account creation.
    #[error("email already registered")]
    EmailTaken,

    #[error("DPoP proof missing or invalid")]
    DpopInvalid,

    /// Same anti-enumeration discipline as `AuthenticationFailed`: "no
    /// account", "no recovery secret registered for this account", and
    /// "wrong recovery secret" are all this one variant - a second,
    /// distinguishable variant here would be the same standing invitation
    /// for a future change to accidentally leak which case occurred that
    /// `AuthenticationFailed`'s own doc comment already warns against.
    #[error("recovery failed")]
    RecoveryInvalid,

    /// Deliberately distinct from `RecoveryInvalid` - once
    /// `MAX_RECOVERY_ATTEMPTS` is reached the account's recovery secret is
    /// permanently, honestly dead (docs/NEXT_PHASE_PLAN.md Question 1's
    /// primary-source finding: this is the same tradeoff WhatsApp's Backup
    /// Key Vault and Apple's iCloud Keychain escrow both make, not a
    /// broauth-specific gap). Telling the caller "this is permanently gone"
    /// rather than an indistinguishable "invalid" is a deliberate honesty
    /// choice - unlike login's password-guessing case, there is no secret
    /// left to protect an oracle for once the row is locked; every future
    /// attempt against it fails identically regardless of what's presented.
    #[error("recovery permanently unavailable for this account")]
    RecoveryLocked,

    /// Covers every way `admin::AdminSession` can reject a request: no
    /// `X-Admin-Credential` header, malformed credential JSON, a
    /// credential whose `issuer_signature` doesn't verify, wrong
    /// `role`/expired/mismatched `jkt`. Deliberately one variant, not one
    /// per failure mode - the same anti-enumeration-style reasoning
    /// `AuthenticationFailed`'s doc comment gives, applied here so a
    /// caller probing this endpoint can't learn *which* part of a forged
    /// or stolen credential was wrong.
    #[error("admin authentication failed")]
    AdminInvalid,

    /// The Wasm authorization policy denied the request, or failed in any way
    /// (trap, timeout, resource limit, malformed decision) - `PolicyHost`
    /// collapses every failure to a denial, so reaching here always means
    /// "not allowed", never "we could not tell".
    ///
    /// The payload is the policy's own reason. It is GUEST-AUTHORED and is
    /// therefore sanitized and truncated before it ever reaches a client
    /// (see `into_response`).
    #[error("authorization policy denied this request")]
    PolicyDenied(String),

    /// This account has TOTP enrolled and `login_finish` was called
    /// without a `totp_code` - a real, distinguishable nudge for the
    /// client to prompt for one and retry, not a security-relevant leak
    /// (whether an account has a second factor enrolled is not the kind
    /// of secret `AuthenticationFailed`'s anti-enumeration collapsing
    /// exists to protect).
    #[error("a TOTP code is required to complete login")]
    TotpRequired,

    /// A `totp_code` was presented but did not verify - wrong code,
    /// already-used code (the mandatory replay cache,
    /// docs/THREAT_MODEL.md #6), or too far outside the accepted skew
    /// window.
    #[error("TOTP code invalid")]
    TotpInvalid,

    /// The pending TOTP secret `routes::totp::confirm` was asked to
    /// confirm has passed its 10-minute `pending_expires_at` window (or,
    /// in the narrow race `routes::totp::confirm`'s own doc comment
    /// describes, was confirmed/replaced between the code check and the
    /// atomic confirm write) - distinct from `TotpInvalid` so a client
    /// can tell the user to re-enroll rather than just retype the code.
    #[error("TOTP enrollment has expired; enroll again")]
    TotpEnrollmentExpired,

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("token layer failed: {0}")]
    Token(#[from] broauth_token::VerifyError),

    #[error("OPAQUE layer failed: {0}")]
    Opaque(#[from] broauth_opaque::OpaqueError),

    #[error("FROST layer failed: {0}")]
    Frost(#[from] broauth_frost::FrostError),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody {
    error_code: &'static str,
    message: &'static str,
}

impl ServerError {
    fn parts(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            ServerError::AuthenticationFailed => (
                StatusCode::UNAUTHORIZED,
                "authentication_failed",
                "authentication or registration failed",
            ),
            ServerError::MalformedRequest => (
                StatusCode::BAD_REQUEST,
                "malformed_request",
                "the request could not be parsed",
            ),
            ServerError::ReservedClaimKey => (
                StatusCode::BAD_REQUEST,
                "reserved_claim_key",
                "claims may not set admin_id or jkt, or role to \"admin\"",
            ),
            ServerError::AccountDisabled => (
                StatusCode::FORBIDDEN,
                "account_disabled",
                "this account has been disabled",
            ),
            ServerError::NotFound => (StatusCode::NOT_FOUND, "not_found", "not found"),
            ServerError::EmailTaken => (
                StatusCode::CONFLICT,
                "email_taken",
                "an account with this email already exists",
            ),
            ServerError::DpopInvalid => (
                StatusCode::UNAUTHORIZED,
                "dpop_invalid",
                "DPoP proof missing or invalid",
            ),
            ServerError::RecoveryInvalid => (
                StatusCode::UNAUTHORIZED,
                "recovery_invalid",
                "recovery failed",
            ),
            ServerError::RecoveryLocked => (
                StatusCode::FORBIDDEN,
                "recovery_locked",
                "recovery is permanently unavailable for this account",
            ),
            ServerError::PolicyDenied(_) => (
                StatusCode::FORBIDDEN,
                "policy_denied",
                "authorization policy denied this request",
            ),
            ServerError::AdminInvalid => (
                StatusCode::UNAUTHORIZED,
                "admin_invalid",
                "admin authentication failed",
            ),
            ServerError::TotpRequired => (
                StatusCode::UNAUTHORIZED,
                "totp_required",
                "a TOTP code is required to complete login",
            ),
            ServerError::TotpInvalid => (
                StatusCode::UNAUTHORIZED,
                "totp_invalid",
                "TOTP code invalid",
            ),
            ServerError::TotpEnrollmentExpired => (
                StatusCode::GONE,
                "totp_enrollment_expired",
                "TOTP enrollment has expired; enroll again",
            ),
            // Wire-format/deserialization failure - the caller sent bytes
            // that don't parse as an OPAQUE message, not a password/identity
            // being wrong (which never reaches this arm at all - see
            // routes::login::login_finish_attempt, which matches its own
            // server_login_finish result directly into AuthenticationFailed
            // rather than letting it propagate here). Same status/code/body
            // as MalformedRequest - this is the same class of caller error,
            // just discovered one crate layer down. Every other OpaqueError
            // variant (Failed - a genuine internal/protocol-level fault at
            // a step with no wrong-password concept yet, e.g. server_login_start)
            // stays grouped with the other true-internal-fault variants below.
            ServerError::Opaque(broauth_opaque::OpaqueError::Malformed) => (
                StatusCode::BAD_REQUEST,
                "malformed_request",
                "the request could not be parsed",
            ),
            ServerError::Database(_)
            | ServerError::Token(_)
            | ServerError::Opaque(broauth_opaque::OpaqueError::Failed)
            | ServerError::Frost(_)
            | ServerError::Json(_)
            | ServerError::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "an internal error occurred",
            ),
        }
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        // A policy denial carries a guest-authored reason, which cannot flow
        // through `parts()` (it returns `&'static str`) and must not be echoed
        // to a client verbatim: the string comes from untrusted Wasm. It is
        // truncated and stripped to printable ASCII first. The full, unmodified
        // reason is logged server-side for operators.
        if let ServerError::PolicyDenied(reason) = &self {
            tracing::warn!(policy_reason = %reason, "authorization policy denied a request");
            let safe: String = reason
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(200)
                .collect();
            return (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error_code": "policy_denied",
                    "message": "authorization policy denied this request",
                    "reason": safe,
                })),
            )
                .into_response();
        }
        let (status, error_code, message) = self.parts();

        // Every 5xx is logged with its REAL cause before the generic body goes
        // out. The client is deliberately told only "an internal error
        // occurred" — the underlying sqlx/FROST/OPAQUE detail must not leak to
        // a caller — but discarding it entirely is what made a unique-index
        // violation on `sessions.dpop_jkt` invisible during the quickstart
        // work: a 500 with zero log lines anywhere. The `request_id` from
        // `request_context` is on the surrounding span, so this line ties to
        // the id the caller was handed.
        if status.is_server_error() {
            tracing::error!(
                event = "server_error",
                error_code,
                // `self` is the enum's own Display: "database error: ...",
                // "FROST layer failed: ...", etc. It never contains a token or
                // key, only the failing operation.
                cause = %self,
                kind = match &self {
                    ServerError::Database(_) => "database",
                    ServerError::Token(_) => "token",
                    ServerError::Opaque(_) => "opaque",
                    ServerError::Frost(_) => "frost",
                    ServerError::Json(_) => "json",
                    ServerError::Internal(_) => "internal",
                    _ => "other",
                },
                "request failed"
            );
        }

        (
            status,
            axum::Json(ErrorBody {
                error_code,
                message,
            }),
        )
            .into_response()
    }
}

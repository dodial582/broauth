//! The authorization gate: where a request meets the Wasm policy sandbox.
//!
//! # What this layer is, and what it deliberately is NOT
//!
//! This is **authorization**, layered on top of authentication. It does not
//! replace [`crate::dpop::AuthenticatedSession`], and must not: that extractor
//! is what verifies the DPoP proof, enforces `jti` replay rejection, looks the
//! session up by the presented access token, and checks the `jkt`/`ath`
//! bindings. Those are cryptographic-core responsibilities and stay in Rust.
//!
//! The split is the point of the boundary. The core proves *who is calling*;
//! the sandboxed policy decides *whether that caller may do this*. A policy
//! therefore only ever sees facts the core has already established - it is
//! never trusted to assert identity, and cannot elevate a claim it was handed.
//!
//! # Fail-closed, in both directions
//!
//! * A configured policy that denies, traps, times out, exhausts memory or
//!   returns garbage produces `403` - `PolicyHost` collapses every failure
//!   into a denial, so this layer never has to distinguish "denied" from
//!   "broke" in order to stay safe.
//! * A policy configured but unloadable at startup **prevents the process
//!   from starting** (see `main.rs`), rather than silently running without an
//!   authorization layer.
//!
//! # When no policy is configured
//!
//! [`PolicyEngine::disabled`] permits everything, which is exactly the
//! behaviour every release before this layer existed had. That is a
//! deployment choice, not a fail-open inside the policy layer, and `main.rs`
//! logs a warning at startup so it can never be true by accident and unnoticed.
use crate::dpop::AuthenticatedSession;
use crate::error::ServerError;
use broauth_policy_host::{PolicyContext, PolicyHost};
use std::sync::Arc;

/// The policy engine held in [`crate::state::AppState`].
///
/// Cloning is cheap (`Arc`), and the compiled module is shared: the Wasm is
/// compiled **once at startup**, never per request. Each evaluation still gets
/// a fresh `Store` inside the host, so no state carries between decisions.
#[derive(Clone, Default)]
pub struct PolicyEngine(Option<Arc<PolicyHost>>);

impl PolicyEngine {
    /// No authorization policy: every request is permitted by this layer.
    pub fn disabled() -> Self {
        Self(None)
    }

    pub fn new(host: PolicyHost) -> Self {
        Self(Some(Arc::new(host)))
    }

    pub fn is_enabled(&self) -> bool {
        self.0.is_some()
    }

    /// Evaluates the policy for an authenticated caller.
    ///
    /// `Ok(())` means allowed. `Err(ServerError::PolicyDenied)` means the
    /// request must not proceed, and carries the policy's own reason.
    ///
    /// Evaluation runs on a blocking thread: a policy may legitimately consume
    /// its full 50ms budget, and a hostile one always will. Doing that on an
    /// async worker would stall unrelated requests sharing that thread, so the
    /// hostile case must not be allowed to degrade the rest of the server.
    pub async fn authorize(
        &self,
        session: &AuthenticatedSession,
        resource: &str,
        action: &str,
    ) -> Result<(), ServerError> {
        let Some(host) = self.0.clone() else {
            return Ok(());
        };

        let context = PolicyContext {
            // True by construction: an `AuthenticatedSession` cannot be
            // extracted without the core having already verified the DPoP
            // proof and resolved a live session.
            authenticated: true,
            subject: Some(session.user_id.to_string()),
            claims: serde_json::Map::new(),
            resource: resource.to_string(),
            action: action.to_string(),
        };

        let decision = tokio::task::spawn_blocking(move || host.evaluate(&context))
            .await
            // A panic in the blocking pool is not a reason to admit a request.
            .map_err(|e| ServerError::PolicyDenied(format!("policy task failed: {e}")))?;

        if decision.allow {
            Ok(())
        } else {
            Err(ServerError::PolicyDenied(
                decision
                    .reason
                    .unwrap_or_else(|| "policy returned deny".to_string()),
            ))
        }
    }
}

impl std::fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyEngine")
            .field("enabled", &self.is_enabled())
            .finish()
    }
}

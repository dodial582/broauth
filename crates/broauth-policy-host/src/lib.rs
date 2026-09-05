//! Sandboxed WebAssembly policy host.
//!
//! Authorization decisions today are compiled Rust running in the same process
//! and address space as the cryptographic core. This crate is the isolation
//! boundary that changes: a policy is untrusted guest code, given a serialized
//! context and asked for a decision, with no ability to touch anything else.
//!
//! **Integrated as of phase 2** (`broauth_server::policy`): the gate runs on
//! `/v1/me` (GET, DELETE) and `/v1/token/revoke`. It is layered ON TOP of
//! authentication, never in place of it - `AuthenticatedSession` still proves
//! who is calling (DPoP proof, replay rejection, session lookup, jkt/ath
//! binding) before any policy is consulted.
//!
//! # What the sandbox actually denies the guest
//!
//! * **No WASI, at all.** Nothing is added to the [`Linker`] - not a filesystem,
//!   not a clock, not stdio, not randomness. A guest importing *any* host
//!   function fails to instantiate rather than receiving a stub, so a policy
//!   cannot quietly acquire capability by asking for it.
//! * **No network.** Follows from the above: there is no host function to call.
//! * **Bounded memory.** [`StoreLimits`] caps linear memory at
//!   [`MAX_MEMORY_BYTES`]; a `memory.grow` past it fails inside the guest
//!   rather than letting one policy exhaust the host.
//! * **Bounded execution.** Wall-clock, via epoch interruption: a watchdog
//!   thread bumps the engine epoch after [`EVAL_TIMEOUT`], which traps a
//!   running guest. This catches non-terminating guests (`loop {}`) that no
//!   amount of instruction accounting alone would bound in real time.
//! * **Fail-closed.** Every failure path - trap, timeout, OOM, malformed
//!   output, missing export - yields [`PolicyDecision::deny`]. There is no
//!   code path where an error produces `allow`.
//!
//! # The ABI is the serialized bytes, not a shared Rust type
//!
//! Host and guest exchange JSON through guest linear memory. The guest exports:
//!
//! ```text
//! alloc(len: u32) -> u32            // buffer the host writes the request into
//! policy_evaluate(ptr: u32, len: u32) -> u64   // (ptr << 32) | len of the reply
//! ```
//!
//! Deliberately *not* a shared `struct` dependency: the boundary is the wire
//! format, so a policy can be written in any language that compiles to Wasm.
//! `PolicyContext`/`PolicyDecision` below define that format normatively.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use wasmtime::{Config, Engine, Instance, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Hard ceiling on guest linear memory.
pub const MAX_MEMORY_BYTES: usize = 10 * 1024 * 1024;

/// Wall-clock ceiling on a single evaluation.
pub const EVAL_TIMEOUT: Duration = Duration::from_millis(50);

/// Upper bound on a decision document, so a guest cannot force an unbounded
/// host-side allocation by returning a huge length.
const MAX_DECISION_BYTES: u32 = 64 * 1024;

/// Input handed to a policy: who is asking, for what, to do what.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyContext {
    /// Whether the caller completed authentication. A policy that only checks
    /// this is the trivial baseline (see the default guest policy).
    pub authenticated: bool,
    /// Stable subject identifier, absent for an unauthenticated caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Claims already established by the core. The policy consumes these; it
    /// is never trusted to mint or elevate them.
    #[serde(default)]
    pub claims: serde_json::Map<String, serde_json::Value>,
    /// Resource being addressed, e.g. `"/v1/me"`.
    pub resource: String,
    /// Action attempted, e.g. `"GET"`.
    pub action: String,
}

/// A policy's answer. `allow` is the only field the core acts on; `reason` is
/// for operators and must never be the basis of an authorization decision.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyDecision {
    pub allow: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl PolicyDecision {
    /// The only value any failure path may produce.
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            allow: false,
            reason: Some(reason.into()),
        }
    }
}

/// Why an evaluation did not produce a guest-authored decision.
///
/// Callers do not have to match on this to stay safe - [`PolicyHost::evaluate`]
/// already converts every one of these into a denial - but it is surfaced so an
/// operator can tell a policy that *said* deny from a policy that timed out.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("policy exceeded the {0:?} execution limit")]
    Timeout(Duration),
    #[error("policy trapped or exceeded a resource limit: {0}")]
    Trap(String),
    #[error("policy module is not loadable: {0}")]
    Module(String),
    #[error("policy violated the ABI: {0}")]
    Abi(String),
}

struct HostState {
    limits: StoreLimits,
}

/// A loaded, sandboxed policy module.
pub struct PolicyHost {
    engine: Engine,
    module: Module,
}

impl PolicyHost {
    /// Compiles a policy from Wasm bytes (binary, or text when the `wat`
    /// feature is on). Compilation happens once; each evaluation gets a fresh
    /// [`Store`], so no state survives between decisions.
    pub fn from_bytes(wasm: &[u8]) -> Result<Self, PolicyError> {
        let mut config = Config::new();
        // The mechanism behind the wall-clock timeout.
        config.epoch_interruption(true);
        // Keep the attack surface small: no threads, no reference types beyond
        // defaults needed here.
        config.wasm_threads(false);
        let engine = Engine::new(&config).map_err(|e| PolicyError::Module(e.to_string()))?;
        let module = Module::new(&engine, wasm).map_err(|e| PolicyError::Module(e.to_string()))?;
        Ok(Self { engine, module })
    }

    /// Evaluates `context`, **failing closed**.
    ///
    /// Returns the guest's decision only when the guest produced a well-formed
    /// one within all limits. Every other outcome is a denial carrying the
    /// reason, and no outcome can panic the host process.
    pub fn evaluate(&self, context: &PolicyContext) -> PolicyDecision {
        match self.try_evaluate(context) {
            Ok(decision) => decision,
            Err(e) => PolicyDecision::deny(e.to_string()),
        }
    }

    fn try_evaluate(&self, context: &PolicyContext) -> Result<PolicyDecision, PolicyError> {
        let input = serde_json::to_vec(context)
            .map_err(|e| PolicyError::Abi(format!("context is not serializable: {e}")))?;
        let input_len = u32::try_from(input.len())
            .map_err(|_| PolicyError::Abi("context exceeds u32 length".into()))?;

        let mut store = Store::new(
            &self.engine,
            HostState {
                limits: StoreLimitsBuilder::new()
                    .memory_size(MAX_MEMORY_BYTES)
                    // One memory, no tables of consequence: a policy has no
                    // legitimate need for more.
                    .memories(1)
                    .build(),
            },
        );
        store.limiter(|state| &mut state.limits);

        // Trap the guest one epoch tick from now; the watchdog below supplies
        // that tick after EVAL_TIMEOUT of wall clock.
        store.set_epoch_deadline(1);
        let watchdog = Watchdog::spawn(self.engine.clone(), EVAL_TIMEOUT);

        // Empty linker: the guest gets NOTHING. Any import at all is fatal.
        let linker: Linker<HostState> = Linker::new(&self.engine);
        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| classify(e, &watchdog))?;

        let result = self.call_guest(&mut store, &instance, &input, input_len);
        // Stop the watchdog before interpreting the result, so a slow host
        // cannot mislabel a successful call as a timeout.
        let timed_out = watchdog.finish();
        match result {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| PolicyError::Abi(format!("decision is not valid JSON: {e}"))),
            Err(e) => {
                if timed_out {
                    Err(PolicyError::Timeout(EVAL_TIMEOUT))
                } else {
                    Err(e)
                }
            }
        }
    }

    fn call_guest(
        &self,
        store: &mut Store<HostState>,
        instance: &Instance,
        input: &[u8],
        input_len: u32,
    ) -> Result<Vec<u8>, PolicyError> {
        let memory = instance
            .get_memory(&mut *store, "memory")
            .ok_or_else(|| PolicyError::Abi("guest exports no `memory`".into()))?;
        let alloc = instance
            .get_typed_func::<u32, u32>(&mut *store, "alloc")
            .map_err(|e| PolicyError::Abi(format!("guest exports no usable `alloc`: {e}")))?;
        let evaluate = instance
            .get_typed_func::<(u32, u32), u64>(&mut *store, "policy_evaluate")
            .map_err(|e| {
                PolicyError::Abi(format!("guest exports no usable `policy_evaluate`: {e}"))
            })?;

        let ptr = alloc
            .call(&mut *store, input_len)
            .map_err(|e| PolicyError::Trap(e.to_string()))?;
        memory
            .write(&mut *store, ptr as usize, input)
            .map_err(|e| PolicyError::Abi(format!("cannot write context into guest: {e}")))?;

        let packed = evaluate
            .call(&mut *store, (ptr, input_len))
            .map_err(|e| PolicyError::Trap(e.to_string()))?;

        let out_ptr = (packed >> 32) as u32;
        let out_len = (packed & 0xFFFF_FFFF) as u32;
        if out_len > MAX_DECISION_BYTES {
            return Err(PolicyError::Abi(format!(
                "decision of {out_len} bytes exceeds the {MAX_DECISION_BYTES}-byte cap"
            )));
        }
        let mut buf = vec![0u8; out_len as usize];
        memory
            .read(&*store, out_ptr as usize, &mut buf)
            .map_err(|e| PolicyError::Abi(format!("decision pointer is out of bounds: {e}")))?;
        Ok(buf)
    }
}

/// Bumps the engine epoch once, after a delay, unless cancelled first.
///
/// A thread rather than a timer wheel because it must fire while the guest is
/// executing - a non-terminating guest never yields to anything cooperative,
/// which is exactly the case this exists to stop.
struct Watchdog {
    fired: Arc<std::sync::atomic::AtomicBool>,
    done: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    fn spawn(engine: Engine, after: Duration) -> Self {
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (f, d) = (fired.clone(), done.clone());
        let handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + after;
            while std::time::Instant::now() < deadline {
                if d.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            if !d.load(std::sync::atomic::Ordering::Relaxed) {
                f.store(true, std::sync::atomic::Ordering::SeqCst);
                engine.increment_epoch();
            }
        });
        Self {
            fired,
            done,
            handle: Some(handle),
        }
    }

    fn was_fired(&self) -> bool {
        self.fired.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Cancels the watchdog and reports whether it had already fired.
    fn finish(mut self) -> bool {
        self.done.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.fired.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Generic over the error type so this crate does not take a direct
/// dependency on `anyhow` merely to name wasmtime's error.
fn classify<E: std::fmt::Display>(e: E, watchdog: &Watchdog) -> PolicyError {
    if watchdog.was_fired() {
        PolicyError::Timeout(EVAL_TIMEOUT)
    } else {
        PolicyError::Trap(e.to_string())
    }
}

//! Default BroAuth policy: allow an authenticated caller, deny everyone else.
//!
//! Deliberately the most boring policy that can exist. Its job is to exercise
//! the sandbox ABI end to end, not to encode real authorization - the point of
//! the boundary is that this file is *untrusted* and could be replaced by
//! anything, including something hostile, without the core being able to be
//! harmed by it.
//!
//! # ABI (must match `broauth-policy-host`)
//!
//! ```text
//! alloc(len: u32) -> u32
//! policy_evaluate(ptr: u32, len: u32) -> u64   // (ptr << 32) | len
//! ```
//!
//! The structs below are re-declared rather than imported from the host crate
//! on purpose: the contract is the JSON on the wire, so a policy in any
//! language can satisfy it. Importing the host's types would drag `wasmtime`
//! into a guest that must never contain a Wasm runtime.
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct PolicyContext {
    authenticated: bool,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    claims: serde_json::Map<String, serde_json::Value>,
    #[allow(dead_code)]
    resource: String,
    #[allow(dead_code)]
    action: String,
}

#[derive(Serialize)]
struct PolicyDecision {
    allow: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// Hands the host a buffer to write the request into.
///
/// # Safety
/// The host writes exactly `len` bytes here and passes the same `len` back to
/// `policy_evaluate`. The allocation is deliberately leaked: the guest instance
/// is destroyed after a single evaluation, so there is nothing to reclaim.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: u32) -> u32 {
    let mut buf = Vec::<u8>::with_capacity(len as usize);
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr as u32
}

/// Reads the JSON context, returns a JSON decision.
///
/// Anything unreadable is denied rather than guessed at - the guest fails
/// closed for the same reason the host does.
///
/// # Safety
/// `ptr`/`len` must describe the buffer previously returned by `alloc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn policy_evaluate(ptr: u32, len: u32) -> u64 {
    let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };

    let decision = match serde_json::from_slice::<PolicyContext>(bytes) {
        Ok(ctx) if ctx.authenticated => PolicyDecision {
            allow: true,
            reason: ctx.subject.map(|s| format!("authenticated as {s}")),
        },
        Ok(_) => PolicyDecision {
            allow: false,
            reason: Some("caller is not authenticated".to_string()),
        },
        Err(e) => PolicyDecision {
            allow: false,
            reason: Some(format!("unreadable context: {e}")),
        },
    };

    let out = serde_json::to_vec(&decision).unwrap_or_else(|_| b"{\"allow\":false}".to_vec());
    let out_len = out.len() as u32;
    let mut boxed = out.into_boxed_slice();
    let out_ptr = boxed.as_mut_ptr() as u32;
    core::mem::forget(boxed);
    ((out_ptr as u64) << 32) | (out_len as u64)
}

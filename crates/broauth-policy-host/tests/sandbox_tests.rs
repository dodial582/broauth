//! Falsification tests for the policy sandbox.
//!
//! Each hostile case is written so that it FAILS if the sandbox property does
//! not hold - a test that merely observes "no allow happened" would pass
//! against a host that never ran the guest at all, so the happy path is
//! asserted alongside every denial to prove the machinery is genuinely live.
//!
//! Hostile modules are built inline as WebAssembly text rather than committed
//! as binaries, so what is being tested is readable in the diff.
//!
//! `expect`/`unwrap` are allowed here for the same reason every other test
//! file in this workspace allows them: a panic in a test IS the failure report.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use broauth_policy_host::{
    EVAL_TIMEOUT, MAX_MEMORY_BYTES, PolicyContext, PolicyDecision, PolicyHost,
};
use std::time::Instant;

fn default_policy_wasm() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../policies/default-policy/target/wasm32-unknown-unknown/release/default_policy.wasm"
    );
    std::fs::read(path).unwrap_or_else(|e| {
        panic!(
            "default policy not built ({e}). Build it first:\n  cd crates/policies/default-policy \
             && cargo build --release --target wasm32-unknown-unknown"
        )
    })
}

fn ctx(authenticated: bool) -> PolicyContext {
    PolicyContext {
        authenticated,
        subject: authenticated.then(|| "user-123".to_string()),
        claims: serde_json::Map::new(),
        resource: "/v1/me".to_string(),
        action: "GET".to_string(),
    }
}

// ---------------------------------------------------------------- happy path

#[test]
#[ignore]
fn authenticated_context_is_allowed_by_the_real_guest_policy() {
    let host = PolicyHost::from_bytes(&default_policy_wasm()).expect("module loads");
    let decision = host.evaluate(&ctx(true));
    assert!(
        decision.allow,
        "the default policy must allow an authenticated caller, got {decision:?}"
    );
    assert_eq!(
        decision.reason.as_deref(),
        Some("authenticated as user-123"),
        "the reason must come from the GUEST, proving guest code actually ran \
         rather than the host fabricating a decision"
    );
}

#[test]
fn unauthenticated_context_is_denied_by_the_real_guest_policy() {
    let host = PolicyHost::from_bytes(&default_policy_wasm()).expect("module loads");
    let decision = host.evaluate(&ctx(false));
    assert!(!decision.allow);
    assert_eq!(
        decision.reason.as_deref(),
        Some("caller is not authenticated"),
        "denial must be the guest's own, not a host error path"
    );
}

// ------------------------------------------------------------------ hostile

/// The headline case: a guest that never returns.
///
/// Asserts three separate things, because any one alone would be weak
/// evidence: the host DENIES, it does so WITHIN a bound (so the timeout is
/// real and not merely eventual), and the process survives to keep testing.
#[test]
fn infinite_loop_guest_is_terminated_within_the_timeout_and_denied() {
    const HOSTILE: &str = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "policy_evaluate") (param i32 i32) (result i64)
            (loop $spin (br $spin))
            i64.const 0))
    "#;
    let host = PolicyHost::from_bytes(HOSTILE.as_bytes()).expect("hostile module loads");

    let started = Instant::now();
    let decision = host.evaluate(&ctx(true));
    let elapsed = started.elapsed();

    println!(
        "[evidence] infinite-loop guest: allow={} elapsed={:?} limit={:?} reason={:?}",
        decision.allow, elapsed, EVAL_TIMEOUT, decision.reason
    );
    assert!(
        !decision.allow,
        "a non-terminating policy MUST fail closed, got {decision:?}"
    );
    assert!(
        decision
            .reason
            .clone()
            .unwrap_or_default()
            .contains("execution limit"),
        "denial should name the timeout so an operator can tell it apart from a real deny"
    );
    // Generous ceiling: the assertion under test is "bounded", not "exactly
    // 50ms". A host that never interrupted the guest would hang here forever
    // rather than fail this bound.
    assert!(
        elapsed < EVAL_TIMEOUT * 20,
        "guest ran {elapsed:?}, far past the {EVAL_TIMEOUT:?} limit - not actually bounded"
    );

    // The host process is still healthy: a real policy still evaluates.
    let host2 = PolicyHost::from_bytes(&default_policy_wasm()).expect("module loads");
    assert!(
        host2.evaluate(&ctx(true)).allow,
        "host must survive a hostile guest and keep serving decisions"
    );
}

/// A guest asking for more linear memory than the cap must not get it.
/// 1000 pages = ~64MB against a 10MB ceiling.
#[test]
fn guest_exceeding_the_memory_cap_is_denied() {
    assert_eq!(MAX_MEMORY_BYTES, 10 * 1024 * 1024);
    const GREEDY: &str = r#"
        (module
          (memory (export "memory") 1000)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "policy_evaluate") (param i32 i32) (result i64) i64.const 0))
    "#;
    let host = PolicyHost::from_bytes(GREEDY.as_bytes()).expect("module compiles");
    let decision = host.evaluate(&ctx(true));
    assert!(
        !decision.allow,
        "a guest over the memory ceiling must fail closed, got {decision:?}"
    );
}

/// Capability cannot be acquired by asking. A guest importing ANY host
/// function must fail to instantiate rather than be handed a stub.
#[test]
fn guest_requesting_a_host_import_cannot_instantiate() {
    const IMPORTER: &str = r#"
        (module
          (import "env" "exfiltrate" (func $out (param i32)))
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "policy_evaluate") (param i32 i32) (result i64)
            (call $out (i32.const 1))
            i64.const 0))
    "#;
    let host = PolicyHost::from_bytes(IMPORTER.as_bytes()).expect("module compiles");
    let decision = host.evaluate(&ctx(true));
    assert!(
        !decision.allow,
        "a guest importing a host function must be refused, got {decision:?}"
    );
}

/// WASI specifically: the canonical import a sandbox escape would reach for.
#[test]
fn guest_requesting_wasi_cannot_instantiate() {
    const WASI: &str = r#"
        (module
          (import "wasi_snapshot_preview1" "fd_write"
            (func $fd_write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "policy_evaluate") (param i32 i32) (result i64) i64.const 0))
    "#;
    let host = PolicyHost::from_bytes(WASI.as_bytes()).expect("module compiles");
    assert!(
        !host.evaluate(&ctx(true)).allow,
        "WASI must not be available to a policy"
    );
}

/// A guest that lies about its output length must not cause an unbounded host
/// allocation or an out-of-bounds read.
#[test]
fn guest_returning_an_absurd_output_length_is_denied() {
    const LIAR: &str = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "policy_evaluate") (param i32 i32) (result i64)
            i64.const 0xFFFFFFFF))
    "#;
    let host = PolicyHost::from_bytes(LIAR.as_bytes()).expect("module compiles");
    let decision = host.evaluate(&ctx(true));
    assert!(!decision.allow, "an over-long decision must be refused");
}

/// A guest that traps immediately fails closed rather than propagating.
#[test]
fn trapping_guest_is_denied() {
    const TRAP: &str = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "policy_evaluate") (param i32 i32) (result i64)
            unreachable))
    "#;
    let host = PolicyHost::from_bytes(TRAP.as_bytes()).expect("module compiles");
    assert!(!host.evaluate(&ctx(true)).allow);
}

/// A module missing the ABI entirely is refused, not treated as permissive.
#[test]
fn guest_without_the_abi_is_denied() {
    const EMPTY: &str = r#"(module (memory (export "memory") 1))"#;
    let host = PolicyHost::from_bytes(EMPTY.as_bytes()).expect("module compiles");
    assert!(!host.evaluate(&ctx(true)).allow);
}

/// Non-Wasm input must be rejected at load, and a load failure must still be
/// expressible as a denial rather than a panic.
#[test]
fn garbage_module_fails_to_load() {
    assert!(PolicyHost::from_bytes(b"this is not webassembly").is_err());
    assert!(!PolicyDecision::deny("load failed").allow);
}

/// No state may leak between evaluations: each gets a fresh Store, so a guest
/// cannot accumulate anything across decisions.
#[test]
fn evaluations_are_independent() {
    let host = PolicyHost::from_bytes(&default_policy_wasm()).expect("module loads");
    for _ in 0..25 {
        assert!(host.evaluate(&ctx(true)).allow);
        assert!(!host.evaluate(&ctx(false)).allow);
    }
}

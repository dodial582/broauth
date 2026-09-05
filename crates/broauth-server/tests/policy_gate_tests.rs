//! In-process coverage for the authorization gate itself.
//!
//! The full authenticated HTTP path is proven by the live drill in
//! `docs/POLICY_SANDBOX.md`; this file covers the gate's own decision mapping
//! cheaply and deterministically, so `cargo test` fails if the enabled path
//! regresses. Without it the policy-enabled branch would have no coverage in
//! the default suite at all - every other test runs with the engine disabled.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use broauth_policy_host::PolicyHost;
use broauth_server::dpop::AuthenticatedSession;
use broauth_server::error::ServerError;
use broauth_server::policy::PolicyEngine;
use std::time::Instant;
use uuid::Uuid;

fn session() -> AuthenticatedSession {
    AuthenticatedSession {
        user_id: Uuid::new_v4(),
        session_id: Uuid::new_v4(),
    }
}

fn default_policy() -> PolicyHost {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../policies/default-policy/target/wasm32-unknown-unknown/release/default_policy.wasm"
    );
    PolicyHost::from_bytes(&std::fs::read(path).expect("default policy built")).unwrap()
}

#[tokio::test]
async fn disabled_engine_permits_every_request() {
    // This is the configuration every pre-existing test runs under, asserted
    // explicitly so the "no policy configured" behaviour cannot drift silently.
    let engine = PolicyEngine::disabled();
    assert!(!engine.is_enabled());
    assert!(engine.authorize(&session(), "/v1/me", "GET").await.is_ok());
}

#[tokio::test]
async fn default_policy_allows_an_authenticated_caller() {
    let engine = PolicyEngine::new(default_policy());
    assert!(engine.is_enabled());
    assert!(engine.authorize(&session(), "/v1/me", "GET").await.is_ok());
}

/// The security property that matters: a hostile policy must produce a denial,
/// bounded in time, not a hang and not an allow.
#[tokio::test]
async fn hostile_infinite_loop_policy_denies_and_is_bounded() {
    const HOSTILE: &str = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "policy_evaluate") (param i32 i32) (result i64)
            (loop $spin (br $spin))
            i64.const 0))
    "#;
    let engine = PolicyEngine::new(PolicyHost::from_bytes(HOSTILE.as_bytes()).unwrap());

    let started = Instant::now();
    let result = engine.authorize(&session(), "/v1/me", "GET").await;
    let elapsed = started.elapsed();

    match result {
        Err(ServerError::PolicyDenied(reason)) => {
            println!("[evidence] hostile policy denied in {elapsed:?}: {reason}");
            assert!(
                reason.contains("execution limit"),
                "denial must identify the timeout, got: {reason}"
            );
        }
        other => panic!("hostile policy must be denied, got {other:?}"),
    }
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "gate did not bound a non-terminating policy: {elapsed:?}"
    );
}

/// A policy that denies must not be reported as an infrastructure error, and
/// vice versa - an operator has to be able to tell them apart.
#[tokio::test]
async fn explicit_deny_carries_the_guest_reason() {
    const DENY: &str = r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const 1024) "{\"allow\":false,\"reason\":\"nope, by policy\"}")
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "policy_evaluate") (param i32 i32) (result i64)
            (i64.or (i64.shl (i64.const 1024) (i64.const 32)) (i64.const 42))))
    "#;
    let engine = PolicyEngine::new(PolicyHost::from_bytes(DENY.as_bytes()).unwrap());
    match engine.authorize(&session(), "/v1/me", "GET").await {
        Err(ServerError::PolicyDenied(reason)) => {
            assert_eq!(
                reason, "nope, by policy",
                "the guest's own reason must survive to the operator"
            );
        }
        other => panic!("expected a policy denial, got {other:?}"),
    }
}

/// The gate must never turn a failure into an allow, whatever shape it takes.
#[tokio::test]
async fn every_broken_policy_shape_denies() {
    let broken: &[(&str, &str)] = &[
        (
            "trap",
            r#"(module (memory (export "memory") 1)
                 (func (export "alloc") (param i32) (result i32) i32.const 0)
                 (func (export "policy_evaluate") (param i32 i32) (result i64) unreachable))"#,
        ),
        ("missing abi", r#"(module (memory (export "memory") 1))"#),
        (
            "wasi import",
            r#"(module
                 (import "wasi_snapshot_preview1" "fd_write"
                   (func (param i32 i32 i32 i32) (result i32)))
                 (memory (export "memory") 1)
                 (func (export "alloc") (param i32) (result i32) i32.const 0)
                 (func (export "policy_evaluate") (param i32 i32) (result i64) i64.const 0))"#,
        ),
    ];
    for (name, wat) in broken {
        let engine = PolicyEngine::new(PolicyHost::from_bytes(wat.as_bytes()).unwrap());
        assert!(
            engine.authorize(&session(), "/v1/me", "GET").await.is_err(),
            "{name} policy must fail closed"
        );
    }
}

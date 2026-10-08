//! `TRUSTED_PROXY_IPS` is a security setting: it decides whose
//! `X-Forwarded-For` may choose a client's rate-limit bucket. These tests run
//! the real `broauth-server` binary and check that a value it cannot honor
//! stops startup with an error naming the setting, instead of being dropped
//! (silently narrowing or widening trust).
//!
//! The database URL is deliberately unparseable, so a binary that gets past
//! configuration fails immediately at connect time; the assertions
//! distinguish the two failures by stderr. No database, secrets or signers
//! are needed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

fn start_with_trusted_proxies(value: &str) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_broauth-server"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("DATABASE_URL", "not-a-database-url")
        .env("ISSUER_URL", "https://broauth.test")
        .env("RUST_LOG", "error")
        .env("TRUSTED_PROXY_IPS", value)
        .output()
        .expect("spawn broauth-server");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn malformed_trusted_proxy_entry_refuses_to_start() {
    let (ok, stderr) = start_with_trusted_proxies("10.0.0.1,not-an-ip");
    assert!(!ok);
    assert!(
        stderr.contains("TRUSTED_PROXY_IPS"),
        "a malformed entry must be reported as a configuration error, not dropped; stderr: {stderr}"
    );
}

#[test]
fn universal_trusted_proxy_range_refuses_to_start() {
    for value in ["0.0.0.0/0", "::/0"] {
        let (ok, stderr) = start_with_trusted_proxies(value);
        assert!(!ok);
        assert!(
            stderr.contains("TRUSTED_PROXY_IPS"),
            "{value} would trust every peer's X-Forwarded-For; stderr: {stderr}"
        );
    }
}

#[test]
fn trusted_proxy_network_with_host_bits_refuses_to_start() {
    let (ok, stderr) = start_with_trusted_proxies("10.0.0.1/8");
    assert!(!ok);
    assert!(
        stderr.contains("TRUSTED_PROXY_IPS"),
        "10.0.0.1/8 would silently trust all of 10/8; stderr: {stderr}"
    );
}

#[test]
fn empty_entry_refuses_to_start() {
    let (ok, stderr) = start_with_trusted_proxies("10.0.0.1,,10.0.0.2");
    assert!(!ok);
    assert!(
        stderr.contains("TRUSTED_PROXY_IPS"),
        "an empty entry is a typo, not a request to trust nothing; stderr: {stderr}"
    );
}

/// The accepting side: valid addresses and CIDRs must get past
/// configuration (and then fail only on the unusable database URL).
#[test]
fn valid_addresses_and_networks_are_accepted() {
    for value in ["", "10.0.0.1", "10.20.0.0/16, 2001:db8::/64"] {
        let (ok, stderr) = start_with_trusted_proxies(value);
        assert!(
            !ok,
            "the database URL is unusable, so startup must still fail"
        );
        assert!(
            !stderr.contains("TRUSTED_PROXY_IPS"),
            "{value:?} is valid and must not be rejected; stderr: {stderr}"
        );
    }
}

fn start_with_hops(ips: &str, hops: &str) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_broauth-server"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("DATABASE_URL", "not-a-database-url")
        .env("ISSUER_URL", "https://broauth.test")
        .env("RUST_LOG", "error")
        .env("TRUSTED_PROXY_IPS", ips)
        .env("TRUSTED_PROXY_HOPS", hops)
        .output()
        .expect("spawn broauth-server");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// `TRUSTED_PROXY_HOPS` says how many appending proxies stand in front of
/// the coordinator. A value the server cannot honor exactly must stop
/// startup: a wrong count silently hands the bucket to the wrong entry.
#[test]
fn invalid_trusted_proxy_hops_refuses_to_start() {
    for hops in ["0", "-1", "two", "", "9", "1.5"] {
        let (ok, stderr) = start_with_hops("10.0.0.1", hops);
        assert!(!ok);
        assert!(
            stderr.contains("TRUSTED_PROXY_HOPS"),
            "TRUSTED_PROXY_HOPS={hops:?} must be reported as a configuration error; stderr: {stderr}"
        );
    }
}

/// A hop count with no trusted proxy configured is a contradiction, not a
/// harmless no-op: the operator believes forwarded addresses are honored.
#[test]
fn trusted_proxy_hops_without_trusted_proxies_refuses_to_start() {
    let (ok, stderr) = start_with_hops("", "1");
    assert!(!ok);
    assert!(
        stderr.contains("TRUSTED_PROXY_HOPS"),
        "a hop count without TRUSTED_PROXY_IPS must be rejected; stderr: {stderr}"
    );
}

#[test]
fn valid_trusted_proxy_hops_are_accepted() {
    for hops in ["1", "2", "8"] {
        let (ok, stderr) = start_with_hops("10.0.0.0/8", hops);
        assert!(
            !ok,
            "the database URL is unusable, so startup must still fail"
        );
        assert!(
            !stderr.contains("TRUSTED_PROXY"),
            "TRUSTED_PROXY_HOPS={hops} is valid and must not be rejected; stderr: {stderr}"
        );
    }
}

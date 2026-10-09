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

/// The accepting side: valid addresses and CIDRs (with the hop count that is
/// mandatory alongside them) must get past configuration, then fail only on
/// the unusable database URL.
#[test]
fn valid_addresses_and_networks_are_accepted() {
    let (ok, stderr) = start_with_trusted_proxies("");
    assert!(
        !ok,
        "the database URL is unusable, so startup must still fail"
    );
    assert!(
        !stderr.contains("TRUSTED_PROXY"),
        "empty is valid; stderr: {stderr}"
    );
    for value in ["10.0.0.1", "10.20.0.0/16, 2001:db8::/64"] {
        let (ok, stderr) = start_with_hops(value, "1");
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

/// Trusted proxies without an explicit hop count: guessing 1 would silently
/// collapse every client behind a two-proxy chain into the inner proxy's
/// bucket, so startup is refused instead.
#[test]
fn trusted_proxies_without_hop_count_refuse_to_start() {
    let (ok, stderr) = start_with_trusted_proxies("10.0.0.1");
    assert!(!ok);
    assert!(
        stderr.contains("TRUSTED_PROXY_HOPS"),
        "TRUSTED_PROXY_IPS without TRUSTED_PROXY_HOPS must be refused, not defaulted; stderr: {stderr}"
    );
}

/// Startup output (stdout and stderr) at info level, plus the exit status.
fn start_logging(envs: &[(&str, &str)]) -> (bool, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broauth-server"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("DATABASE_URL", "not-a-database-url")
        .env("ISSUER_URL", "https://broauth.test")
        .env("RUST_LOG", "info");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("spawn broauth-server");
    let raw = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), strip_ansi(&raw))
}

/// Drop ANSI SGR sequences (`ESC [ ... m`) the log formatter may emit.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The resolved trust configuration is logged once at startup - networks,
/// hop count and bind address - so an operator can see what the coordinator
/// will actually believe, before any request arrives.
#[test]
fn startup_logs_the_resolved_trust_config_once() {
    let (_, out) = start_logging(&[
        ("TRUSTED_PROXY_IPS", "10.0.0.0/8, 2001:db8::/64"),
        ("TRUSTED_PROXY_HOPS", "2"),
        ("BIND_ADDR", "127.0.0.1:18080"),
    ]);
    let lines: Vec<&str> = out
        .lines()
        .filter(|l| l.contains("trusted proxy configuration"))
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "exactly one trust-config line; output: {out}"
    );
    for expected in [
        "10.0.0.0/8",
        "2001:db8::/64",
        "trusted_proxy_hops=2",
        "127.0.0.1:18080",
    ] {
        assert!(
            lines[0].contains(expected),
            "missing {expected:?} in: {}",
            lines[0]
        );
    }

    let (_, out) = start_logging(&[("BIND_ADDR", "127.0.0.1:18081")]);
    let line = out
        .lines()
        .find(|l| l.contains("trusted proxy configuration"))
        .unwrap_or_else(|| panic!("no trust-config line without proxies; output: {out}"));
    assert!(
        line.contains("X-Forwarded-For is ignored") && line.contains("127.0.0.1:18081"),
        "with no trusted proxies the log must say forwarded headers are ignored: {line}"
    );
}

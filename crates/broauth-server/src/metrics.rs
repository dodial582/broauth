//! Prometheus metrics for `GET /metrics` (release blocker B2 -
//! `docs/RUNBOOK.md` documents what each one means operationally and what
//! to alert on).
//!
//! Chose the `prometheus` crate directly over `metrics` + `metrics-exporter-prometheus`:
//! this crate's `TextEncoder` (used in `routes::observability::metrics_handler`)
//! produces the real Prometheus text exposition format straight from a
//! `Registry`, with no extra facade/exporter indirection to keep in sync.
//! Added with `default-features = false` (`Cargo.toml`) - the counter/gauge/
//! histogram/registry/text-encoder types this file needs are all in the
//! crate's core; the disabled default features (`protobuf`, `process`,
//! `push`, ...) would only have pulled in `protobuf`/`libc`/`procfs` for
//! capabilities nothing here uses.
//!
//! All metrics below are process-local, registered once into one
//! process-wide `Registry` behind `std::sync::LazyLock` - the normal
//! Prometheus model (each replica exposes its own counters; a central
//! Prometheus server sums e.g. `sum(auth_attempts_total)` across instances
//! at query time). This is deliberately different from this crate's
//! rate-limit/DPoP-replay/session state, which is Postgres-backed
//! specifically so it stays *correct* under horizontal scaling
//! (`docs/DESIGN_DELTA.md`, `rate_limit.rs`'s own doc comment) - these
//! metrics only need to be *observable* per instance, which is exactly
//! what Prometheus itself already expects and aggregates.
//!
//! Registration (`Opts`/`HistogramOpts` -> `IntCounter[Vec]`/`Histogram`/
//! `IntGauge` -> `Registry::register`) can only fail for a malformed metric
//! name or a duplicate registration - both are programmer errors fixed at
//! compile time by the hardcoded names/labels below, never something
//! attacker/request-influenced, so `.expect()` here is the same
//! infallible-in-practice idiom `credential::credential_expires_at` already
//! uses in this codebase (see that function's own doc comment) - not the
//! banned `.unwrap()` on real request input.
#![allow(clippy::expect_used)]

use std::sync::LazyLock;

use prometheus::{Histogram, HistogramOpts, IntCounter, IntCounterVec, IntGauge, Opts, Registry};

pub static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::new);

/// Labeled `result="success"|"failure"` - incremented exactly once per
/// `routes::login::login_finish` call (see that function's thin wrapper),
/// regardless of which check inside it (OPAQUE, lockout, TOTP) produced the
/// outcome. One HTTP call to `login/finish` is one authentication attempt.
pub static AUTH_ATTEMPTS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    let counter = IntCounterVec::new(
        Opts::new(
            "auth_attempts_total",
            "Total number of login authentication attempts (POST /v1/auth/login/finish), labeled by result",
        ),
        &["result"],
    )
    .expect("auth_attempts_total: hardcoded name/labels are always valid");
    REGISTRY
        .register(Box::new(counter.clone()))
        .expect("auth_attempts_total: first and only registration");
    counter
});

/// Incremented only for the specific rejection in
/// `dpop::verify_fresh_dpop_proof` where a proof's `jti` had already been
/// seen (`JtiReplayRepository::check_and_record` returning `false`) - not
/// every `DpopInvalid` cause. A malformed proof, wrong `htm`/`htu`, or a
/// stale `iat` all reject the same way but are not a replay and do not
/// increment this.
pub static DPOP_REPLAY_REJECTED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    let counter = IntCounter::new(
        "dpop_replay_rejected_total",
        "Total number of DPoP proofs rejected because their jti had already been seen (replay)",
    )
    .expect("dpop_replay_rejected_total: hardcoded name is always valid");
    REGISTRY
        .register(Box::new(counter.clone()))
        .expect("dpop_replay_rejected_total: first and only registration");
    counter
});

/// Connections refused because `serve::run_with` was already serving its
/// ceiling (`ServeConfig::max_connections`). Rising steadily means the
/// ceiling is too low for real traffic, or a connection flood is under way.
pub static CONNECTIONS_REFUSED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    let counter = IntCounter::new(
        "connections_refused_total",
        "Connections refused at the concurrent-connection ceiling",
    )
    .expect("connections_refused_total: hardcoded name is always valid");
    REGISTRY
        .register(Box::new(counter.clone()))
        .expect("connections_refused_total: first and only registration");
    counter
});

/// Wall-clock duration of one full `credential::frost_sign` ceremony (both
/// FROST rounds, real HTTP round trips to real `broauth-signer` processes) -
/// the single choke point both credential issuance
/// (`credential::issue_credential_with_lifetime`) and OIDC ID token signing
/// (`id_token::build_id_token`) share, so instrumenting it once covers both.
/// Observed on both success and failure: a signer that is slow or down
/// still burns real wall-clock time before `frost_sign` returns an error,
/// and that latency is exactly what an operator needs visibility into, not
/// just successful ceremonies (see `docs/RUNBOOK.md`).
pub static SIGNER_LATENCY_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    let histogram = Histogram::with_opts(HistogramOpts::new(
        "signer_latency_seconds",
        "Duration in seconds of one full FROST signing ceremony (credential::frost_sign) against the real broauth-signer processes",
    ))
    .expect("signer_latency_seconds: hardcoded name is always valid");
    REGISTRY
        .register(Box::new(histogram.clone()))
        .expect("signer_latency_seconds: first and only registration");
    histogram
});

/// Labeled `tier="login"|"admin"|"default"` - incremented in
/// `rate_limit::enforce`, the single choke point all three tiers'
/// middleware functions share, whenever a request is rejected as over
/// budget.
pub static RATE_LIMIT_REJECTED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    let counter = IntCounterVec::new(
        Opts::new(
            "rate_limit_rejected_total",
            "Total number of requests rejected by rate limiting, labeled by tier",
        ),
        &["tier"],
    )
    .expect("rate_limit_rejected_total: hardcoded name/labels are always valid");
    REGISTRY
        .register(Box::new(counter.clone()))
        .expect("rate_limit_rejected_total: first and only registration");
    counter
});

/// Not incremented anywhere. `routes::observability::metrics_handler` sets
/// this directly from a real `SELECT count(*) FROM sessions WHERE
/// revoked_at IS NULL AND expires_at > now()`
/// (`repository::SessionRepository::count_active`) immediately before every
/// scrape. A gauge should reflect current state, not accumulate; querying
/// the same table `dpop::AuthenticatedSession` itself trusts as "active" is
/// more honest here than an in-process increment-on-create/decrement-on-revoke
/// counter, which would need a correct decrement on every revocation path
/// (`routes::session::revoke_token`, `routes::session::delete_me`,
/// `admin::disable_user`, natural expiry with *no* corresponding call at
/// all) to ever stay accurate - one missed path would silently drift
/// forever.
pub static ACTIVE_SESSIONS_TOTAL: LazyLock<IntGauge> = LazyLock::new(|| {
    let gauge = IntGauge::new(
        "active_sessions_total",
        "Current number of active (unrevoked, unexpired) sessions, queried live from Postgres at scrape time",
    )
    .expect("active_sessions_total: hardcoded name is always valid");
    REGISTRY
        .register(Box::new(gauge.clone()))
        .expect("active_sessions_total: first and only registration");
    gauge
});

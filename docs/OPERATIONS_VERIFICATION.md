# Operations Verification — Phase 9

Produced by `/engineering:deploy-checklist` Phase 9, reading `docs/CURRENT_STATUS.md`
and `docs/FAILURE_RECOVERY_VERIFICATION.md` (which first surfaced the
quorum-loss silent-log finding this phase follows up on) as baseline.
Evidence tags: **FACT** / **EXTERNAL** / **INFERENCE** / **UNKNOWN**.

## The main finding: application-level logging is nearly absent, live-confirmed, not just source-read

FACT, source (`grep -rn "tracing::" crates/broauth-server/src/`): across
the **entire** `broauth-server` crate, there are exactly **3** `tracing::`
call sites, and all three are in `prune.rs` — the background DPoP-`jti`
cleanup task. **Zero** exist in any HTTP route handler: registration,
login, recovery, TOTP, admin actions, OIDC authorize/token/userinfo, DPoP
verification, FROST signing. `println!`/`eprintln!` exist only in the
startup banner and the one-shot `dkg-setup`/`admin-setup` CLI binaries
(appropriately — those are operator-run scripts, not the request-serving
process).

**FACT, live-confirmed this phase, not inferred from the grep alone**: ran
a real, successful login (`POST /v1/auth/login/start` →
`/v1/auth/login/finish` → `/v1/oidc/authorize/complete`, real OPAQUE, real
DPoP) against the running container, then checked `docker logs
broauth-broauth-server-1 --since 3m`: **zero output.** This isn't
specific to failures or to the quorum-loss scenario `docs/FAILURE_RECOVERY_VERIFICATION.md`
found — it's systemic. A successful login produces exactly as much log
output as a failed one: none.

**This directly contradicts what `docs/RUNBOOK.md` itself repeatedly tells
an operator to do.** Its own metrics table says, verbatim: *"check which
accounts/IPs are producing it (application logs, not this counter
alone)"* (for `dpop_replay_rejected_total`), and *"correlate with...
application logs before paging anyone"* (for `auth_attempts_total`). Both
instructions currently point at logs that don't exist for these events.
This is not a criticism of the runbook's own writing quality — see below,
it's otherwise excellent and accurate — it's a real gap between what the
runbook assumes exists and what the code actually produces.

## Metrics — real, correctly implemented, one subtlety independently re-confirmed live

FACT: `GET /metrics` is genuine Prometheus text exposition
(`prometheus::TextEncoder` over a real `Registry`), not a stub. Five
metrics exist: `auth_attempts_total` (labeled success/failure),
`dpop_replay_rejected_total`, `signer_latency_seconds` (histogram),
`rate_limit_rejected_total` (labeled by tier), `active_sessions_total`
(gauge, live-queried from Postgres on every scrape).

**FACT, independently re-confirmed live this phase — not just re-cited
from `docs/RUNBOOK.md`, which already documents this correctly**: a
`LazyLock`-backed counter/histogram is entirely **absent** from
`/metrics` output until the first time it's actually incremented on the
current process — not exposed at `0`. Proved directly: fetched
`/metrics` before triggering any login this phase — `auth_attempts_total`
was absent. Triggered one real, verified-successful login. Fetched
`/metrics` again — `auth_attempts_total{result="success"} 1` now present.
This matches `docs/RUNBOOK.md`'s own documented "scrape-order caveat"
exactly — the runbook was already right; this phase supplies independent,
live proof rather than trusting the documentation at face value, per this
program's own standing rule.

**Practical consequence, worth naming explicitly even though the runbook
already discloses it**: a dashboard or alert rule that treats "metric
absent" differently from "metric present at zero" will show incorrect
"no data" for any of these four counters/histograms on a freshly started
or freshly restarted coordinator, until each fires at least once. Not a
defect — a real characteristic of the chosen metrics library pattern,
already disclosed — but concrete enough to name for whoever wires up
actual dashboards.

## Correlation / request IDs

FACT: no HTTP-level request/correlation ID exists anywhere in
`broauth-server` (no `x-request-id` handling, no per-request trace ID
attached to anything). **Do not confuse this with**
`registration_flow_correlation`/`login_flow_correlation`
(`repository/flow_correlation.rs`) — those are a *protocol*-level
mechanism binding a client's OPAQUE message1→message2→message3 sequence
across stateless requests, unrelated to operational log correlation.
Given the logging gap above, the absence of correlation IDs is currently
a secondary concern — they matter most once there are actual log lines to
correlate.

## Config validation at startup

FACT, `main.rs`, read this phase: `DATABASE_URL` is the one env var that's
genuinely required — `env::var("DATABASE_URL").map_err(|_| "DATABASE_URL
must be set")?` fails startup immediately and clearly if unset. Every
other configuration value — `SECRETS_DIR`, `BIND_ADDR`, `ISSUER_URL`,
`DPOP_VALIDITY_SECONDS`, `DPOP_PRUNE_INTERVAL_SECONDS`,
`TRUSTED_PROXY_IPS` — uses `unwrap_or`/`unwrap_or_else`/`.ok()` patterns
that **silently fall back to a default** rather than validating the value
or requiring it explicitly. *(Superseded for `TRUSTED_PROXY_IPS`
2026-10-09, `docs/DESIGN_DELTA.md` item 187: it is now parsed strictly and
refuses startup on a malformed, empty, `/0` or host-bits entry, and the
companion `TRUSTED_PROXY_HOPS` is required whenever it is set.)* Two concrete, real consequences:
- An operator who forgets to set `ISSUER_URL` for a real deployment does
  **not** get a startup failure — the server silently starts advertising
  `http://localhost:8080` as its own issuer identity in production. This
  is a real, plausible misconfiguration class (`docs/DEPLOYMENT.md`
  already tells operators to set this — but nothing in the code enforces
  it) that a one-line "refuse to start if `ISSUER_URL` still equals the
  dev default and `BIND_ADDR` isn't loopback" check (or similar) would
  catch at deploy time instead of silently in production.
- A malformed numeric value (e.g. `DPOP_VALIDITY_SECONDS=6O` — a typo'd
  letter O for zero) is parsed with `.and_then(|v| v.parse().ok())`,
  which silently discards the parse failure and falls back to the
  default, rather than erroring. An operator's typo produces silently
  wrong-but-plausible behavior, not a clear failure.

## Secrets in logs

FACT: given how little is actually logged, the exposure surface is small
by construction — the messages that do exist (`prune.rs`'s three lines,
the startup banner, sqlx's own internal "relation already exists"
notices) were read in full this phase and contain no passwords, tokens,
private key material, OPAQUE envelope data, or session secrets. **UNKNOWN,
not tested this phase**: behavior at `RUST_LOG=debug` — third-party crate
tracing spans (sqlx query execution, reqwest/hyper request internals)
could in principle be more verbose at debug level, and whether any of
that would include bound SQL parameter values or HTTP body content was
not independently verified this session (would require a full container
restart with a different `RUST_LOG` and is a bounded scope decision, not
an oversight — disclosed rather than silently skipped).

## Runbook quality

FACT, `docs/RUNBOOK.md` read in full this phase: genuinely high quality
for what it covers — every claim about `/health` and `/metrics` is
sourced from the actual handler code, the LazyLock scrape-order caveat is
correctly documented (and now independently live-confirmed, above), the
`/health` reason-text table gives concrete, correct operator actions per
failure mode, and the three manual `#[ignore]`d test suites are correctly
described with working run commands. **Its one real weakness, found this
phase**: several of its own alerting recommendations depend on
"application logs" that do not currently exist in any actionable form —
not a flaw in what's written, a gap in what the code provides for it to
correctly point at.

## Alerts

FACT: no alerting system (Prometheus Alertmanager or equivalent) is wired
up anywhere in this repo or its deployment config — `/metrics` is
scrapeable and the runbook gives real, specific alerting *recommendations*
(rate thresholds, ratios to watch), but nothing currently fires an alert
automatically. Reasonable and expected for a project at this stage
(single dev/test deployment, no monitoring stack stood up yet) — named as
a gap for a real deployment, not treated as a defect in what exists today.

## Summary

| Area | Result |
|---|---|
| Metrics correctness | PASS — real, working, one subtlety (lazy registration) independently re-confirmed live |
| Application-level logging | **FAIL — near-total absence across all request-handling code**, live-confirmed with a real successful login producing zero log lines |
| Runbook accuracy | PASS for what it covers; its own guidance assumes logs that don't exist |
| Correlation IDs | Absent; secondary priority until logging itself exists |
| Config validation | **PARTIAL** — one required var (`DATABASE_URL`) fails fast correctly; every other production-relevant var (`ISSUER_URL` especially) silently defaults instead of validating |
| Secret leakage (at current `RUST_LOG=info`) | PASS — nothing logged contains secrets, by virtue of almost nothing being logged at all |
| Secret leakage at `RUST_LOG=debug` | UNKNOWN — not tested this session |
| Alerting | Not wired up anywhere — expected at this project stage, named as a real deployment prerequisite |

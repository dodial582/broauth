# Failure / Recovery Verification — Phase 6

Produced by `/engineering:deploy-checklist` Phase 6, reading `docs/CURRENT_STATUS.md`
and `docs/DEPLOYMENT_VERIFICATION.md` as baseline. Every scenario below was
actually exercised live against the running container this session — not
read about, not cited from a prior program. Evidence tags: **FACT** /
**EXTERNAL** / **INFERENCE** / **UNKNOWN**.

## Signer failure (1 of 3 down) — automatic failover

FACT, live this session: stopped `signer1`. Registered a brand-new real
account through the real browser (`signer-down-quorum-test@broauth.local`)
— completed successfully: `register_finish (includes Argon2 envelope
open): 94.5ms` (vs. an earlier session's ~41.7ms baseline with all 3
signers up — the gap is consistent with a failover retry against the
unreachable signer before falling through to the healthy pair, not
independently profiled further). A real 2-of-3 FROST ceremony completed
using only `signer2`+`signer3`. **PASS**, confirming (not just re-citing)
`byzantine_signer_tests`/`e2e_real_processes`'s existing coverage.

## Quorum loss (2 of 3 down) — fail-closed, confirmed

FACT, live this session: stopped `signer2` as well (1 of 3 remaining,
below `min_signers=2`). Attempted a new registration through the real
browser: **failed**, correctly — "Registration failed. Error: an internal
error occurred." **No credential was issued.** This is the correct, safe
outcome, and — as far as this session found — the *first* time this
specific property (does the system fail closed, not open, under quorum
loss) has been live-demonstrated in this project's history rather than
assumed from the threshold math.

**Two real observability findings from this same test:**
- `GET /health` correctly and precisely reported the actual cause:
  `{"reason":"signer 1 (http://signer1:9100) unreachable; signer 2
  (http://signer2:9100) unreachable","status":"unhealthy"}` — genuinely
  useful for orchestration-level or monitoring-level alerting.
- **No log line was emitted** for the failed ceremony (`docker logs
  broauth-broauth-server-1` showed only routine `sqlx` startup notices,
  nothing at ERROR/WARN level for the failed registration). `/metrics`'
  `signer_latency_seconds_count` did not increase for the failed attempt
  either. An operator watching **application logs** (as opposed to
  `/health`) would see nothing at all when this happens — a real gap for
  log-based alerting specifically, even though `/health`-based monitoring
  (the more standard orchestration signal) does cover it.

Signers restored (`docker compose start signer1 signer2`); `/health`
returned to `{"status":"healthy"}` immediately, no manual intervention
beyond restarting the containers.

## Coordinator restart

FACT, live this session: established a real session (real browser login,
real DPoP-bound `access_token`, real `id_token`) against the running
container. Confirmed working (`GET /v1/me` → `200`). Ran `docker compose
restart broauth-server`. **After restart, with the exact same
access_token and DPoP key, no re-authentication**: `GET /v1/me` → `200`,
same user data. The **pre-restart `id_token`'s signature still verified**
against the **post-restart** `/.well-known/jwks.json` — same key
(`x: XSxLDxPblXvWGo32Emp1xPfAga4mSoN2jvU_dyjPbsk`, byte-identical before
and after). Sessions (Postgres-backed) and the FROST group public key
(reloaded from the persisted, age-encrypted issuer config) both survive a
coordinator restart transparently. **PASS.**

## Database restart

FACT, live this session: stopped `postgres`. `GET /health` → `503`,
correctly reporting `"database unreachable: ... failed to lookup address
information: Name or service not known"`. A request to `GET
/.well-known/jwks.json` (a route with no session/DPoP requirement) →
`500 {"error_code":"internal_error", ...}` — **fails closed**, does not
serve stale/cached JWKS or crash insecurely, though this does mean JWKS
availability is coupled to DB availability (a design choice worth naming:
public key material changes rarely and could tolerate an in-memory cache
surviving a brief DB outage, trading a small availability improvement for
a small staleness risk — not evaluated as a defect, a possible future
resilience improvement). Restarted `postgres`; `/health` returned healthy
automatically (sqlx connection pool self-reconnected, no restart of
`broauth-server` needed); the same pre-existing session and pre-existing
`id_token` both continued to work immediately after. **PASS.**

## Backup / restore into a genuinely fresh environment — the gap this phase was built to close

This is the one item `docs/RELEASE_TRIAGE.md` area #12 explicitly
downgraded from the prior program's PASS specifically because no session
had independently executed this. Done live, in full, this session:

1. **FACT**: backed up all 5 persistent volumes
   (`broauth_coordinator-secrets`, `broauth_pgdata`,
   `broauth_signer1-data`, `broauth_signer2-data`, `broauth_signer3-data`)
   via `docker run --rm -v <volume>:/data -v <backup>:/backup alpine tar
   czf ...` — a real tarball per volume, not a database-only dump.
2. **FACT**: `docker compose down -v` — genuinely destroyed the entire
   environment. `docker volume ls` confirmed zero `broauth_*` volumes
   remained.
3. **FACT**: created 5 fresh volumes, restored each from its tarball
   (`docker volume create` + `tar xzf ... -C /data`).
4. **FACT**: `docker compose up -d` on the restored volumes. `dkg-setup`
   correctly refused to re-run (`exit 1`, the same idempotency-by-refusal
   behavior from `docs/DEPLOYMENT_VERIFICATION.md`) — itself a positive
   signal that the restore produced valid, recognized key material, not
   corrupt data. Recovered `broauth-server` via the documented
   `--no-deps` workaround; `/health` → healthy.
5. **FACT — authentication survives restore**: the pre-backup session's
   `access_token`/DPoP key still authenticated (`GET /v1/me` → `200`,
   correct user).
6. **FACT — verification survives restore**: the pre-backup `id_token`'s
   signature still verified against the **freshly restored**
   `/.well-known/jwks.json` — same key, byte-identical.
7. **FACT — issuance survives restore, the strongest evidence**: registered
   a **brand-new** account through the real browser against the fully
   restored environment. Succeeded — `register_finish (includes Argon2
   envelope open): 92.6ms`, a genuine new 2-of-3 FROST ceremony completed
   using the **restored signer key shares themselves**, not merely the
   coordinator's restored public key. This is the strongest possible
   evidence for this requirement: not just "old data reads back," but "the
   restored system can perform a brand-new privileged cryptographic
   operation that depends on private key material actually surviving the
   backup/restore cycle intact."

**This program's own required bar — "verify that the restored system can
actually authenticate and issue/verify valid artifacts" — is now met with
direct, live evidence, not a citation.** `docs/RELEASE_TRIAGE.md` area #12
should move from PARTIAL to PASS once Phase 12 reconciles it.

## Upgrade / rollback

**UNKNOWN — not tested, and not meaningfully testable this session.** This
project has exactly one released version (`v0.1`, `git log` shows two
commits total plus the rate-limit fix); there is no prior release to roll
back *to*, and no schema-incompatible newer version to roll forward *from*.
Fabricating a synthetic "upgrade" by checking out an arbitrary earlier
commit and testing migration compatibility against it would test something
this project has never actually shipped as a real upgrade path, and would
overstate what was learned. Recorded as UNKNOWN honestly rather than
manufactured evidence — this becomes testable once a second real release
exists.

## Summary

| Scenario | Result |
|---|---|
| Signer failure (1 of 3) | PASS — automatic failover confirmed live |
| Quorum loss (2 of 3) | PASS — fails closed, confirmed live; log-level observability gap found |
| Coordinator restart | PASS — sessions and FROST key material both transparent |
| Database restart | PASS — fails closed while down, auto-reconnects, no data/session loss |
| Backup/restore into fresh environment | **PASS — the explicit gap this phase existed to close, now closed with direct evidence** |
| Upgrade/rollback | UNKNOWN — no real prior/next version exists to test against |

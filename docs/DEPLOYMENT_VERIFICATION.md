# Deployment Verification — Phase 5

Produced by `/engineering:deploy-checklist` Phase 5, reading `docs/CURRENT_STATUS.md`
as baseline. Per this phase's own instruction, existing containers/volumes
were **not** trusted — everything below was torn down (`docker compose
down -v`) and rebuilt from nothing this session, then deliberately broken
and recovered again to test the known restart gap live, not cited from
history. Evidence tags: **FACT** / **EXTERNAL** / **INFERENCE** / **UNKNOWN**.

## Clean deploy from nothing

FACT, this session: `docker compose down -v` (all containers/volumes/network
removed) → `docker compose up --wait --build`. All 6 services reached the
expected end state: `postgres`, `signer1/2/3`, `broauth-server` all
`Healthy`; `dkg-setup` `Exited (0)` — correct, a one-shot ceremony, not
meant to stay running. `GET /health` → `200 {"status":"healthy"}`
immediately after. **PASS.**

## Restart idempotency — FIXED 2026-08-31, was reproduced live, broken

**Correction, 2026-08-31, later the same day this section was written.**
The FAIL below was accurate at the time and is preserved unmodified as the
historical record. It is now fixed: `crates/broauth-server/src/bin/dkg-setup.rs`
returned `Err` (exit 1) both for a genuine ceremony failure *and* for
correctly declining to re-run an already-completed ceremony — the two were
byte-for-byte indistinguishable to `docker-compose.yml`'s `depends_on:
dkg-setup: condition: service_completed_successfully` gate, which only
ever sees exit-0-vs-nonzero. Confirmed live before fixing: `docker compose
run --rm` against a deliberately unreachable-signer config (a genuine
failure) also exits 1 — proving the collision, not just inferring it. The
fix changes exactly one branch: the already-initialized case now prints an
informational message and exits 0; the genuine-failure path is untouched
and still exits 1, still correctly blocks the gate. Re-verified live after
the fix: a clean `docker compose down -v && up --wait --build` followed by
5 consecutive `docker compose stop` / `docker compose up -d` cycles — the
exact sequence step 2 below broke on the very first cycle — now succeeds
every time, `dkg-setup` exits 0 every time, `broauth-server` reaches
`healthy` every time, no `--no-deps` workaround used anywhere in this
re-verification. A full register → login → `/authorize/complete` →
`/token` → independently-verified `id_token` → `/userinfo` E2E
(`tests/full_oidc_e2e_live_docker.rs`) also ran to completion against this
same restart-churned stack. Full detail: `docs/DESIGN_DELTA.md` item 115.

This is the one item in this program explicitly named as a hard
requirement ("normal restart MUST be safe and idempotent") that prior
phases carried forward as a citation. This phase broke it again, live,
today, to confirm it's still true and not stale documentation:

1. FACT: `docker compose stop` (all 6 containers stopped, volumes intact —
   not a wipe).
2. FACT: plain `docker compose up -d` (no `-v`, no `--build`, the exact
   command `README.md`'s own quickstart tells a new operator to run) on
   this already-provisioned stack. Result: `postgres`/`signer1/2/3` start
   and become healthy; `dkg-setup` correctly refuses to re-run
   (`service "dkg-setup" didn't complete successfully: exit 1` —
   idempotency-by-refusal working exactly as designed, since issuer key
   material already exists). But `broauth-server`'s `depends_on:
   dkg-setup: condition: service_completed_successfully` gate means it is
   **never started at all** — confirmed: `broauth-broauth-server-1: Exited
   (137) 17 seconds ago`, unchanged, while every other service reports
   success. `docker compose up -d` exits with a visible error line about
   `dkg-setup`, but nothing loudly says "and therefore broauth-server
   never started" — an operator watching only the top-level command
   success/failure, not reading carefully, would not obviously know the
   actual API server is down.
3. FACT: the documented workaround, `docker compose up -d --no-deps
   broauth-server`, still works — confirmed live, this session:
   `broauth-server` starts and reaches healthy within seconds.

**FAIL on the named hard requirement, at the time this was written.** Not
a regression — unchanged from every prior citation — but now independently
re-broken and re-confirmed this phase rather than trusted from
documentation, per this program's own "Docker building ≠ deployability"
rule. **Superseded by the fix above — now PASS, see the correction note at
the top of this section.**

## Image filesystem / hardening

FACT, all re-verified live this session against freshly-built images
(`broauth-broauth-server` 103MB, `broauth-dkg-setup` 92.2MB, each
`broauth-signerN` 79.5MB — unchanged from prior measurements):
- **Non-root**: `id` inside all three image types → `uid=10001(broauth)
  gid=999(broauth)`. `docker inspect`'s `Config.User` also set to
  `broauth` at the image-config level (belt-and-suspenders with the
  runtime check).
- **No build toolchain**: `cargo`/`rustc`/`gcc` all absent (`which` exits
  1) inside every running image; multi-stage build separation holds.
- **Exec-form entrypoints**: `broauth-server` (`["/usr/local/bin/broauth-server"]`),
  `broauth-signer` (`["/usr/local/bin/broauth-signer"]`) — direct array
  form, no intermediate shell to eat a signal. `dkg-setup`'s entrypoint is
  a shell script but execs the real binary as its last line (confirmed by
  reading it) — signal forwarding is correct there too.
- **No secrets in image layers**: `docker history --no-trunc` grepped for
  password/secret/private-key/age-identity/bearer-token patterns — only
  matches are the `VOLUME [/secrets]` declaration and the `chown` of that
  (empty) directory, not real material.
- **Stale healthcheck, still present, unfixed**: `docker inspect`'s
  `Healthcheck.Test` is still `["CMD-SHELL", "nc -z 127.0.0.1 8080 || exit
  1"]` — a bare TCP check, even though the real, richer `GET /health`
  (component-level status, confirmed working above) has existed since
  release blocker B2. Unchanged from every prior citation, re-confirmed
  live.

## Graceful shutdown — new finding this phase, contradicts a prior conclusion

**FACT, live this session**: `docker stop -t 15` on the running
`broauth-server` container took the **full 15-second grace period** and
resulted in `ExitCode=137` (SIGKILL) — the process did not exit on its own
in response to SIGTERM at all.

**FACT, source**: grepped `crates/broauth-server/src/main.rs` and
`crates/broauth-signer/src/main.rs` for any signal handling
(`graceful_shutdown`, `signal::`, `SIGTERM`, `ctrl_c`) — **none exists**.
`axum::serve(listener, app...)` is called with no
`.with_graceful_shutdown(...)` future; the server simply runs until the
process is killed outright.

**This refines, rather than contradicts, prior documentation**: earlier
citations (`docs/PRODUCTION_READINESS.md` §2, and this program's own
`docs/CURRENT_STATUS.md`) correctly established that exec-form entrypoints
mean SIGTERM *reaches* the binary with no shell swallowing it — that part
is still true and still matters. What was never separately checked is
whether the *application itself* acts on that signal once received. It
doesn't. The practical consequence: any request in flight at the moment of
a `docker stop`/rolling restart is abruptly cut off rather than allowed to
finish, and every restart or redeploy pays the full shutdown-timeout grace
period as pure dead time before a forced kill, rather than exiting promptly
once safely drained. Same gap applies to `broauth-signer` (same grep, same
absence) — mid-ceremony signer termination during a deploy is already a
separately-tested, narrower, disclosed gap (`docs/RELEASE_TRIAGE.md` area
10/13); this finding is the more general "the process never tries to shut
down cleanly at all" property underneath it.

## DKG / bootstrap separation from ordinary startup

FACT, confirmed by the restart-idempotency test itself: `dkg-setup` is a
genuinely separate, one-shot `restart: "no"` service, gated correctly via
`service_completed_successfully` — this separation from ordinary startup
*works exactly as designed*. The idempotency failure above is not a
failure of this separation; it's the necessary consequence of correct
one-shot-refusal semantics combined with a dependency gate that doesn't
distinguish "already succeeded previously" from "needs to succeed now."

## Reverse proxy / TLS

**UNKNOWN, not tested this phase.** No reverse proxy exists in this compose
stack (client reaches `broauth-server` directly on `:8080`); standing one
up was out of this phase's time budget. Unchanged, carried-forward gap
from Phase 1 area 19 / `docs/SECURITY_INVARIANTS.md` #11.

## Summary

| Item | Result |
|---|---|
| Clean deploy from nothing | PASS |
| Restart idempotency | ~~**FAIL** — live-reproduced, workaround confirmed~~ **FIXED 2026-08-31**, live-reproduced fixed across 5 consecutive restart cycles, no workaround needed |
| Non-root / no toolchain / no baked secrets | PASS, live-reconfirmed |
| Exec-form entrypoints (signal delivery) | PASS |
| Graceful shutdown (signal handling) | **FAIL** — new finding, no handler exists in either long-running binary |
| Stale healthcheck | Known, unfixed, re-confirmed |
| DKG/bootstrap separation | PASS by design |
| Reverse proxy / TLS | UNKNOWN — not tested |

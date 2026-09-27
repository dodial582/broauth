# BroAuth

BroAuth is a self-hosted OpenID Connect identity provider that you run yourself.
Instead of one server holding a key that can forge any login, the ability to
issue a credential is split across independent signer processes that must
cooperate — compromising the main server alone is not enough to mint an identity.

## Three guarantees, and the mechanism behind each

**Your password never reaches the server.** BroAuth speaks OPAQUE
([RFC 9807](https://www.rfc-editor.org/rfc/rfc9807.html)), a
password-authenticated key exchange: the password is processed on the client and
the server stores only an envelope it cannot invert. A full database breach
yields nothing to run an offline dictionary attack against — not a hash, not a
salt-and-hash, nothing password-derived.

**No single process can forge a credential.** Every credential is signed by a
threshold quorum of independent signer processes using FROST-Ed25519
([RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html)). The coordinator that
serves your traffic never holds a key share. Compromising it — or any single
signer — does not produce a valid signature. This reduces the risk of signer
compromise; it does not eliminate it, and an attacker who simultaneously
controls a threshold of signers can still sign.

**A stolen token is not enough.** Access tokens are sender-constrained with DPoP
([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html)): every request carries
a fresh proof signed by a private key the client holds and never transmits.
Replay is rejected across replicas, not just within one process. Token
verification also fixes the key and algorithm at registration time in a closed
type, so `alg:none`, RS256↔HS256 confusion, and `kid`/`jku`/`x5u` injection have
no code path to reach.

No cryptographic primitive is hand-rolled here — every operation delegates to an
established library, and `unsafe_code = "forbid"` is set workspace-wide.

## Get it running

```bash
./scripts/init-secrets.sh        # creates this installation's ignored .env
docker compose up --wait --build   # postgres, 3 FROST signers, coordinator
curl -sf http://localhost:8080/health
```

Run these from the repository root. The stack refuses to start without the
generated `.env`; no development credential is shipped in the checkout.
For the SDK-backed login and verified ID token flow, follow
[QUICKSTART.md](QUICKSTART.md) with Node 22 or newer.

Then open `http://localhost:8080/v1/oidc/login`, register, and log in — that is
the real OPAQUE protocol end to end, not a mock. **[QUICKSTART.md](QUICKSTART.md)**
walks the whole path, including wiring up your first app.

**Do not stop at login.** BroAuth issues `token_type: "DPoP"`, not `Bearer`, so
every call to your own API needs a fresh proof signed by the key the token is
bound to — a change to every service that validates a token and every client
that sends one. Quickstart step 4 makes you do it, and
[examples/protected-api/](examples/protected-api/) ships a working verifier in
Node and Python to copy. Meet that cost at minute five, not at hour two.

**Your API must be registered to introspect.** A resource server learns which
key a token is bound to from `POST /v1/oidc/introspect`, which answers only
registered, authenticated protected resources (RFC 7662 §4), and only about
tokens issued for that resource. One command registers an API and prints its
secret: `node scripts/add-resource-server.mjs https://api.example.com`. Then
restart the coordinator and give the API the secret
(`BROAUTH_INTROSPECTION_SECRET`). The registry stores only SHA-256 hashes;
production uses the file `BROAUTH_RESOURCE_SERVERS_FILE` names
([docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).

The Compose stack ships local-dev-only secrets. Read
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and rotate them before real users reach it.

Historical RC1 publication is recorded by Release run `34917429974`. New
publication requires an explicit main dispatch and an authenticated complete
six-component digest set; follow [the release control-plane contract](docs/RELEASE_CONTROL_PLANE.md)
and DEPLOYMENT §3b before selecting images. A tag or one valid signature does not
prove a completed release. Every
long-running service restarts after a crash, and `docker-compose.pg-ha.yml` runs
Postgres as three synchronously replicated nodes (§3c).

## Measured

Every number below was measured on this project's own infrastructure and is
linked to the report that recorded it. The table states the commit each was
measured at and whether a committed command reproduces it. ~~two do not~~ ~~— since 2026-09-21 every row has one (DESIGN_DELTA #172).~~ Every row has one except the key-volume restore, whose timing was hand-stopwatched and never automated (added 2026-09-22).
Nothing here is projected or extrapolated.

| | Measured | Measured at | Reproduced by | Recorded in |
|---|---|---|---|---|
| Login, server-side cost | **~11 ms** (`login/start` 3.0–3.7 ms + `login/finish` 6.0–7.7 ms) | `c6d6704` (2026-09-04) | `crates/broauth-server/tests/frost_scale_load_gen.rs``::login_single_sequential_timing` (`--ignored`, live stack) | [PRODUCTION_CONTRACT](docs/PRODUCTION_CONTRACT.md), DESIGN_DELTA #143 |
| Sustained login rate | **9.84 logins/s at 0.00% errors**, coordinator under 5% CPU | `c6d6704` (2026-09-04) | `crates/broauth-server/tests/frost_scale_load_gen.rs``::login_capacity_ramp` (`--ignored`, live stack) | [PRODUCTION_CONTRACT](docs/PRODUCTION_CONTRACT.md), DESIGN_DELTA #143 |
| Token refresh (a full FROST ceremony per request) | **1,795 req/s, p99 28.8 ms, 0.00% errors — 64× a 100k-user deployment's refresh floor** | `223ba08` (2026-09-04) | `crates/broauth-server/tests/frost_scale_load_gen.rs``::level_c_ramp` / `level_c_ramp_high` / `level_c_bisect` (`--ignored`, `docker-compose.loadtest.yml`); which of the three produced 1,795 is not pinned in #140 | [FROST_SCALE_REPORT](docs/FROST_SCALE_REPORT.md), DESIGN_DELTA #140 |
| Rolling restart of both replicas, one at a time, with `GET /health` probed continuously through the LB | **1,101/1,101 `/health` probes returned 200, 0.00% unavailability** | `d1cbdca` (2026-09-04) | `crates/broauth-server/tests/lb_rolling_upgrade_tests.rs::rolling_restart_of_both_replicas_under_continuous_traffic` (`--ignored`, `docker-compose.lb.yml` two-replica stack), which prints `probe=/health via LB total=… healthy(200)=…`. **Scope:** the probe is a read-only `GET /health`, so this measures availability of the health path, not of logins or token issuance; POST availability during a restart is the separate `frost_scale_load_gen.rs::post_during_rolling_restart` (#144). *(Corrected 2026-09-21: this cell previously said "no committed reproduction" — that was wrong; the test was committed in `d1cbdca` and is at HEAD. The search that missed it looked only at DESIGN_DELTA #142 and the load generator.)* | [PRODUCTION_CONTRACT](docs/PRODUCTION_CONTRACT.md), DESIGN_DELTA #142 |
| Custom authorization policy, non-terminating guest | halted at **50.86 ms** against a 50 ms cap | `c00954a` (2026-09-05) | `crates/broauth-policy-host/tests/sandbox_tests.rs::infinite_loop_guest_is_terminated_within_the_timeout_and_denied` **prints** the elapsed time as an `[evidence]` line; it **asserts only** `elapsed < 20 × 50 ms`. 50.86 ms is one recorded observation and varies per run. | [POLICY_SANDBOX](docs/POLICY_SANDBOX.md) |
| Restore after destroying the database volume | **RTO 4.50 s, 4.40 s, 4.43 s** (three runs) **on a ~45 KB database, where Postgres start alone is ~3.9 s - not comparable to the 105 MB and 241 MB runs below**, which restored a real dataset. Breakdown: postgres up ~3.9 s + `pg_restore` ~0.2 s + stack healthy ~0.3 s; 0 restore errors, rows and JWKS byte-identical, all four `drill_verify` invariants pass. **Scope:** a fresh 20-table database of ~45 KB (2–4 users), so `pg_restore` is negligible here and grows with data. **History** (hand stopwatch, commands not recorded): RTO 20.29 s at `0d23715` (2026-09-07, 105 MB dump, 7,356 users, OPERABILITY_DRILLS); RTO 20.88 s at `465a77b` (2026-09-04, 241 MB dump, DESIGN_DELTA #145). | RC1 images (`db4d342`), 2026-09-21 | `crates/broauth-server/tests/operability_drills.rs::drill_restore_timed` (`--ignored`; a dedicated Compose project via `docker-compose.drill.yml`, which it times phase by phase with `Instant`) | DESIGN_DELTA #172 |
| Restore after destroying all four key volumes (signer shares + coordinator secrets) | **RTO 14.97 s**, reproduced twice; issuer `kid` unchanged, a token signed before the destruction still verifies. A key disaster, not a database one: restored from an operator backup of the volumes. | `465a77b` (2026-09-04) | **no committed reproduction of the timing** (hand stopwatch, commands not recorded); `operability_drills.rs::drill_seed` / `drill_verify` checked the state around it. Not re-measured at RC1. | DESIGN_DELTA #145 |
| Rollback to the previous image | **0.59 s back / 0.62 s forward; 0.63 / 0.56; 0.57 / 0.61** (three runs), from the recreate command to `/health` 200, `c97ed52` ↔ `db4d342` coordinator images, all four invariants pass on each binary, JWKS byte-identical. No migration differs between the two images, so this says nothing about rolling back across one. **History** (hand stopwatch, commands not recorded): 7.07 s back / 7.09 s forward at `0d23715` (2026-09-07, `bc7bfb3` ↔ `89d58ed`); 7.20 s / 7.15 s at `465a77b` (2026-09-04, DESIGN_DELTA #145). The ~12× gap is not explained: the old start/stop points were never recorded. | RC1 images (`db4d342`), 2026-09-21 | `crates/broauth-server/tests/operability_drills.rs::drill_rollback_timed` (`--ignored`, same project) | DESIGN_DELTA #172 |
| Test suite | ~~191 passed, 0 failed, 34 ignored~~ → **264 passed, 0 failed, 35 ignored** (`cargo test --workspace`) | `db4d342` (RC1) | CI run [`34915004022`](https://github.com/dodialfayed583-source/broauth/actions/runs/34915004022) *(old repository, private, not publicly reachable)* — job total 275/0/35 over 82 binaries, which includes the policy-sandbox guard's second run of its 11 tests (both `11 passed` lines are in the log) | — |

**The first five rows were not re-measured at the RC1 commit (`db4d342`);** the database-restore and rollback rows were re-measured against the RC1 images on 2026-09-21; the key-volume restore row was not. ~~None of the first seven rows was re-measured at the RC1 commit.~~
Each is the value recorded at the commit shown, on the build of that time; only
the test-suite row was taken at RC1.

Of the ~~35~~ **37** `#[ignore]`d tests (35 at RC1; the two timed recovery drills were added on 2026-09-21), **every one states what it needs** as
`#[ignore = "..."]` (the runner prints it: `test <name> ... ignored, <reason>`), and
`scripts/check-ignore-reasons.sh` fails on a bare one. By what they need:
~~30~~ **32 need a running Compose deployment** — 12 live-stack regression and
end-to-end tests (base stack, the nginx/TLS proxy overlay, the two-coordinator
HA overlay, or the two-replica LB overlay, as each reason names), 10 capacity
measurements in `frost_scale_load_gen.rs`, 4 key-rotation drill steps in
`key_rotation_live_docker.rs` (two before/after pairs with a manual rotation in
between), and ~~4~~ **6** operability drills in `operability_drills.rs` (two timed
recovery drills, `drill_restore_timed` and `drill_rollback_timed`, which act on
a dedicated Compose project named by `BROAUTH_DRILL_PROJECT`; two with
a precondition: `drill_verify_after_rotation`, after an issuer-key rotation;
`drill_seed_totp`, for the TOTP browser drill); **5 need real ports and OS
processes** rather than a Compose deployment — `byzantine_signer_tests` (2),
`mid_ceremony_failure_tests` (2) and `e2e_real_processes` (1), which CI's
`ignored-integration-tests` job runs with `--ignored` (all three executed and
passed at RC1: run `34915004022`, job `security-critical`). *(Corrected 2026-09-21,
twice. First: this paragraph said all of them need a running Compose deployment
and each names its environment; neither was true. Second, the same day: the
interim breakdown ~~20 name their environment; 8 live-stack drills name none; 5
need real ports; 2 are drills with a precondition~~ was accurate at the time,
but the 8 have since been given reasons, so it no longer describes the tree.)*

On a fresh clone, build the wasm32 guest policy once before running the suite —
`cd crates/policies/default-policy && cargo build --release --target
wasm32-unknown-unknown` — or four policy-sandbox tests fail, naming that exact
command.

## Integrating an app

`examples/rp-app/` is a runnable relying party built on the standard
`openid-client` library, verified end to end in real Chrome and Firefox. Its
README documents the four constraints a standard OIDC client must know about:
global `redirect_uri` uniqueness, mandatory DPoP with `token_type: dpop`,
EdDSA-only ID tokens, and the dev-issuer HTTP caveat.

For first-party apps, [`sdk/broauth-client`](sdk/broauth-client) wraps OPAQUE and
DPoP behind a plain `fetch`.

For **your own APIs**, [`examples/protected-api/`](examples/protected-api/) is a
runnable resource server plus a lift-and-copy DPoP verifier in Node and Python,
and the recipe for porting it. Rust services can depend on the `broauth-token`
crate directly. This is the half no standard library covers.

## What it does not do

Stated plainly, because you should know before you deploy it.

**It has not been independently audited.** Everything verified so far was
verified by this project on itself. [docs/AUDIT_SUMMARY.md](docs/AUDIT_SUMMARY.md)
lists what that covers — including a real admin-privilege-escalation bug found
and fixed — and what still needs outside eyes.

**Postgres and the signers are single-instance — in the default Compose stack
and in the Kubernetes base.** The coordinator tier scales horizontally behind a
load balancer with no session affinity, verified live (DESIGN_DELTA #142: 40/40
cross-replica DPoP replays rejected). Scope, stated precisely *(reconciled
2026-09-21 — this paragraph previously said only "single-instance", which
contradicted the drilled HA below)*:

- **Postgres.** An **optional** overlay, `docker-compose.pg-ha.yml`, runs three
  Patroni nodes with synchronous replication, and killing the primary under live
  writes has been drilled: writes resumed in 21.8 s (DESIGN_DELTA #156,
  `scripts/pg-ha-failover-drill.sh ha`), and in 20.8–22.7 s with 0 acknowledged
  writes lost across three runs on the released images (#163). It is **not**
  templated for Kubernetes. Without it, the database is a real availability
  ceiling.
- **Signers.** Each key share is held by exactly one process, with no replica of
  that share. But issuance does not depend on any single signer: the
  coordinator fails over to a spare when one is unreachable, so it tolerates
  losing `max_signers − min_signers` of them (#107).

**There is no point-in-time recovery and nothing schedules a backup.** Confirmed
against the running database: `archive_mode=off`, `wal_level=replica`, no
`archive_command`. Recovery restores whatever dump an operator last ran by hand,
so the recovery point objective is unbounded until you add a scheduler. The
restore path itself is drilled and works; the gap is when the backup was taken.

**It is not a strict OIDC-conformant provider.** ID tokens are `EdDSA`-signed by
default where Discovery 1.0 says RS256 *MUST* be offered (an optional RS256 mode
exists), and access tokens are `token_type: "DPoP"`, not `"Bearer"`. A relying
party that hard-requires either will not work out of the box.

**It is not fully RFC 9449-conformant.** The optional `ath` resource-server
binding and `dpop_jkt` authorization-code binding are not implemented —
deliberately scoped out, with PKCE mandatory on every client already covering the
interception risk `dpop_jkt` addresses.

**It is not post-quantum.** Ed25519 and FROST-Ed25519 are classical
elliptic-curve cryptography.

**It cannot protect a compromised client device**, defeat a real-time phishing
proxy that relays a live login, or stop an attacker who already controls a
threshold of signers.

**The server's login ceiling is unknown.** OPAQUE puts the password KDF on the
client by design, so the load generator saturates (~17 logins/s, Argon2-bound)
before the server does (DESIGN_DELTA #143). The 9.84/s above is a sustained measurement, not a limit.

## Architecture

Start with [docs/AUDIT_SUMMARY.md](docs/AUDIT_SUMMARY.md), then
[docs/SYSTEM_ARCHITECTURE.md](docs/SYSTEM_ARCHITECTURE.md) for the component
diagram and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for attack-by-attack
coverage. [docs/DESIGN_DELTA.md](docs/DESIGN_DELTA.md) records every deviation
from the original design in order, with reasoning — the closest thing here to a
design history.

## Reporting a security vulnerability

Please report privately via **GitHub Security Advisories** on this repository
(Security tab → Report a vulnerability) rather than opening a public issue.
[docs/AUDIT_COMMISSION.md](docs/AUDIT_COMMISSION.md) has the current state of
external review.

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or
the [MIT license](LICENSE-MIT), at your option. This matches
`license = "MIT OR Apache-2.0"` in the workspace `Cargo.toml`, which every
publishable crate inherits.

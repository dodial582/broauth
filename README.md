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
docker compose up --wait --build   # postgres, 3 FROST signers, coordinator
curl -sf http://localhost:8080/health
```

Then open `http://localhost:8080/v1/oidc/login`, register, and log in — that is
the real OPAQUE protocol end to end, not a mock. **[QUICKSTART.md](QUICKSTART.md)**
walks the whole path, including wiring up your first app.

**Do not stop at login.** BroAuth issues `token_type: "DPoP"`, not `Bearer`, so
every call to your own API needs a fresh proof signed by the key the token is
bound to — a change to every service that validates a token and every client
that sends one. Quickstart step 4 makes you do it, and
[examples/protected-api/](examples/protected-api/) ships a working verifier in
Node and Python to copy. Meet that cost at minute five, not at hour two.

The Compose stack ships local-dev-only secrets. Read
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and rotate them before real users reach it.

To run the images CI published instead of building them, verify their Sigstore
signature and use `docker-compose.release.yml` (DEPLOYMENT §3b). Every
long-running service restarts after a crash, and `docker-compose.pg-ha.yml` runs
Postgres as three synchronously replicated nodes (§3c).

## Measured

Every number below was produced by a drill or benchmark in this repository and
is linked to the report that recorded it. Nothing here is projected or
extrapolated.

| | Measured | Recorded in |
|---|---|---|
| Login, server-side cost | **~11 ms** (`login/start` 3.0–3.7 ms + `login/finish` 6.0–7.7 ms) | [PRODUCTION_CONTRACT](docs/PRODUCTION_CONTRACT.md) |
| Sustained login rate | **9.84 logins/s at 0.00% errors**, coordinator under 5% CPU | [PRODUCTION_CONTRACT](docs/PRODUCTION_CONTRACT.md) |
| Token refresh (a full FROST ceremony per request) | **1,795 req/s, p99 28.8 ms, 0.00% errors — 64× a 100k-user deployment's refresh floor** | [FROST_SCALE_REPORT](docs/FROST_SCALE_REPORT.md) |
| Rolling restart of both replicas under continuous traffic | **1,101/1,101 healthy, 0.00% unavailability** | [PRODUCTION_CONTRACT](docs/PRODUCTION_CONTRACT.md) |
| Custom authorization policy, non-terminating guest | halted at **50.86 ms** against a 50 ms cap | [POLICY_SANDBOX](docs/POLICY_SANDBOX.md) |
| Restore after destroying the database volume | **RTO 20.29 s**, 0 restore errors, JWKS byte-identical, real password login works | [OPERABILITY_DRILLS](docs/OPERABILITY_DRILLS.md) |
| Rollback to the previous image | **7.07 s** to healthy, real login 200 | [OPERABILITY_DRILLS](docs/OPERABILITY_DRILLS.md) |
| Test suite | ~~191 passed, 0 failed, 34 ignored~~ → **264 passed, 0 failed, 35 ignored** (`cargo test --workspace`, RC1 commit `db4d342`) | CI run [`34915004022`](https://github.com/dodialfayed583-source/broauth/actions/runs/34915004022) — job total 275/0/35 over 82 binaries, which includes the policy-sandbox guard's second run of its 11 tests (both `11 passed` result lines are in the log) |

The ~~34~~ 35 ignored tests are live-stack drills that need a running Compose
deployment; each names the environment it requires and is run explicitly rather
than skipped silently.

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

**Postgres and the signers are single-instance.** The coordinator tier scales
horizontally behind a load balancer with no session affinity, verified live (DESIGN_DELTA #142: 40/40 cross-replica DPoP replays rejected). The
database and signer processes do not. That is a real availability ceiling, not a
scaling one.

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

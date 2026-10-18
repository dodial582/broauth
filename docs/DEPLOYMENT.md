# Deployment

What an operator must do to take this system from "tests pass locally" to
"real users can register and log in." This document assumes
`docs/OPERATIONS.md` (signer topology, age identities) has been read first —
it is not repeated here except where this document adds something
`OPERATIONS.md` doesn't already cover. Every claim below is sourced from
this codebase's actual code or CI configuration, not assumed; where
something genuinely isn't known or doesn't exist yet, that is stated
directly, per this project's own standing convention.

## 1. Minimum requirements

| Requirement | Value | Source |
|---|---|---|
| PostgreSQL | 18 (verified; this project's own dev/CI database) | `IMPL_STATUS.md`: "a real, project-local PostgreSQL 18 instance." Nothing in the migrations or `sqlx` query code uses a version-18-specific feature — older versions likely work — but only 18 has actually been run against this schema. Don't assume an older version without testing it yourself first. |
| Rust (to build from source) | **1.94.0 or newer** | Not the edition-2024 language minimum - the real binding constraint is `sqlx 0.9.0`'s own requirement, hit and quoted verbatim in `docs/DESIGN_DELTA.md` item 55: `sqlx@0.9.0 requires rustc 1.94.0`. This session's toolchain (1.98.0) is what every test/lint/fuzz pass in this document's history was actually verified against. |
| `broauth-signer` process count (`max_signers`) | **3 at minimum** | Reasoning below - not a value the code enforces as a floor. |
| FROST threshold (`min_signers`) | **2 at minimum, out of at least 3** | Reasoning below. |

**Why `min_signers` ≥ 2, not 1:** this system's entire threshold-signing guarantee is "no single compromise can forge a credential — forging requires ≥`min_signers` signers to cooperate" (`docs/AUDIT_SUMMARY.md`). At `min_signers = 1`, that guarantee is vacuous: one compromised signer's single share *is* sufficient to sign. `min_signers = 2` is the smallest value at which "compromising one signer" and "compromising enough signers to forge" are actually different events.

**Why `max_signers` ≥ 3, not 2 (i.e., don't run an exact 2-of-2):** `frost_sign_ceremony` (`crates/broauth-server/src/credential.rs`) tries every configured signer in list order and uses the first `min_signers` that actually answer round1 - a genuinely unreachable signer is skipped in favor of the next configured one (release blocker B3 closed the previous fixed-prefix limitation this section used to describe). A 2-of-2 topology still has **zero spare capacity by construction**, failover or not: with only two signers configured at all, either one going down still leaves fewer than `min_signers` reachable, and the ceremony fails - there is no third signer to fail over *to*. A 3-of-2 topology (or larger) is what actually benefits from this failover - one signer can go down entirely and issuance keeps working automatically, no manual restart required (contrast with §5's still-real, narrower remaining gap: a signer that goes down *between* round1 and round2 of the same ceremony, after already being selected, is not failed over mid-ceremony).

## 2. Required environment variables

No variable in this table has a default that is safe to leave unexamined in production. Where a default exists, it is a **development convenience**, not a production recommendation - each row says explicitly whether you must override it.

### `broauth-server` (coordinator)

| Variable | Required? | Default | Production guidance |
|---|---|---|---|
| `DATABASE_URL` | **Required** - no default (`main.rs:30`, refuses to start) | — | A `postgres://` URL. Use a role scoped to this application's own schema, not a superuser (see §7 checklist). |
| `SECRETS_DIR` | Optional | `secrets` (relative to CWD) | Override to an absolute path outside the application's working/deploy directory in production - a relative default is a footgun the moment the process is started from a different working directory (e.g. by systemd vs. a shell). |
| `BIND_ADDR` | Optional | `127.0.0.1:8080` | **Must override** - the loopback default means nothing outside the host can reach it. Bind to the real interface your reverse proxy/load balancer connects to. A dual-stack `[::]:8080` bind is supported: IPv4 clients, which arrive as `::ffff:a.b.c.d`, are bucketed and trust-matched as their IPv4 address (DESIGN_DELTA #187). |
| `ISSUER_URL` | **Required** (startup fails without it, since 2026-09-13) | none | **Use the real, public HTTPS URL.** Must be an absolute `http`/`https` URL with no query or fragment; it is also the `aud` of every first-party access token. This becomes the OIDC `issuer` value in `/.well-known/openid-configuration` and (transitively) every ID token's `iss` claim. Shipping the `localhost` default to production silently breaks every relying party that validates `iss`, and serving OIDC over plain HTTP is a real credential/token-interception risk independent of anything else in this document. |
| `DPOP_VALIDITY_SECONDS` | Optional | `60` | The window a DPoP proof is considered fresh, and (since `docs/DESIGN_DELTA.md` item 92) the same value the `dpop_jti_replay` prune job uses for retention - the two cannot drift apart because there is only one field. 60s matches this project's own tested default; only change it with a specific reason. |
| `DPOP_PRUNE_INTERVAL_SECONDS` | Optional | `300` | How often the replay-table prune sweep runs. Purely operational; no correctness coupling to anything else. |
| `BROAUTH_AGE_IDENTITY` or `BROAUTH_AGE_IDENTITY_FILE` | **Required, exactly one** - no default, no fallback (`age_identity.rs`, refuses to start with neither) | — | See `docs/OPERATIONS.md` §2 in full before touching this. **Distinct from every signer's own identity - never reuse one across processes.** |
| `BROAUTH_RESOURCE_SERVERS_FILE` | Optional path; **the registry itself is required for introspection** | `$SECRETS_DIR/resource-servers.json` | The protected resources allowed to call `POST /v1/oidc/introspect` (RFC 7662 §4; `resource_servers.rs`). A JSON list of `{"resource": "<API identifier>", "secret_sha256": "<64 hex>"}`; generate each secret as 32+ random bytes and store only its SHA-256 here. **No file = every introspection call is refused (401)**, so every resource server fails; a malformed file stops startup. An authenticated API is told only about tokens issued for it. *(Added 2026-09-22, DESIGN_DELTA #175.)* |
| `TRUSTED_PROXY_IPS` | Optional | empty (never read `X-Forwarded-For`) | **Set it when, and only when, a reverse proxy or load balancer sits in front.** Comma-separated addresses or CIDR networks of those proxies - the narrowest range that holds only proxies: anything inside it that can reach the coordinator directly can choose its own rate-limit bucket. Startup is **refused** on a malformed or empty entry, a `/0`, or a network with host bits set (`10.0.0.1/8`: write `10.0.0.0/8` or `10.0.0.1`). `::ffff:` IPv4-mapped forms are accepted as their IPv4 address. Left empty behind a proxy, every client shares the proxy's single per-IP bucket. See `docs/OPERATIONS.md` "Deploying behind a reverse proxy". *(CIDR and refusal rules: DESIGN_DELTA #187.)* |
| `TRUSTED_PROXY_HOPS` | **Required whenever `TRUSTED_PROXY_IPS` is set**; refused when it is not | — | How many proxies in front of the coordinator each append the address they observed: `1` for one proxy (nginx, an ALB, Cloudflare to origin), `2` for a load balancer in front of nginx/ingress. The client is that many entries from the right of `X-Forwarded-For`. Startup is refused if it is missing while proxies are trusted, set while none are, or not an integer from 1 to 8. The coordinator logs the resolved networks, hop count and bind address once at startup (`trusted proxy configuration`). **Upgrade note for two-proxy deployments:** an intermediate build defaulted this to 1, which keys every client on the inner proxy; set the real count. ALB `ip:port` / `[ipv6]:port` entries (`routing.http.xff_client_port.enabled`) are accepted and the port discarded. |
| `RUST_LOG` | Optional | `info` | Standard `tracing` filter syntax (e.g. `broauth_server=debug`). Not security-sensitive, but be aware verbose levels may log request metadata. |

### `broauth-signer` (each instance - `main.rs`)

| Variable | Required? | Default | Production guidance |
|---|---|---|---|
| `SIGNER_IDENTIFIER` | **Required** - no default | — | A small positive integer, unique per signer, matching the identifier used in `dkg-setup`'s ceremony and the coordinator's `secrets/signers.json`. |
| `SIGNER_MAX_SIGNERS` | **Required** - no default | — | Must be identical across every signer in the topology and match what `dkg-setup` was run with. |
| `SIGNER_MIN_SIGNERS` | **Required** - no default | — | Same as above. |
| `SIGNER_BEARER_TOKEN` | **Required** - no default | — | The secret the coordinator authenticates to *this* signer with. **Generate a real random value per signer; never a shared or predictable one** - see §7. |
| `SIGNER_SECRETS_DIR` | **Required** - no default | — | A directory this process, and only this process, owns. Holds `key-package.age` after DKG. |
| `SIGNER_BIND_ADDR` | Optional | `127.0.0.1:9100` | **Must override for any real (multi-machine) deployment** - the loopback default is only reachable from the coordinator if both processes happen to share a host. |
| `SIGNER_MAX_CONNECTIONS` | Optional | `1024` | Ceiling on simultaneous connections. Past it a connection is answered at once with `503` and `Retry-After`, which the coordinator treats as "this signer is unavailable, use a spare". Headers must arrive within 10 s, bodies within 10 s, and idle keep-alive connections close after 10 s - the same limits as the coordinator (`crates/broauth-serve`). The coordinator is a signer's only legitimate client, so the default is far above real use. |
| `BROAUTH_AGE_IDENTITY` or `BROAUTH_AGE_IDENTITY_FILE` | **Required, exactly one** - no default, no fallback | — | This signer's own distinct identity - see `docs/OPERATIONS.md`. |

### `dkg-setup` and `admin-setup` (one-shot operator binaries)

| Variable | Required? | Default | Production guidance |
|---|---|---|---|
| `SECRETS_DIR` | Optional | `secrets` | Must match the coordinator's own `SECRETS_DIR` - both binaries read/write the same `secrets/signers.json`/`issuer-frost.json`/admin-credential files the coordinator later loads. |
| `BROAUTH_AGE_IDENTITY`/`_FILE` | `admin-setup` only, required (calls `config::load`, same as the coordinator) | — | `dkg-setup` itself needs neither - it only talks HTTP to already-running signers and writes `issuer-frost.json`, which is public data. |

## 3. Startup sequence

Order is load-bearing - the coordinator's own `config::load` has **no generation fallback** and refuses to start without files only the steps below can produce.

1. **Provision one distinct age identity per process** (every signer, plus the coordinator) via `age-keygen`, before anything else starts. See `docs/OPERATIONS.md` §2.
2. **Start every `broauth-signer` process first**, `max_signers` of them, each with its own identity/bearer token/secrets dir. On first boot each has no `key-package.age` yet and logs "no key package yet, awaiting DKG" - this is expected, not an error.
3. **Write `secrets/signers.json`** (coordinator-side) listing every signer's `identifier`/`base_url`/`bearer_token`, plus `min_signers`. Exact shape in `docs/OPERATIONS.md` §1.
4. **Run `dkg-setup` exactly once**, pointed at that `secrets/` directory. It drives the real 3-round DKG ceremony against the now-running signers and writes `secrets/issuer-frost.json` - the group public key, safe to treat as public data.
5. **If `dkg-setup` is run a second time**: it refuses outright. `docs/OPERATIONS.md` §1 names this explicitly - it exists specifically so a re-run can't silently orphan every credential already issued under the current group key. If you genuinely need a new key (rotation, disaster recovery), that is a deliberate act - understand every previously-issued credential becomes unverifiable against the new key. **Moving `issuer-frost.json` aside alone is not enough to actually complete a rotation** - live-reproduced 2026-08-31: each signer also refuses to re-run DKG once it has ever completed it, and reloads that refusal state from its own persisted `key-package.age` on every restart. `docs/OPERATIONS.md`'s "Rotating the FROST issuer key" section has the complete, live-verified procedure (including clearing each signer's own state and setting `ISSUER_KEY_VERSION`) - follow that, not this summary line alone.
6. **Start `broauth-server`.** `main.rs` runs `sqlx::migrate!("./migrations")` against `DATABASE_URL` automatically on every boot - migrations are not a separate manual step, but they do mean the DB role in `DATABASE_URL` needs schema-migration privileges (see §7), not just read/write on existing tables.
7. **Run `admin-setup` once** to mint the first admin credential - it needs the same `SECRETS_DIR`/age identity/`issuer-frost.json` the now-running coordinator uses, because minting an admin credential means running a real signing ceremony against the real signers, identical to any other credential issuance. See §7 for what to do with its output immediately.

## 3a. Docker Compose deployment (the `docker-compose.yml` quickstart)

**A real, previously-missing section** - `docker-compose.yml`'s own top comment has pointed here ("see docs/DEPLOYMENT.md's new 'Docker Compose Deployment' section") since it was written; this document never actually had it until now. Found and fixed during release-prep review, not assumed to already exist.

`docker compose up --wait --build` on a clean checkout performs exactly the seven-step sequence in §3 above, automated: `postgres` → `signer1`/`signer2`/`signer3` (healthy) → `dkg-setup` (runs the real 3-round ceremony once, writes `issuer-frost.json`, exits 0) → `broauth-server` (runs migrations on boot, then serves). No manual `age-keygen` or `secrets/signers.json` authoring is needed for this path - the compose file does both for you.

**`docker-compose.yml` contains no secret values at all.** Since `docs/DESIGN_DELTA.md` #185, the three signer bearer tokens, the four `age` identities (one per signer plus the coordinator) and the Postgres password are read from the environment as `${VAR:?...}`. `scripts/init-secrets.sh` generates this installation's own into `.env` (mode 600, gitignored) and `docker compose` reads it automatically; a stack with no `.env` refuses to start and names the script. §7's pre-launch checklist items 1 and 2 still apply to a real deployment:

- **Item 1 (distinct age identities):** satisfied structurally - each signer and the coordinator gets its own `BROAUTH_AGE_IDENTITY`, never a shared one - and the values are no longer public: `init-secrets.sh` generates a fresh one per process per installation. A production deployment injects its own through a secrets manager rather than using a developer's `.env`.
- **Item 2 (bearer tokens rotated):** each `SIGNER_BEARER_TOKEN` is generated per installation (`openssl rand -hex 32`), so there is no doc-example value left to carry forward. The values this repository used to ship are in git history and must never be used.

**What this quickstart does not do**: it is not §7's pre-launch checklist satisfied - `ISSUER_URL` is still `http://localhost:8080` (fails item 5), `BIND_ADDR` equivalents are not overridden for external reachability (item 6), and no admin credential has been minted or moved off `SECRETS_DIR` (item 8). Treat `docker compose up` as the fastest path to a real, working, register→login→verify cycle for development and evaluation - not as a shortcut past any item in §7.

## 3b. Deploying the published, signed images

Publication now requires an explicit main `workflow_dispatch` with an exact
source SHA; a normal CI success or Git tag push does not publish. The
[`release control-plane contract`](RELEASE_CONTROL_PLANE.md) defines source/CI
admission, all-six component verification, immutable digest promotion and the
signed completion marker. This new path has not run remotely on this unpushed
patch.

The edge channel deliberately creates immutable `sha-<commit>` tags and leaves
legacy `edge` aliases unchanged. The version channel requires an existing
`v<semver>` Git tag and promotes a previously authenticated completed edge set
by digest, without rebuilding or moving that Git tag.

A registry tag alone does not establish a complete release. Obtain the signed
completion set and verify its exact repository/workflow/issuer/source policy
before selecting its immutable image digests. `scripts/release_verify.py
find-complete` performs this check for completed edge sets and refuses expired
or unauthenticated evidence. Use the digest Compose override generated by the
verifier for those authenticated sets. The older `docker-compose.release.yml`
tag overlay remains a convenience selector; it does not verify a completed set
and should not be used as release-completeness proof.

## 3c. Availability: restarts and Postgres HA

Every long-running service (`postgres`, the signers, `broauth-server`) has
`restart: unless-stopped`, enforced in CI by `scripts/check-compose-restart.sh`.
A crashed or OOM-killed process is restarted without an operator.
`scripts/self-healing-drill.sh` crashes each one and measures recovery
(`docs/DESIGN_DELTA.md`). Docker does **not** restart a container stopped with
`docker stop` or `docker kill`, and it does not restart a container for merely
being unhealthy.

For database node loss, run Postgres as three Patroni nodes with synchronous
replication: `docker-compose.pg-ha.yml` (header comment for the command,
`docs/DESIGN_DELTA.md` #156 for the measured failover). Neither replaces
backups (§6): losing every volume loses every node.

## 3d. TLS: the reverse-proxy deployment (`docker-compose.proxy.yml`)

This is the shape a user's browser actually meets: nginx terminates TLS on
`https://localhost:8443` and is the coordinator's only intended front door.
`ISSUER_URL` is `https://localhost:8443`, so discovery, `iss`, cookies
(`Secure`) and DPoP `htu` all describe the TLS origin, not plain HTTP.

```bash
./scripts/init-secrets.sh
docker compose -f docker-compose.yml -f docker-compose.proxy.yml up --wait --build
curl -sf --cacert docker/nginx/certs/cert.pem https://localhost:8443/health && echo OK
```

**The certificate.** nginx needs `docker/nginx/certs/cert.pem` and
`docker/nginx/certs/key.pem`. Neither is committed. `scripts/init-secrets.sh`
creates them when they are missing: a **self-signed** certificate for
`localhost` and `127.0.0.1`, valid 90 days. Re-running the script renews it
when it is within 7 days of expiry. **That certificate is for local use
only**: browsers show a warning for it, and it proves nothing about your
deployment's identity.

**A real deployment supplies its own certificate.** Put your CA-issued
certificate (full chain) at `docker/nginx/certs/cert.pem` and its key at
`docker/nginx/certs/key.pem`, mode 600. `init-secrets.sh` never overwrites a
certificate it did not create; it only warns when one is about to expire.
Set `ISSUER_URL` to your real `https://` origin, and change
`docker/nginx/nginx.conf`'s `server_name` and redirect to match (see
`docs/OPERATIONS.md` §3).

**Clients and the self-signed certificate.** To make a local client trust it
instead of disabling verification, point the client at the file. For the
quickstart:

```bash
BROAUTH_ISSUER=https://localhost:8443 NODE_EXTRA_CA_CERTS=docker/nginx/certs/cert.pem \
  node examples/quickstart.mjs
```

**Network addresses.** nginx and `broauth-server` have pinned addresses
(nginx so `TRUSTED_PROXY_IPS` can name it; `broauth-server` so nginx's cached
upstream address stays correct across restarts). The defaults are subnet
`10.218.18.0/24`, nginx `10.218.18.100`, `broauth-server` `10.218.18.101`.
If `up` fails with `Pool overlaps with other one on this address space`,
another Docker network on your host already uses that range. Pick a free one
and add all three to `.env` (the two addresses must be inside the subnet):

```bash
BROAUTH_PROXY_SUBNET=10.219.18.0/24
BROAUTH_PROXY_NGINX_IP=10.219.18.100
BROAUTH_PROXY_SERVER_IP=10.219.18.101
```

`docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}}{{end}}'`
lists the ranges already taken. Ports `8443`, `8081` and `8080` must also be
free.

**Upgrading a stack that used the old hardcoded `172.18.0.0/16`.** Compose
will refuse to reuse the existing network with different settings. Either
keep the old addresses (`BROAUTH_PROXY_SUBNET=172.18.0.0/16`,
`BROAUTH_PROXY_NGINX_IP=172.18.0.100`, `BROAUTH_PROXY_SERVER_IP=172.18.0.101`
in `.env`), or run `docker compose -f docker-compose.yml -f docker-compose.proxy.yml down`
(**never `down -v`**: the volumes hold the DKG key shares) and `up` again.

## 4. Health verification

**Closed** (release blocker B2 - this section previously stated no health endpoint existed; it now does, wired into `routes::router`/`routes::router_without_rate_limits` directly, see `docs/RUNBOOK.md` for full detail): `GET /health` on `broauth-server` returns `200 {"status":"healthy"}` only when Postgres answers `SELECT 1`, enough signers are configured to ever reach `min_signers` again, and every configured signer answers a plain `GET` within 2 seconds - otherwise `503 {"status":"unhealthy","reason":"..."}` naming exactly which component(s) failed. `docs/RUNBOOK.md` documents every possible `reason` string and the operator action for each; that document, not this section, is the source of truth for `/health` going forward.

`broauth-signer` still has no unauthenticated ping endpoint of its own - every one of its routes requires `auth::BearerAuth` (`docs/AUDIT_NOTES.md`'s own table: "Every route requires this extractor"). A plain TCP connect/port check remains the only signer-level liveness signal available without a bearer token; `broauth-server`'s own `/health` above already performs exactly that check against every configured signer on the coordinator's behalf, so a monitoring setup pointed at the coordinator's `/health` does not need a separate per-signer check for basic reachability.

**A `200` from `/health` still does not prove a signing ceremony would actually succeed right now** - it pings each signer's base URL with a plain `GET`, deliberately never starting a real ceremony (which would mint and then abandon real single-use FROST nonces). The only full proof remains a real register → login → verify cycle succeeding end-to-end (§7 item 7) - this is unchanged by B2 and remains this project's own standard for "does the system actually work," per every phase in `docs/IMPL_STATUS.md` that claims "verified live," not just "compiles."

## 5. When a signer goes unreachable

**During normal operation (no signing in progress):** **closed, automatic failover** (release blocker B3, `docs/DESIGN_DELTA.md`): `frost_sign_ceremony` tries every configured signer in `secrets/signers.json`'s array order and uses the first `min_signers` that actually answer round1. If one signer is down, the next configured spare is used automatically - no manual `signers.json` edit or coordinator restart required, as long as at least `min_signers` of the configured signers are reachable. Proven for real, with genuinely separate signer processes, by `crates/broauth-server/tests/failure_tests.rs`'s Test C. If *fewer* than `min_signers` signers are reachable at all, issuance still fails - there is no protection below that floor, automatic or otherwise.

**During an in-progress signing ceremony (a signer that answers round1 but goes down before round2 of the *same* ceremony):** *closed when a spare signer exists (corrected 2026-10-09).*
- A substitute still cannot be swapped into the *same* ceremony: it never saw round1 and has no matching commitment or nonce.
- `frost_sign_ceremony` therefore abandons that ceremony and runs a **new** one, excluding the failed signer. That means a new ceremony id and fresh round1 nonces from every participant; nothing from the abandoned attempt is reused (`crates/broauth-server/src/credential.rs:239-265`, log event `signer_round2_failover`).
- Test: `signing_ceremony_retries_with_a_spare_signer_when_a_participant_fails_round2` (`tests/failure_tests.rs:802`).
- Only transport and HTTP-status failures are retried. A malformed reply or an invalid share is treated as Byzantine and still fails the request outright (`credential.rs:249-253`).
- Otherwise the caller sees an error only when excluding failed signers leaves fewer than `min_signers` reachable. No partial or corrupted state is left behind in any case.

**Recommended operational practice, given both of the above**: monitor every configured signer's reachability continuously, not just after an issuance failure - automatic failover means single-signer outages are now self-healing for new signing attempts, but running for any length of time with only `min_signers` (not more) reachable leaves zero further margin.

## 6. Backup and recovery for age-encrypted shards

Read in full before assuming anything here is recoverable. This section states the honest limits directly, per this document's own instruction not to soften it - and matches `docs/OPERATIONS.md` §2's own "What happens on key loss" section, which already says the same thing; this is not a weaker or stronger claim than that document makes, just repeated here in the deployment-checklist context where it matters most.

**What "backup" actually means here**: back up the **age identity** (the private key that decrypts a shard), not just the encrypted shard file itself. The encrypted file (`key-package.age`, `opaque-server-config.age`) is inert ciphertext without its identity - backing up only the ciphertext backs up nothing useful on its own, and backing up only the identity without the ciphertext is equally useless. Both must be backed up, together, through your actual secrets-manager mechanism (the same one that provisions the identity in the first place) - there is no automated backup tooling in this codebase.

**What is permanently, genuinely unrecoverable if a shard's identity is lost, with no backup - stated plainly, not softened:**

- **One signer's `key-package.age`, identity lost**: that signer's FROST share is gone forever. This is real encryption, not obfuscation - there is no master key, no recovery path, no vendor backdoor. If enough *other* signers remain to meet `min_signers`, the group can still sign without that share ever being recovered - but the lost signer itself cannot be resurrected with its original identity. The only path forward is provisioning a **brand new** signer identity and running a **new DKG ceremony**, which produces a **new group public key** - and every credential and ID token issued under the old key becomes permanently unverifiable. This is not a partial-data-loss event; treat it as a full re-keying event for the entire deployment.
- **Coordinator's `opaque-server-config.age`, identity lost**: the OPAQUE server's long-term OPRF/AKE setup is gone. It is not reproducible from anything else on disk or in the database - regenerating one is not "restoring" the old one, it's a different `ServerConfig` that cannot validate any existing user's stored OPAQUE record. Every existing user's password-based login breaks simultaneously, with no partial-recovery option; this must be treated as a full credential-reset event for the entire user base, not a per-user incident.
- **If you lose enough signers simultaneously to drop below `min_signers` before a new DKG ceremony can be run**: the group cannot sign anything at all - no new registrations, no new logins, no new ID tokens - until either a lost signer's identity is restored from a real backup, or a new ceremony re-establishes a working topology (which, per the previous bullet, invalidates every existing credential). This is the concrete, worst-case consequence of skipping backups for signer identities specifically - weigh it against the operational cost of maintaining them.

**What is explicitly *not* protected by any of this, and needs its own separate handling**: `admin-setup`'s own output (§7) writes the admin's Ed25519 private key seed to a **plaintext** file (`admin-private-key-{admin_id}`) in `SECRETS_DIR` - not age-encrypted, unlike everything else this section covers. That file must be moved to real secure storage and deleted from `SECRETS_DIR` immediately after generation; this document's own checklist item in §7 exists specifically because this is easy to overlook. Since 2026-09-13 `admin-setup` creates that file, and the credential files beside it, owner-only (`0600`) and crash-durably (temporary file, `fsync`, `rename`, directory `fsync` - `crates/broauth-durable-file`); that narrows who can read it on the host, but it is still plaintext and the move-and-delete step still applies.

## 7. Pre-launch checklist

Every item is binary - either it is true right now, on the system about to accept real users, or it is not. "We'll do it later" is a fail for any item marked required.

| # | Item | Pass condition |
|---|---|---|
| 1 | **Distinct age identities provisioned** | Every `broauth-signer` process and the coordinator each have their own `age-keygen`-generated identity. No two processes share one. Verified by checking each process's actual `BROAUTH_AGE_IDENTITY`/`_FILE` value, not by assuming the deployment scripts got it right. |
| 2 | **Bearer tokens rotated from any default/placeholder** | Every `SIGNER_BEARER_TOKEN` is a real, independently-generated random value - not a value copied from a doc example, a previous non-production environment, or shared across signers. |
| 3 | **Postgres access restricted** | The role in `DATABASE_URL` has exactly the privileges it needs (schema-migration + CRUD on this application's own tables) - not a shared superuser role, not a role with access to other applications' schemas on the same instance. Network access to Postgres itself is restricted to the coordinator (no public internet exposure). |
| 4 | **DKG ceremony completed and verified** | `secrets/issuer-frost.json` exists and was produced by a real `dkg-setup` run against all currently-running signers (not copied from another environment). Verified by confirming `GET /.well-known/jwks.json` on the running coordinator returns the expected group public key, not just that the file exists on disk. |
| 5 | **`ISSUER_URL` set to the real, HTTPS, public URL** | Not `http://localhost:8080`. Confirmed by checking `GET /.well-known/openid-configuration`'s `issuer` field on the actually-running production instance. |
| 6 | **`BIND_ADDR`/`SIGNER_BIND_ADDR` overridden from loopback defaults** | Each process is reachable from where it actually needs to be reached from (the reverse proxy for the coordinator; the coordinator for each signer) - not still bound to `127.0.0.1`. |
| 7 | **At least one full register → login → verify cycle confirmed working, on the actual production deployment** | Not "it worked in dev" - a real account created against the production coordinator, a real login against it, and (if using the OIDC flow) a real token issued and its signature independently verified against the published JWKS. This is also the closest thing this system has to an end-to-end health check (§4) - treat a successful run of this as the actual go/no-go signal, not `cargo test` passing. |
| 8 | **First admin credential minted and its private key moved off `SECRETS_DIR`** | `admin-setup` has been run once; its plaintext `admin-private-key-{admin_id}` file (§6 - not age-encrypted, unlike everything else) has been moved to real secure storage and the copy in `SECRETS_DIR` deleted. Confirmed by checking the file no longer exists at its original path. |
| 9 | **Signer topology meets §1's minimums** | At least 3 signers running (`max_signers ≥ 3`), `min_signers ≥ 2`. Per §5, `frost_sign_ceremony` now fails over to any reachable configured signer automatically, so exact ordering in `secrets/signers.json` matters far less than it used to - what still matters is that at least `min_signers` signers are reachable at any given moment, with real spare capacity above that floor. |
| 10 | **Age identity backup exists and has been test-restored at least once** | Per §6, losing a signer or coordinator identity without a backup is permanent, non-partial data loss. "We have a backup" is not verified until a restore has actually been attempted and confirmed to produce a working identity - an untested backup is not a backup. |
| 11 | **Monitoring/orchestration points at the real `/health` endpoint** | `GET /health` on the coordinator exists and is wired (§4, `docs/RUNBOOK.md`) - confirm your load balancer/orchestrator health check actually targets it, and that alerting is wired to `/metrics` per `docs/RUNBOOK.md`'s per-metric table, rather than assuming crash-only liveness is sufficient. |

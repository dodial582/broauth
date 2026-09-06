# Operability Drills — Executed, Not Documented

Every number here comes from a drill actually run against the live stack on
the date below. Nothing in this file is a description of a procedure that
*should* work. Where a drill could not be run in this environment, it is
marked **UNKNOWN — needs environment** with the exact environment required,
and is not simulated.

**Artifact under test**

| | |
|---|---|
| Git SHA | `870eecc` (product `src/` identical to the frozen `c6d6704` build) |
| Image | `sha256:a42c2cff8892b111f52dde1f4a7e5d6393a963080f8bcbd529b61e11b899e9db` |
| Topology | single coordinator + Postgres + 3 FROST signers, shipped config |
| Issuer key at start/end | `kid=2` (restored after the rotation drill) |
| Date | 2026-09-04 |

**How each drill is proved.** `crates/broauth-server/tests/operability_drills.rs`
seeds a real account through the real flows (OPAQUE registration, OPAQUE
login, dynamic client registration, authorize + PKCE, `authorization_code`
exchange) *before* the destruction, then afterwards independently checks
four things that fail loudly and separately:

1. a **fresh OPAQUE login** with the original password — the credential
   envelope survived, and this cannot be faked by a restored session row;
2. the **pre-existing session** still authenticates on `/v1/me` with its
   original DPoP key;
3. the **pre-existing refresh token** still redeems — which requires the
   signers and issuer key, not merely the database;
4. the issuer `kid` is unchanged **and** a token signed before the
   destruction still verifies, by real Ed25519 signature verification
   against the live JWKS rather than a `kid` string comparison.

Point 4 is what separates "the database came back" from "the same issuer
identity came back". A deployment that mints valid new tokens but cannot
verify old ones has silently invalidated every token already in the field.

---

## Re-run 2026-09-07 — current artifact — **PASS**

The drills below were measured on 2026-09-04 against `870eecc`. Historical
evidence is not current-artifact evidence, so drills 1 and 3 were executed
again, from scratch, against the artifact built from `89d58ed`
(`broauth-broauth-server`, `sha256:9a9d7806b58079f8…`). These are the
numbers that describe what is deployed now.

### Backup and restore (data)

| Step | Measurement |
|---|---|
| `pg_dump --format=custom` of the live DB | **105,156,649 bytes**, 20 tables, **5.15 s**, 0 stderr |
| Backup proved restorable **before** anything was destroyed | restored into a scratch DB: 7,356 users, **0 errors** |
| Destroy | `broauth_pgdata` removed outright (key volumes deliberately untouched — this is a database disaster, not a key disaster) |
| Restore → whole stack healthy | **RTO 20.29 s** — postgres up 3.74 s, `pg_restore` 3.80 s, stack healthy 12.75 s |
| Restore errors | **0** |
| Rows back | users **7,356 / 7,356**, sessions **1,087,998**, 20 tables |
| Real OPAQUE login, account created before the backup | **200**, `/v1/me` **200**, email matches |
| Negative control, same account, wrong password | refused |
| JWKS | **byte-identical**, `e31592bfab53f87b9c80ab4bef544618…`, `kid=2` |

The restore is verified before the destroy on purpose. A drill that destroys
first and discovers the dump is unusable second is not a drill, it is an
outage.

### RPO — measured, and it is a real gap

Read from the running database, not from documentation: `archive_mode=off`,
`archive_command` disabled, `restore_command` empty, `wal_level=replica`.
**Point-in-time recovery is impossible**, and no scheduled backup exists in
this repository.

This was measured rather than asserted. A marker account was registered
**47 seconds after** the backup completed (backup 01:48:15, marker 01:49:02),
then the volume was destroyed and restored. After recovery:

* the survivor account, created **before** the backup — **present**
* the marker account, created **after** the backup — **absent**

So the RPO is exactly "everything since the last dump someone happened to
run by hand", and with no scheduler that is unbounded in practice. The 47
seconds is not the RPO; it is a demonstration that the window is real and
that data inside it is genuinely gone.

### Rollback and roll-forward

| Step | Measurement |
|---|---|
| Roll back to the prior release image (`bc7bfb3`, `sha256:250fbe9180e666cc…`) | **7.07 s** to healthy |
| Prior image serves | health **200**, admin console **200**, and its **own** bundle `9747aa27efd76a6b` — not the newer committed one |
| Real OPAQUE login on the rolled-back image | **200** |
| Roll forward to `89d58ed` | **7.09 s** to healthy; serves `11aef6f2967f962d`, byte-identical to the committed bundle |
| Real OPAQUE login after roll-forward | **200** |

Each image serving its own bundle is the point: the wasm is built into the
image, so a rollback rolls the front end back with it rather than leaving a
newer bundle in front of older server code.

---

## Drill 1 — Backup and restore (data) — **PASS**

Destroyed the Postgres volume outright and restored from a dump.

| Step | Measurement |
|---|---|
| `pg_dump` of live DB | **241,433,948 bytes**, 21 tables, **0.94s** |
| Destroy `broauth_pgdata` → restore → whole stack healthy | **RTO 20.88s** (stopwatched) |
| Restore errors | **0** |
| Post-restore verification | fresh OPAQUE login 200 · pre-existing session 200 · pre-existing refresh 200 · `kid` 2→2 · pre-backup id_token signature **valid** |

**RPO — this is a real gap, not a number.** Confirmed directly from the
running database, not from documentation: `archive_mode=off`,
`archive_command` disabled, `restore_command` empty, `wal_level=replica`.
**Point-in-time recovery is therefore impossible**, and no scheduled backup
exists anywhere in this repository — `pg_dump` appears only in prose. The
real RPO is *everything since the last dump an operator happened to run
by hand*, which is unbounded in practice. See "Gaps" below.

---

## Drill 2 — Key material — **PASS (restore)**, disaster boundary **CONFIRMED**

### 2a — destroy and restore from backup

| Step | Measurement |
|---|---|
| Operator backup | 4 volumes (`coordinator-secrets` 1,321 B; three signers ~3 KB each) |
| Destroy all 4 key volumes → restore → healthy | **RTO 14.97s** |
| Verification | all four survived; `kid` 2→2; pre-existing id_token still verifies |

Repeated twice (once again after drill 2b), so the restore is reproducible,
not a one-off.

### 2b — destroy with NO backup: the real disaster boundary

Deliberately destroyed all key material and let `dkg-setup` regenerate:

- issuer `kid` became **1** (a fresh ceremony numbers from 1); the previous
  `kid=2` is **no longer published in JWKS** — every token in the field is
  permanently unverifiable;
- **OPAQUE login fails** at `client_login_finish` ("credential envelope
  intact: Failed") — every existing user's credential is unrecoverable,
  because `opaque-server-config.age` was regenerated rather than restored;
- recovery required restoring the backup; there is no other path.

This matches `docs/OPERATIONS.md`'s stated position ("no recovery path, no
master key, no backdoor") and is now **empirically confirmed** rather than
asserted.

> **The most important observation in this document:** throughout the
> total-key-loss state, `docker compose ps` reported **every service
> healthy**, and the service answered requests normally. A catastrophic,
> unrecoverable loss of all credential and token validity presents to an
> operator as a perfectly healthy deployment. Nothing in the health check
> can detect it — by design, since the process genuinely is serving.

---

## Drill 3 — Rollback / roll-forward — **PASS, with one-way boundaries named**

| Step | Measurement |
|---|---|
| Roll back to prior image (`09999a938996`) | **7.20s**, all four invariants pass on the older binary |
| Roll forward to current (`a42c2cff8892`) | **7.15s**, all four pass |

Tokens minted by the **newer** binary still verified on the **older** one,
and vice versa — the issuer key is independent of the binary.

**Limit of this evidence, stated plainly:** the two images differ by **zero
migrations** (`git diff e440052..HEAD -- migrations/` is empty), so this
rollback **did not cross a migration boundary** and says nothing about one
that does.

**Migration reversibility, from static analysis of the migration set:**
migrations are **forward-only** — there are no `down` files at all. Two
migrations are destructive and therefore make rollback across them
**one-way**:

| Migration | Destructive operation |
|---|---|
| `0010_oauth_client_redirect_uris.sql` | `ALTER TABLE oauth_clients DROP COLUMN redirect_uris` |
| `0020_recovery_secrets_time_boxed_lock.sql` | `ALTER TABLE recovery_secrets DROP COLUMN permanently_locked` |

No `NOT NULL` column was added to a pre-existing table. So: rollback to any
image built **after** `0020` is safe (demonstrated); rolling back to a
binary that predates `0010` or `0020` would run old code against a schema
missing a column it expects. That case is **NOT TESTED** — it needs an
image built from a commit predating those migrations.

---

## Drill 4 — FROST issuer-key rotation under a live client — **PASS**

Executed `docs/OPERATIONS.md` "Rotating the FROST issuer key" steps 1–5
verbatim, with no manual state repair:

| Step | Measurement |
|---|---|
| Full rotation (move `issuer-frost.json` aside → move all 3 `key-package.age` aside → restart 3 signers → `dkg-setup` with `ISSUER_KEY_VERSION=3` → restart coordinator) | **14.63s** |
| Issuer `kid` | **2 → 3** (no collision) |
| OPAQUE login after rotation | **unaffected** — rotation does not touch the OPAQUE server config |
| **Pre-rotation refresh token** | **still redeems, HTTP 200**, minting a fresh token under the new key |
| Pre-rotation id_token | **no longer verifies** — the documented hard cutover, working as specified |
| Post-rotation id_token | verifies under `kid=3` |

The refresh-token result is the operationally important one: a refresh
token is a database row, not something signed by the issuer key, so a
rotation does not log active users out — they transparently receive tokens
under the new key on their next refresh. Environment was restored to
`kid=2` afterwards.

---

## Gaps found (no code defect in BroAuth)

1. **No backup automation and no PITR — RPO is undefined.**
   `archive_mode=off` and no scheduled dump exists in the repository.
   Classification: **REQUIRED FIX before production** (an operator can
   supply this, but nothing here does). Minimal remedy: a scheduled
   `pg_dump` with offsite retention, or WAL archiving plus a
   `restore_command` if a real RPO target is needed.
2. **Total key loss is invisible to health checking.** The signal already
   exists — the issuer `kid` in `GET /.well-known/jwks.json` — but nothing
   watches it. Classification: **NON-BLOCKING RESIDUAL RISK / monitoring
   gap**, not a code defect: the correct remedy is an operator alert on an
   unexpected `kid` change, and inventing a code change here would be
   solving a monitoring problem in the wrong layer.
3. **Every drill was fully manual.** There is no backup script, no restore
   script, no rotation tool. Rotation in particular is five manual steps
   across four volumes plus an `ISSUER_KEY_VERSION` the operator must track
   themselves, and a database restore must be loaded **before** the
   application starts or the app initialises an empty schema first.

## UNKNOWN — needs environment

| Drill | Environment required |
|---|---|
| Point-in-time recovery | WAL archiving target (S3/NFS) + `archive_command`/`restore_command`; not configured, cannot be drilled here |
| Postgres HA / failover | a second database host; only one exists in every tested topology |
| Multi-host signer failure | signers on separate hosts/AZs; all three run on one docker bridge |
| Real secrets manager (KMS/Vault) | key material here is a docker volume plus an env var; a KMS-backed key flow is untested |
| Offsite/scheduled backup retention | a scheduler and offsite target |

---

## Drill 5 — t-of-n FROST quorum (3-of-5) — **PASS**

**Premise correction first.** This drill was requested on the basis that BroAuth
does "3-of-3 threshold signing, too brittle for Kubernetes". That is not what
the code does. The shipped stack is already **2-of-3**
(`signers.json: min_signers = 2`), `SIGNER_MIN_SIGNERS` is an environment
variable, and `credential::frost_sign_ceremony` already collects commitments
until `min_signers` respond, **skipping unreachable signers**, failing only
below threshold. **No Rust change was required for t-of-n.** What was missing
was not the capability but the evidence that it generalises beyond 3 nodes.

`docker-compose.quorum-3of5.yml` (new) supplies that topology: 5 signers, each
with its own age identity, bearer token and DKG key share, `min_signers = 3`.
Run under its own project name so it cannot touch the base deployment's DKG
state.

| Step | Signers alive | Result |
|---|---|---|
| Baseline | 5 / 5 | **token issued**, id_token verified against live JWKS |
| **Hard-kill signer4 + signer5** (`docker kill`, SIGKILL) | 3 / 5 | **token issued**, verified — quorum holds at exactly the threshold |
| **Hard-kill signer3** (negative control) | 2 / 5 | **fails closed**, HTTP 500, no token |
| Restore all | 5 / 5 | **token issued**, verified — full recovery |

Every row is a **complete, fresh ceremony**: real OPAQUE registration, real
login, authorize + PKCE, `authorization_code` exchange, and Ed25519
verification of the resulting `id_token` against the live JWKS. Not a health
probe.

The negative control is what makes the third row meaningful. Without it,
"signing worked with 3 of 5" would be equally consistent with a threshold that
is not enforced at all. Below quorum the coordinator logs, precisely:

```
FROST signing ceremony failed: internal error:
only 2 of 3 required signers reachable for round1 (3 unreachable)
```

The client receives a generic `internal_error` — deliberately, since the
number and identity of reachable signers is not a client's business — while the
operator gets the actionable detail in the log. That split is correct and was
verified, not assumed.

**Not claimed**: all five signers ran on one host over the docker bridge.
This proves the *threshold logic* is t-of-n; it does not prove multi-host or
multi-AZ signer distribution, which remains an explicit scope decision
(§3 of `PRODUCTION_CONTRACT.md`).

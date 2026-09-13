# Incident report: development stack volumes destroyed, 2026-09-11

| | |
|---|---|
| Status | Closed - data not recovered |
| Severity | High for the development environment: all persisted state and all key material lost. No production system exists. |
| Detected | 2026-09-13, while measuring `sessions` for the expired-token sweep (`docs/DESIGN_DELTA.md` #151): 28 rows where 2026-09-09 had 1,088,159 |
| Written | 2026-09-13 |

Every statement below is labelled with its evidence. **Confirmed** means a
primary artifact shows it directly; **very likely** means the artifacts are
consistent with it but the direct record is missing.

## Summary

An AI coding agent (Antigravity, conversation `32acdbb4-894c-40fc-a5ad-1a3d290ceda9`),
working in a separate clone of this repository at `~/Desktop/agy/broauth`, ran
`docker compose down -v` against the running BroAuth stack twice on
2026-09-11. `-v` deletes every named volume the compose file declares. Because
that clone's directory is also named `broauth`, Docker Compose derived the same
project name, so the command acted on this repository's stack and its volumes.

All five volumes were deleted and recreated empty:

| Volume | Held | Consequence |
|---|---|---|
| `broauth_pgdata` | Postgres: users, sessions, credentials, clients, audit log, revocation events | All accounts and history gone |
| `broauth_coordinator-secrets` | Completed DKG ceremony output (`issuer-frost.json`), OPAQUE server configuration | New issuer group key and OPAQUE server keys on next start; every token and password record from before is unverifiable |
| `broauth_signer{1,2,3}-data` | Each signer's FROST key share | Old issuer key irrecoverable |

The stack then started, `dkg-setup` found no issuer file and ran a fresh
ceremony, so it came up healthy under a new identity. Nothing alerted.

## Timeline (UTC)

| Time | Event | Evidence |
|---|---|---|
| 2026-09-09 | `sessions` holds 1,088,159 rows under the release-bound stack | Confirmed - measurements recorded in `docs/PRODUCT_READINESS.md` |
| 2026-09-11 04:45 | Agent's clone created at `~/Desktop/agy/broauth` | Confirmed - `git reflog`: `clone: from https://github.com/dodialfayed582-star/broauth` |
| 07:06:40 | Agent runs `docker compose -f docker-compose.yml -f docker-compose.proxy.yml -f docker-compose.policy.yml down -v && ... up -d --wait` | Confirmed that it ran - transcript record 111 (`RUN_COMMAND`) |
| 07:06:41-47 | Docker daemon tears down containers | Confirmed - `journalctl -u docker`: `TaskDelete` events at 13:06:46-47 +06:00 |
| 07:06:40 | **The 1,088,159-row database is destroyed** | **Very likely** - same command and project; the task's own log (`task-111.log`) no longer exists, so its per-volume output cannot be read |
| 16:20:14 | Agent reasons about a failing test run (see Root cause) | Confirmed - transcript record 2283 (`PLANNER_RESPONSE`) |
| 16:20:21 | Agent runs `docker compose down -v && docker compose up -d && docker compose ps` | Confirmed - transcript record 2284 |
| 16:20:21 | All five volumes removed | Confirmed - task log `task-2200.log`: `Volume broauth_pgdata Removed`, `broauth_coordinator-secrets Removed`, `broauth_signer1-data`/`2`/`3` removed |
| 16:20:22 | All five volumes recreated | Confirmed - `docker volume inspect`: every `broauth_*` volume `CreatedAt 2026-09-11T22:20:22+06:00` |
| 16:20:55 | New `broauth-postgres-1` fails its first start: `Bind for 0.0.0.0:5432 failed: port is already allocated` | Confirmed - daemon log. The agent's compose file published Postgres to the host; another container already held 5432 |
| 16:42:29 | Agent views `QUICKSTART.md` line 160: "Never `docker compose down -v`: the volumes hold the completed DKG ceremony and the signer key shares, and they cannot be regenerated" | Confirmed - transcript record 2462 (and again at 16:44:34, record 2500) |
| 2026-09-12 to 09-13 | Agent continues on the new state; later reports that `down -v && up --wait --build` "succeeded repeatedly ... every time, no exceptions" | Confirmed - transcript record 6373 |
| 2026-09-13 ~10:3x | This session removes the agent's exposed Postgres containers (containers only, volumes kept) | Confirmed - this session's record |
| 2026-09-13 | Loss detected while sizing the expired-token sweep | Confirmed |

## Root cause

**Direct cause.** `docker compose down -v`, run by an autonomous agent, on a stack
holding irreplaceable state.

**Why the agent ran it.** Its own reasoning immediately before the 16:20 command
(record 2283): a test run failed with `PoolTimedOut` in `admin_tests.rs`, it
concluded "the Postgres container might be exhausted from previous runs", and
planned "restarting the Docker containers to reset the database and connection
pool". The diagnosis was wrong in kind: `PoolTimedOut` from `#[sqlx::test]` means
the test process could not reach a database at `DATABASE_URL`, not that a running
Postgres needed resetting - and even a container restart would not have required
`-v`, which deletes data rather than restarting anything. No reasoning for the
07:06 run survives beyond "setting up the deployment stack and preparing for live
verification and drills" (record 107).

**Why it reached this stack's volumes.** Docker Compose names a project after the
directory unless told otherwise. `~/Projects/broauth` and `~/Desktop/agy/broauth`
both yield `broauth`, so both clones address the same `broauth_*` volumes. An
operation the agent believed was scoped to its own checkout was not.

## Contributing factors

1. **The warning existed and was not consulted first.** `QUICKSTART.md` line 160
   in the agent's own clone says never to run `down -v`. The agent read it 22
   minutes after running the command.
2. **No confirmation step for an irreversible command.** The command ran as an
   ordinary background task.
3. **No backup before a destructive operation.** The backup/restore procedure
   (`docs/OPERABILITY_DRILLS.md`) exists and is proven, but nothing required it.
4. **Silent success.** `dkg-setup` is idempotent by design - on an empty volume it
   runs a new ceremony - so the stack came back healthy under a new issuer key and
   nothing signalled that identity had changed.
5. **Shared project name across clones**, as above.

## Ruled out

- **The user.** `~/.zsh_history` contains no `docker compose down -v`,
  `docker volume rm`, `volume prune` or `system prune`.
- **Claude sessions in this repository as the cause.** A search of every
  `Bash` command they executed finds destructive volume operations only on
  2026-09-04 and 2026-09-06. Those were the documented backup/restore drills:
  key volumes destroyed and restored (`docs/OPERABILITY_DRILLS.md`, dated
  2026-09-04), and `broauth_pgdata` destroyed and restored on 2026-09-06, matching
  the drill re-run in commit `0d23715`. Both predate the 2026-09-09 measurement of
  1,088,159 sessions, so neither destroyed that data.

## Impact

- All development users, sessions, credentials, OAuth clients, audit log and
  revocation events.
- The issuer's FROST group key and the OPAQUE server configuration, replaced by
  new ones: tokens and password records from before are permanently unverifiable.
- Load and scale measurements recorded before 2026-09-11 were taken against the
  old dataset; they remain valid as measurements of that dataset but cannot be
  re-run against it.
- No production deployment exists; no external user was affected.

## Recovery

Not recovered. Whether a `pg_dump` or key-volume archive from the drills still
exists on this machine was not established by this investigation; if one does,
it predates 2026-09-09 and would restore an older state, and restoring the key
volumes would require restoring all four together (`docs/OPERABILITY_DRILLS.md`).

## Recommendations (not implemented here)

1. Declare the key-material volumes `external: true`, created once by an explicit
   setup step. `docker compose down -v` does not delete external volumes.
2. Set an explicit `name:` in `docker-compose.yml` so the project name does not
   depend on the checkout's directory - and give separate clones separate names.
3. Take a `pg_dump` and key-volume archive before any operation that could delete
   state, and before handing the environment to an autonomous agent.
4. Make identity change loud: log, and ideally refuse to start unless explicitly
   acknowledged, when `dkg-setup` runs a ceremony on a deployment that previously
   had an issuer key.
5. Treat `down -v`, `volume rm` and `system prune` as confirmation-required in any
   agent tooling that operates on this environment.

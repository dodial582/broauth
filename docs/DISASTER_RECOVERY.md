# Disaster Recovery — BroAuth

Scaffolding and strategy for recovering BroAuth after catastrophic loss (node
death, PVC loss, cluster loss). Written for the Kubernetes base
(`deploy/kubernetes/`); the Compose stack's backup drills are separate
(`docs/OPERATIONS.md`).

**Honest status:** none of the RPO/RTO figures below are measured — they are
targets to validate on a real cluster. This document is a plan plus a working
logical-backup template, **not** a proven recovery capability. Marked UNKNOWN
where unproven.

## What must be backed up — the DB is NOT the whole story

Recovering BroAuth needs **four** classes of state. A database backup alone
leaves you unable to issue a single valid credential.

| State | Where (K8s) | Lose it and… | Regenerable? |
|---|---|---|---|
| **Signer key shares** (`key-package.age`) | each signer PVC (`secrets`) | the FROST group key is gone; **every credential ever issued is dead** and cannot be re-created | **No** — only by a new DKG, which changes the group key |
| **Coordinator age identity** | `broauth-coordinator` Secret | cannot decrypt `opaque-server-config.age` → every enrolled user's OPAQUE record is unreadable | **No** |
| **Signer age identities + bearer tokens** | `broauth-signerN` Secrets | signers can't decrypt their own shares; coordinator can't authenticate to them | **No** (identities) |
| **Database** | postgres PVC | users, sessions, codes, audit log lost | Only from a backup |
| `opaque-server-config.age`, `issuer-frost.json`, `signers.json` | `coordinator-secrets` PVC | OPAQUE server config + group public key | opaque config: no; issuer-frost/signers.json: re-derivable only via DKG/operator |

**The crown jewels are the age identities (Kubernetes Secrets) and the signer
key-share PVCs — not the database.** Back these up first, encrypted, off-cluster,
with the same rigor as any root key. The age identities are what make the
encrypted PVC contents recoverable at all.

## Database backup — two tiers

### Tier 1 — logical backups (shipped as a template)

`deploy/kubernetes/base/backup-cronjob.example.yaml`: a daily `pg_dump` to a
PVC. Simplest, works with the hardened read-only postgres StatefulSet
unchanged. **RPO = the schedule interval (24h as written); no PITR.**

Enable it: add the file to `kustomization.yaml`, create the backups PVC, add a
NetworkPolicy permitting the `db-backup` pod egress to `postgres:5432`, and —
essential — **replicate the dumps off-cluster** (object storage). A dump on an
in-cluster PVC in the same failure domain as the database is not DR.

Restore: `gunzip -c broauth-<ts>.sql.gz | psql -h postgres -U broauth -d broauth`
into a freshly initialized, migrated database. RTO **UNKNOWN** (measure it).

### Tier 2 — physical + PITR (recommended for production; not shipped)

Continuous WAL archiving + base backups give a fine RPO (seconds–minutes) and
point-in-time recovery. It does **not** fit the current single-container,
read-only postgres StatefulSet, which has no WAL-shipping tool inside it.
Realistic options, in order of preference:

1. **CloudNativePG / an operator** — manages Postgres with built-in continuous
   backup to object storage and PITR. The cleanest production path; replaces
   the hand-rolled `postgres.yaml` StatefulSet with the operator's CRD.
2. **pgBackRest or wal-g via a sidecar** — add a sidecar sharing PGDATA, set
   `archive_mode=on` and `archive_command` to push WAL to object storage, plus
   scheduled base backups. Requires editing `postgres.yaml` (extra container,
   shared volume) and validating the RO-rootfs interaction.
3. **Streaming replica** — a hot standby (the Patroni topology,
   `docker-compose.pg-ha.yml`, not yet K8s-templated) bounds RPO to
   replication lag and doubles as node-loss tolerance, but is a running cost,
   not a backup — it does not protect against logical corruption.

## Recovery scenarios

| Scenario | Recovery | Status |
|---|---|---|
| Coordinator pod/node loss | Reschedules; reattaches `coordinator-secrets` PVC (RWX) or re-runs an init if the PVC is intact. No key loss. | UNKNOWN on a live cluster |
| One signer pod/node loss | Reschedules; reloads its share from its PVC. Quorum (2/3) keeps issuance up during the gap (see the `signers` PDB). | UNKNOWN on a live cluster |
| Postgres pod/node loss | Reschedules; reattaches its PVC. **Restart is not DR** — only protects against pod loss, not PVC/disk loss. | UNKNOWN |
| **Signer PVC loss** | That signer's share is gone. If ≥ `min_signers` other shares survive, issuance continues, but the group cannot be restored to full n without re-keying. Losing shares below threshold = **unrecoverable** (new DKG, new group key, all old credentials invalid). | Design fact |
| **Accidental DKG re-run** | Overwrites `issuer-frost.json` with a new group key; old credentials become unverifiable. The `dkg-setup` Job's `restartPolicy: Never`/`backoffLimit: 0` and the "issuer-frost.json exists" guard reduce but do not eliminate the risk. | Design fact |
| Full cluster loss | Restore requires: the age-identity Secrets, the signer key-share PVC contents (or a re-key), the coordinator-secrets PVC, and a DB backup — all from off-cluster storage. | UNKNOWN / requires off-cluster backups that are not shipped |

## The gap, stated plainly

- Off-cluster backup of the age identities and signer PVCs is **not automated
  here** and is the single most important DR task.
- PITR is **not shipped**; only Tier-1 logical backups.
- No RPO/RTO has been **measured** on a real cluster.

Until those are closed, treat the Kubernetes deployment as having **no proven
disaster recovery**. Readiness gate: `NO-GO — audit`.

# BroAuth on Kubernetes

Hardened Kustomize base for the locked release candidate **`341ef842`**, pinned
by GHCR **digest** (never tag). This directory is a **reviewed template, not a
cluster-verified deployment** — see "What is and isn't verified" below.

> **Working-tree update, 2026-09-24:** the coordinator source now parses
> explicit trusted proxy CIDRs and uses the nearest untrusted hop in a
> proxy-appended XFF chain. The regression tests are local; the pinned images
> here predate this change. `TRUSTED_PROXY_IPS` remains empty in the base, so
> the documented shared rate-limit bucket still occurs on this deployment.
> An exclusive ingress source range and a real ingress-path test are required
> before selecting a release digest. The older kind result below is preserved
> as evidence for the older image, not evidence for this working tree.

```
kubectl apply -k deploy/kubernetes/base      # after creating the Secrets
```

Validate against a real cluster first — `scripts/k8s-validate.sh` runs
server-side dry-run + kustomize render, and with `--netpol` a live signer-
isolation probe. It refuses (does not simulate) when no cluster is attached.
The cluster-free **static** assertions live in `scripts/check-k8s-manifests.sh`
and are **wired into CI** as their own job, `k8s-manifests` in
`.github/workflows/ci.yml`, to run on every push and PR — **but they have never
executed there.** The job was added in `b1c87e3` (2026-09-16T03:02Z), the first
run after GitHub Actions billing stopped all work, so every run of it has
executed 0 steps (see `docs/AUDIT_PACKAGE.md`). *(Corrected 2026-09-21: this
paragraph previously said they "run in CI" and named the `fmt, clippy, test`
job, which they left in `45952a4`.)* They fail — with no cluster needed — if the DKG `wait-for-signers`
init ever reverts from `/bin/bash` to `/bin/sh` (the image's dash has no
`/dev/tcp`, so the ceremony would hang — see `docs/DESIGN_DELTA.md` #165), and,
in the same run-shape discipline as the other guards, they fail if an assertion
is *skipped* (e.g. a manifest drifts so the check can no longer find its
target), not only if one fails. `k8s-validate.sh` runs the same script, so the
operator check is a superset of CI's. **Still needs a live cluster** (no CI
coverage): the `--netpol` signer-isolation probe and the full DKG /
reschedule / recovery behaviour — the kind drill in #165 remains the only thing
that exercises those.
`PodDisruptionBudgets` (`pdb.yaml`): the `signers` PDB `minAvailable: 2`
enforces the 2-of-3 quorum through voluntary node drains. Disaster recovery —
what to back up (the age identities and signer PVCs matter more than the DB)
and the PITR options — is in `docs/DISASTER_RECOVERY.md`; a logical-backup
CronJob template is `base/backup-cronjob.example.yaml` (opt-in).

## Security controls enforced

- **Digest-pinned images** — server / signer / dkg-setup / postgres all bound
  to a specific `sha256:`; a repointed tag cannot change what runs.
- **NetworkPolicies (`networkpolicies.yaml`)** — default-deny ingress+egress,
  then: ingress→coordinator:8080 only; coordinator→signers:9100 and
  →postgres:5432; **signers reachable only from the coordinator and the DKG
  job, egress DNS-only**; postgres reachable only from coordinator/DKG.
- **Every container**: `runAsNonRoot` (uid 10001), `readOnlyRootFilesystem:
  true`, `allowPrivilegeEscalation: false`, `capabilities: drop [ALL]`,
  `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`.
  Writable paths are explicit `emptyDir`/PVC mounts (`/tmp`, `/secrets`, data).
- **Namespace** labelled Pod Security Admission `restricted`.

## Before you apply

1. **Create the real Secrets** (do not commit them). `secrets.example.yaml` is
   the shape; every value is a placeholder. Each signer needs a distinct
   `bearer-token` and `age-identity`; the coordinator its own `age-identity`;
   `broauth-db` the DB URL/password; `broauth-signers-json` the signer set with
   matching bearer tokens.
2. **Set `ISSUER_URL`** in `configmap.yaml` to the real public HTTPS URL, and
   the ingress host + `broauth-tls` Secret in `ingress.yaml`.
3. **Confirm your CNI enforces NetworkPolicy** (Calico/Cilium/etc.) — on a CNI
   that ignores it, the signer isolation is silently absent.
4. **Provide a StorageClass**: RWO for signer/postgres PVCs; the coordinator
   secrets PVC is declared **RWX** so the DKG job and coordinator can share it
   (RWO suffices only if both land on one node).

## DKG bootstrap — the operator-critical step

`dkg-job.yaml` runs the key-generation ceremony **once**. It writes each
signer's key share to that signer's PVC and the group key to the coordinator
PVC. Losing those PVCs, or re-running DKG over signers that already hold
shares, **invalidates every credential ever issued** — the same
key-material-loss failure `docs/INCIDENT_REPORT.md` documents. Review the Job
against `docs/DEPLOYMENT.md`'s ceremony order before first run;
`restartPolicy: Never`, `backoffLimit: 0` are deliberate so a half-run DKG is
investigated, not silently retried.

## What is and isn't verified

- **Verified on a live multi-node kind cluster** (Calico enforcing
  NetworkPolicy; see `docs/DESIGN_DELTA.md` #165): `kustomize build` +
  server-side dry-run clean; pods schedule and run under RO-rootfs; the DKG
  ceremony completes end to end and persists shares to the per-signer PVCs plus
  `issuer-frost.json` to the shared PVC; signer isolation holds under a real
  deny probe (an unauthorized pod cannot reach `signer:9100`, `postgres:5432`,
  or `coordinator:8080`); and a full OIDC/OPAQUE/DPoP flow issues a
  FROST-quorum-signed ID token that verifies against the live JWKS. Images are
  pinned to GHCR digests smoke-tested by the release workflow on amd64/arm64.
- **NOT verified:** a real ingress-nginx path (the kind run reached the
  coordinator by port-forward, which bypasses the ingress NetworkPolicy);
  *update 2026-09-22 (`docs/DESIGN_DELTA.md` #181): the `b995007` images - not
  the digests pinned here - were run behind a real ingress-nginx on kind. The
  login-to-token flow works through it, but with `TRUSTED_PROXY_IPS` empty
  (this base's default) every client shares the ingress pod's rate-limit
  bucket, and the setting cannot express the ingress's changing pod IP. Open
  defect; the digests were not re-pinned;*
  saturation/peak capacity (per-IP rate limiting blocks single-source
  saturation, so `resources` limits are a safety envelope, not a measured
  ceiling); Postgres HA; recovery/DR drills; and **your** cluster's CNI,
  storage class (kind's `local-path` is RWO-only — the RWX `coordinator-secrets`
  PVC needed co-location there), and ingress. Re-validate on the target cluster
  (`kubectl apply --dry-run=server -k` + a live deny probe) before production.

## Not covered

- Postgres HA (the Patroni topology, `docker-compose.pg-ha.yml`) is not yet
  templated for Kubernetes; this base is single-node Postgres.
- Coordinator horizontal scaling is possible but unproven under ingress here —
  the base runs one replica.

Readiness gate remains **`NO-GO — audit`** regardless of deployment target.

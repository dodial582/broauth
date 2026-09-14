# BroAuth on Kubernetes

Hardened Kustomize base for the locked release candidate **`341ef842`**, pinned
by GHCR **digest** (never tag). This directory is a **reviewed template, not a
cluster-verified deployment** — see "What is and isn't verified" below.

```
kubectl apply -k deploy/kubernetes/base      # after creating the Secrets
```

Validate against a real cluster first — `scripts/k8s-validate.sh` runs
server-side dry-run + kustomize render, and with `--netpol` a live signer-
isolation probe. It refuses (does not simulate) when no cluster is attached.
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

- **Verified:** every manifest parses as valid multi-document YAML; images are
  pinned to digests that exist in GHCR and were smoke-tested by the release
  workflow on amd64 and arm64.
- **NOT verified:** no `kubectl apply` / `kustomize build` / `kubeconform` ran
  (no cluster or tooling on the build host). Pod scheduling, the RO-rootfs
  writable-path set for the postgres image, the RWX PVC sharing, and above all
  the DKG ceremony orchestration are **untested here**. Validate on a real
  cluster (start with `kubectl apply --dry-run=server -k` and a scratch
  namespace) before trusting this in production.

## Not covered

- Postgres HA (the Patroni topology, `docker-compose.pg-ha.yml`) is not yet
  templated for Kubernetes; this base is single-node Postgres.
- Coordinator horizontal scaling is possible but unproven under ingress here —
  the base runs one replica.

Readiness gate remains **`NO-GO — audit`** regardless of deployment target.

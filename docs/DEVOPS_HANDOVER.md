# DevOps Handover — provisioning before `kubectl apply -k`

Phase 1 (development) ends at commit `9f91cb4`. This lists the physical
infrastructure the `deploy/kubernetes/base` manifests **assume but cannot
create**, plus the pre-apply checks. It is derived from the manifests
themselves, not from memory. See `deploy/kubernetes/README.md` for the apply
flow and `docs/EXTERNAL_AUDIT_MATRIX.md` for the security targets.

**Validation status (updated):** the base has now been deployed and exercised
on a live multi-node kind cluster with Calico enforcing NetworkPolicy — DKG ran
end to end, key shares persisted to the per-signer PVCs, signer isolation was
proven with a real deny probe, RO-rootfs held, and a full OIDC/OPAQUE/DPoP flow
issued a FROST-quorum-signed token (see `docs/DESIGN_DELTA.md` #165). That run
also found two defects that dry-run/schema validation had passed — the DKG
`wait-for-signers` init needed `/bin/bash` (dash has no `/dev/tcp`), and
`signers.json` identifiers must be the 64-hex FROST scalar, not an integer —
both fixed. What was **not** validated: a real ingress-nginx path (reached the
coordinator by port-forward), saturation capacity (per-IP rate limiting blocks
single-source saturation), and anything on your own cluster. DevOps must still
validate on the target cluster (`kubectl apply --dry-run=server -k`, then a live
deny probe) before trusting these — kind is not your production CNI, storage, or
ingress.

## Hard requirements (the manifests fail or are silently insecure without these)

| Requirement | Why | Fails how if missing |
|---|---|---|
| **CNI that enforces NetworkPolicy** (Calico, Cilium, Antrea, …) | The signer isolation (signers reachable only from coordinator + DKG) is expressed purely as NetworkPolicy | On a non-enforcing CNI (e.g. stock flannel) the policies are silently inert — signers become reachable in-cluster. **Verify with a real deny test, not by assuming.** |
| **RWX-capable StorageClass** for `coordinator-secrets` | The DKG Job and the coordinator both mount that PVC (`ReadWriteMany`) | PVC stays `Pending`; coordinator/DKG never start. RWO works only if both pods are pinned to one node. |
| **RWO StorageClass** for signer + postgres PVCs | Per-pod persistent key shares and DB data | PVCs `Pending`. |
| **Ingress controller** whose namespace carries label `app.kubernetes.io/name: ingress-nginx` | The coordinator NetworkPolicy allows ingress only from that labelled namespace | Ingress cannot reach the coordinator (connection refused at the policy). Adjust the label in `networkpolicies.yaml` if you use a different controller. |
| **TLS**: a `broauth-tls` Secret + real host in `ingress.yaml` | OIDC over plain HTTP is a credential-interception risk; `ISSUER_URL` must be HTTPS | Ingress admission error / insecure issuer. |
| **kube-dns / CoreDNS** reachable on 53 | `allow-dns-egress` targets `k8s-app: kube-dns`; DKG waits on signer DNS names | If your DNS pods use a different label, all egress (incl. DNS) is denied → nothing resolves. |
| **Pod Security Admission `restricted`-compatible nodes** | Namespace is labelled `enforce: restricted`; all pods run non-root uid 10001, RO rootfs, drop ALL caps, seccomp RuntimeDefault | Admission rejects the pods if a policy/webhook conflicts. |
| **Secrets created out-of-band** (not in git) | `secrets.example.yaml` is placeholders; each signer needs a distinct bearer token + age identity, plus coordinator age identity, DB URL/password, and `signers.json` | `secretKeyRef` unresolved → pods stuck `CreateContainerConfigError`. |
| **Registry pull access to GHCR** for the pinned digests | Images are private on `ghcr.io/dodialfayed583-source` *(old repository, private, not publicly reachable. Since 2026-09-22 the Kubernetes base names `ghcr.io/reasonable582-collab` while keeping these digests, which do not exist there - see `deploy/kubernetes/base/kustomization.yaml` and DESIGN_DELTA #175)* | `ImagePullBackOff`. Provide an `imagePullSecret` or make the packages readable. |

## Recommended (not enforced by the manifests)

- **Resource requests/limits** — now set on every workload, but as **UNMEASURED
  starting points** (no K8s capacity evidence exists for this artifact). Retune
  against a real load test before production; the `docs/DESIGN_DELTA.md` scale
  entries are Docker-Compose numbers, not K8s-measured.
- **PodDisruptionBudgets** — `pdb.yaml` ships them: `signers` `minAvailable: 2`
  (holds the 2-of-3 quorum through voluntary drains), `coordinator`
  `maxUnavailable: 1` (a no-op placeholder at 1 replica — real only once the
  coordinator is scaled ≥2, which needs shared-session verification first).
- **cosign verification in admission** (policy-controller / Kyverno) to enforce
  the release-workflow signature on every pinned digest at deploy time.
- **Postgres HA** — the base is single-node Postgres. The Patroni topology
  (`docker-compose.pg-ha.yml`) is not yet templated for K8s; treat DB node-loss
  tolerance as an open Phase-2 item.
- **Backups / DR** — see `docs/DISASTER_RECOVERY.md`. The crown jewels are the
  age-identity Secrets and signer key-share PVCs (not the DB); back them up
  off-cluster. A logical-backup CronJob template ships in
  `deploy/kubernetes/base/backup-cronjob.example.yaml` (opt-in); PITR is not
  shipped. Whole-volume loss without off-cluster backups is unrecoverable.

## Bootstrap order (operator-critical)

1. Provision StorageClasses, CNI, ingress+TLS, DNS labels; create all Secrets.
2. `kubectl apply -k deploy/kubernetes/base` — Postgres + signers come up.
3. The `dkg-setup` Job runs the **one-time** key ceremony (waits for signers,
   writes `issuer-frost.json` to the shared PVC). Confirm it completed exactly
   once. **Never re-run it against signers that already hold shares** — that
   invalidates every credential ever issued.
4. Coordinator becomes ready; verify `GET /health` through the ingress and one
   real login before opening traffic.

## Pre-apply checklist

- [ ] `kubectl apply --dry-run=server -k deploy/kubernetes/base` clean in a scratch namespace
- [ ] NetworkPolicy enforcement proven (a pod outside coordinator/DKG **cannot** reach a signer:9100)
- [ ] All Secrets present with distinct, real values; no `REPLACE_ME` remains
- [ ] `ISSUER_URL`, ingress host, and `broauth-tls` set to real values
- [ ] cosign-verified each pinned digest against the release-workflow identity
- [ ] DKG Job completed once; signer PVCs and `coordinator-secrets` backed up

Readiness gate: **`NO-GO — audit`** — unchanged and independent of deployment.

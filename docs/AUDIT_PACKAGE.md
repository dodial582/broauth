# Audit Package — BroAuth v1.0.0-RC1

One page for an external reviewer. It assembles existing evidence and links to
it; it makes no new claims. **Readiness gate: `NO-GO — audit`.** Nothing here has
been externally reviewed — see "Never externally reviewed" below.

## The exact artifact under review

- **Git tag:** `v1.0.0-RC1` (GitHub prerelease) at commit
  `db4d3424a65c9888339a5a0ef9ec846495a2dc09` on `main`.
- **Images** (GHCR, `ghcr.io/dodialfayed583-source`), multi-arch (linux/amd64 +
  linux/arm64), signed keyless with Sigstore/cosign bound to
  [`.github/workflows/release.yml`](../.github/workflows/release.yml):

  | Image | Authoritative digest (built + tested) | `1.0.0-RC1` tag digest |
  |---|---|---|
  | `broauth-server` | `sha256:eaea8c286d6c6d2660ab559127521ec0fd290c7b31986b846a42ca14c6abd7c1` | `sha256:fc85b64ed2f43adafac93288d9c8b3545e6a85d743585187c2d2e240a6622bd2` |
  | `broauth-signer` | `sha256:2b888e3fa1c3582d872a2f23122052174b40cefe7bfce34a5fdaefc7918d2082` | `sha256:a8407444511ee9ff88e500d28c33e4cd3c301d2aebd7dbfc9fb213f43e0dae69` |

  The two digests per image were verified **equivalent** — the per-architecture
  runtime image manifests are byte-identical; the index differs only in
  build-provenance/SBOM attestations ([`DESIGN_DELTA.md` #167](DESIGN_DELTA.md)).
  The authoritative (`eaea…`/`2b88…`) digests are the ones that were tested.

- **Access (current):** these GHCR packages are **private**. An unauthenticated
  `docker pull` / `cosign verify` fails — GHCR issues no anonymous pull token
  (HTTP 401). To make this package usable by an external reviewer the owner must
  either set each container package's GHCR visibility to **public** (per-package,
  independent of repo visibility; public GHCR packages are free and unaffected by
  the Actions billing state) or grant the reviewer `read:packages` access. Until
  then, the digests below are a reference, not a fetchable artifact.

- **Verify a signature** (once access exists):
  ```bash
  cosign verify ghcr.io/dodialfayed583-source/broauth-server@sha256:eaea8c286d6c6d2660ab559127521ec0fd290c7b31986b846a42ca14c6abd7c1 \
    --certificate-identity-regexp '^https://github.com/dodialfayed583-source/broauth/.github/workflows/release.yml@' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

## What to review, and where it is

| Area | Document |
|---|---|
| What the system is, and its design | [`SYSTEM_ARCHITECTURE.md`](SYSTEM_ARCHITECTURE.md), [`DESIGN_SUMMARY.md`](DESIGN_SUMMARY.md) |
| Protocol (OPAQUE + FROST-Ed25519 + DPoP + OIDC) | [`PROTOCOL_SPEC.md`](PROTOCOL_SPEC.md), [`PROTOCOL_CONFORMANCE.md`](PROTOCOL_CONFORMANCE.md) |
| **Threat model** | [`THREAT_MODEL.md`](THREAT_MODEL.md) |
| Security invariants the code must hold | [`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md) |
| **DPoP verifier contract** (shared, cross-implementation) | [`DPOP_VERIFIER_CONTRACT.md`](DPOP_VERIFIER_CONTRACT.md) + corpus `tests/fixtures/dpop-contract.json` |
| **Readiness** (measure/verify/red-team) | [`PRODUCTION_READINESS.md`](PRODUCTION_READINESS.md) |
| **Audit matrix + gap list** | [`EXTERNAL_AUDIT_MATRIX.md`](EXTERNAL_AUDIT_MATRIX.md), [`AUDIT_BRIEF.md`](AUDIT_BRIEF.md) |
| Supply chain (SBOM, provenance, digest pinning) | [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md), [`sbom/`](sbom/) |
| Findings ledger (measurement vs inference, every delta) | [`DESIGN_DELTA.md`](DESIGN_DELTA.md) |
| Kubernetes deployment (live-validated on kind) | [`../deploy/kubernetes/README.md`](../deploy/kubernetes/README.md), [`DEVOPS_HANDOVER.md`](DEVOPS_HANDOVER.md), `DESIGN_DELTA.md` #165 |
| Release procedure (build-once, promote-by-retag) | [`DEPLOYMENT.md` §3b](DEPLOYMENT.md), `DESIGN_DELTA.md` #167 |
| Disaster recovery (planned, not proven) | [`DISASTER_RECOVERY.md`](DISASTER_RECOVERY.md) |
| Incident/operational findings | [`INCIDENT_REPORT.md`](INCIDENT_REPORT.md), [`RUNBOOK.md`](RUNBOOK.md), [`OPERATIONS.md`](OPERATIONS.md) |

## Evidence that exists (internal only)

All of the following is self-generated and recorded in `DESIGN_DELTA.md`; none is
third-party. The published, signed images were pulled, deployed and exercised
(register → OPAQUE login → DPoP-bound token → userinfo → FROST-signed ID token
verified against the live JWKS) (#163, #167); the Kubernetes base was run on a
live kind + Calico cluster with DKG, NetworkPolicy isolation and RO-rootfs
exercised (#165); the login-page CSP/guardrail was checked in a real browser
(#166, #167). The policy-sandbox and DPoP-verifier guards have been observed
failing on an injected regression **in CI**; the k8s DKG-shell guard and the
committed-secret guard were falsified **locally only** — Actions billing is
blocked, so CI has never executed them (#167, #168).

## Never externally reviewed — read before relying on anything above

- **No independent third-party cryptographic audit** of the OPAQUE, FROST
  threshold-Ed25519, or DPoP implementations has been performed. This is the
  reason the gate is `NO-GO — audit`; it is the purpose of this package.
- The empirical validation is **self-run on a single developer host / a
  disposable kind cluster**, not a production environment, and is not independently
  reproduced.
- **Saturation / capacity was not measured** (per-IP rate limiting prevents
  single-source saturation); the Kubernetes `resources` limits are a safety
  envelope, not a measured ceiling (`DESIGN_DELTA.md` #165).
- **Disaster recovery is planned, not proven** — no RPO/RTO has been measured
  ([`DISASTER_RECOVERY.md`](DISASTER_RECOVERY.md)).
- The Kubernetes manifests reached the coordinator by port-forward, **not a real
  ingress-nginx**; Postgres HA is not yet templated for Kubernetes (#156, #165).
- The release **`promote` (build-once, retag) path has never run in CI** (the
  account's GitHub Actions billing is blocked): it is locally proven and
  fail-closed, but unobserved — the first `v*.*.*` tag after billing is restored
  must be watched and its digest compared (`DEPLOYMENT.md` §3b, `DESIGN_DELTA.md`
  #167).
- The committed-secret verification covered the **linux/amd64 images only**.
  A binary-inclusive scan of `broauth-server`/`broauth-signer` `1.0.0-RC1`
  found no age private key, but the **linux/arm64 images were not separately
  scanned** (`docs/DESIGN_DELTA.md` #168). To close it, run the same scan
  against the arm64 digest on an arm64 host (or under emulation):
  `docker run --rm --platform linux/arm64 --entrypoint sh <image>@<arm64-digest> -c`
  `'for d in /build /usr /etc /opt /srv /var /root /home /app /secrets /lib /bin /sbin; do`
  `[ -e "$d" ] && grep -raoE "AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{20}" "$d"; done'`
  — expect no output.
- Build-provenance attestations are **not persisted for this private repository**
  (a GitHub limitation); the cosign signatures and the buildx SBOM/provenance are
  (#162, #163).

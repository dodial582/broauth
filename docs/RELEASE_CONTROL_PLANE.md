# Release control plane

Task 020 implements local source and local falsification evidence. It is not a
completed BroAuth release. Historical Task-016 partial artifacts recorded in
[evidence/task017-failed-release.json](evidence/task017-failed-release.json) remain
untouched; they must never be adopted as a new completed set.

## Deliberate admission and token boundary

Only an explicit `workflow_dispatch` of `.github/workflows/release.yml` from main
can publish. PRs, ordinary main CI and Git tag pushes cannot trigger it. Edge
requires an exact current-main source SHA. Version requires an existing
`v<semver>` Git tag pointing to the exact source, reachable from current main.
No Git tag or GitHub Release is created. Both channels require successful
main-push CI for the exact source and all fourteen reviewed CI job identities.
Admission is repeated before and after image-alias promotion. API errors and
unknown state fail closed. No tenant/authentication/signer authorization change
belongs to this control plane.

| Job | Token scopes beyond implicit metadata read |
|---|---|
| gate | contents read, actions read |
| images | contents read, packages write |
| publish | contents read, packages write, id-token write |
| smoke | contents read, packages read |
| qualify | contents read, actions read, packages read |
| finalize / promote | contents read, actions read, packages write, id-token write |

CI stays read-only. Its local registry test uses a disposable local key and
loopback-only registry, without OIDC or GHCR mutation. Every external Action is
pinned to a full-length SHA. Runtime/destructive release tests additionally refuse
to run outside an explicit main dispatch on an ephemeral GitHub-hosted runner.

## One versioned durable format

[release/release-set-v1.schema.json](../release/release-set-v1.schema.json) describes
`broauth.release-set`, schema version 1. [scripts/release_set.py](../scripts/release_set.py)
enforces its cross-field, signature, subject, evidence and channel policy.
Internal staged/candidate JSON is not this public completion format.

The signed payload binds repository name and numeric ID; source commit and Git
tree; channel and optional semantic version; producer and completion workflow
paths, main refs, commit SHAs, Git blob SHAs, explicit trigger, run IDs/attempts;
qualified exact-source CI run/attempt; UTC timestamp; six component repositories
and final index digests; both runtime, attestation, SPDX and SLSA statement
digests/subjects; signature policy/result; and compact evidence records.
Version completion also binds the immutable parent edge release-set digest.

The six components are server, signer, DKG setup, admin setup, admin disable-user
and Patroni. A component is identified by its fully qualified repository and
`sha256:` digest, never a mutable tag. OCI Git tree/blob identities use Git SHA-1
object IDs; registry content uses SHA-256. No SLSA level is claimed.

## Dedicated OCI artifact and signing order

The dedicated namespace is `ghcr.io/dodial582/broauth-release-set`. It represents
all six components and is not attached to an arbitrarily selected image.
The artifact is an OCI image manifest with vendor artifact/layer media type
`application/vnd.broauth.release-set.v1+json`, an empty JSON configuration, and
one canonical JSON layer. Compact evidence is embedded and independently hashed.
The returned OCI manifest digest is part of release identity.

Completion sequence:

1. Qualify every required component class before image-alias writes.
2. Promote only verified immutable indexes; repeat source/tag/CI admission.
3. Construct final canonical release-set JSON.
4. Upload JSON/config blobs and the OCI manifest by content digest.
5. Keylessly sign the immutable OCI artifact digest with pinned Cosign v2.5.2.
6. Verify its registry signature, pull by digest, hash/parse the exact layer,
   and reverify metadata, all component signatures/content and evidence policy.
7. Create a source/channel/version discovery locator only after this readback.
   Existing locators are refused; they are never overwritten.
8. Report the immutable OCI reference. Upload an Actions convenience copy.

The JSON contains no self-signature or its own OCI envelope digest, avoiding
signature circularity. Registry upload, signing, verification or readback errors
prevent successful completion. Discovery locators are `edge-<source-sha>` and
`version-<semver>`; consumers resolve them to a digest and verify that digest.
Locators/aliases are discovery, never a trust anchor. The workflow refuses
conflicting destinations, but the registry offers no compare-and-swap guarantee
against independent external writers.

OCI format references: [manifest artifact guidance](https://github.com/opencontainers/image-spec/blob/main/manifest.md)
and [Distribution upload protocol](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md).

## What signatures prove and what is independently correlated

Cosign verifies the exact certificate SAN identity
`https://github.com/dodial582/broauth/.github/workflows/release.yml@refs/heads/main`,
GitHub OIDC issuer, repository, main ref, `workflow_dispatch` trigger and producer
workflow SHA. These are supported v2.5.2 certificate flags, not invented claims.
A first identity-constrained verification precedes payload parsing; a second
verification adds the parsed-and-validated completion workflow SHA.
Image signatures constrain the original source/build workflow SHA separately.

Numeric repository ID, source Git tree, workflow Git blob, run ID/attempt,
exact-source successful CI/job set and version tag target are independent GitHub
API correlations of signed metadata. They are not described as additional
certificate predicates. Producer overall workflow status is not completion truth:
a later convenience-upload failure or cancellation cannot erase a valid signed
set with all native evidence. The separate qualified CI run must still succeed.
Unavailable API correlation is refused, not converted to
PASS. Run metadata/API availability remains a verification dependency; expiring
Actions completion artifacts and huge retained Actions logs do not.

BuildKit uses the immutable remote Git context and SLSA provenance v1. For each
runtime, the verifier requires the provenance subject to equal its runtime
manifest digest, with the expected Git repository and resolved exact source SHA.
SPDX subject binding is also mandatory. Every index/manifest/config/statement is
hashed against its descriptor. OCI source labels alone and signature-object
existence alone cannot pass. The verified signed index binds its content-addressed
runtime and attestation graph. GitHub private artifact-attestation entitlements
are not required.

Primary references: [Cosign verification](https://docs.sigstore.dev/cosign/verifying/verify/),
[v2.5.2 certificate options](https://github.com/sigstore/cosign/blob/v2.5.2/cmd/cosign/cli/options/certificate.go),
[BuildKit provenance fields](https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md).

## Independent component evidence classes

[release/evidence-policy.json](../release/evidence-policy.json) is the policy.
Each component records ARTIFACT_INTEGRITY, STARTUP_SMOKE, BEHAVIORAL_SMOKE and
HA_OR_FAILURE_QUALIFICATION independently. A requirement is REQUIRED or
NOT_REQUIRED_WITH_REASON. Outcomes are PASS, FAIL, REQUIRED (pending), or
NOT_REQUIRED_WITH_REASON. Pending, unknown, missing or failed required evidence
cannot complete a set. An optional class cannot silently claim PASS.

All six require signed/bound artifact integrity on both native architectures.
All six require actual candidate startup or job execution on both architectures.

| Component | Required behavior | HA/failure qualification |
|---|---|---|
| server | Real OPAQUE register/login, DPoP /me, OIDC code/PKCE, ID-token/JWKS verification | Outside lightweight component smoke; security CI is independently required |
| signer | Threshold-signed issued token verified against live JWKS | Same separate security CI boundary |
| DKG setup | Fresh ceremony consumed by signers/server | Same separate security CI boundary |
| admin setup | Explicit admin profile; one complete owner-only credential file set per invocation; repeat creates a distinct operator without overwriting the first; credential accepted by real admin API | Not a lightweight failure drill |
| admin disable-user | Execute candidate helper, require HTTP 202 despite its zero-exit-on-HTTP-error semantics; real DB disabled state, prior-session rejection, correct-password login rejected as account_disabled/403, unaffected control authenticates | Not a lightweight failure drill |
| Patroni | Operational leader, two replicas and application SQL connection are startup evidence; separate behavioral class not required with reason | Edge: no HA claim. Every version: dedicated qualification required |

Correction to Task 017 documentation: default Compose did **not** execute admin
setup because it is profile-gated. The new smoke explicitly runs its profile/job
from the candidate digest twice. Existing product behavior is **not globally
idempotent**: each invocation creates a new operator, rather than refusing an
existing one. The smoke verifies exactly that source-defined behavior.

The smoke uses the existing three-node Patroni/etcd deployment configuration and
pinned dependency images, not a weakened single-node configuration. It verifies
Docker's executed native configuration digest against the verified runtime
manifest and checks candidate container identities. An admin helper is not
credited with success merely because its process returns zero.

## Dedicated version HA gate

Every version requires both native architecture qualification reports for the
exact previously verified component digests. Restricting this gate to Patroni
byte changes would miss coordinator/database interaction changes and the
repository's acknowledged-write/authentication promises. Edge admission makes no
HA claim; HA-capable deployments still need deployment-specific qualification.

The separate `qualify` job invokes the existing failover drill in guarded,
digest-only mode, without rebuilding images. It asserts a working leader and two
healthy replicas before failure; kills the primary under acknowledged write and
real OPAQUE/DPoP traffic; requires a different available primary, writes before
and after failure, zero missing acknowledged writes, post-failure login and
old-primary replica rejoin. It records authentication success/failure counts
through the observation window. Lightweight smoke does not substitute for this.
These are finite observed test outcomes, not a universal HA or durability proof.

## Compact durable evidence

Each embedded report identifies component, final index and native runtime digest,
architecture, evidence class, exact tested invariant list, native exit, outcome,
UTC timestamp, runner architecture and compact details. Its canonical bytes have
a SHA-256 hash checked by consumers. HA details include the native drill verdict,
leader identities, acknowledgement/loss and authentication counts and rejoin
result. No tokens, passwords, credential files/private-key bytes or huge logs are
included. Admin file hashes are compared only inside the smoke process and are
not archived. Actions URLs may remain convenience evidence.

## Consumer verification and version promotion

One fail-closed command verifies registry signatures, digest/layer bytes, schema,
source/workflow/repository/CI expectations, all six signatures and SBOM/provenance
subjects, native class reports and channel/version semantics:

```sh
python3 scripts/release_set.py verify \
  --reference ghcr.io/dodial582/broauth-release-set@sha256:<oci-digest> \
  --source <exact-source-sha> --channel edge --output /tmp/verified-release.json
```

Private reads need the documented GH_TOKEN/GITHUB_ACTOR registry/API context and
pinned Cosign. Verification performs no publication. Verification can also emit `--compose-output /tmp/verified-compose.yml`; it
writes only verified component digests and does not deploy. Add `--ha-deployment`
only for a qualified version set; unqualified edge HA deployment is refused.
Version verification adds `--channel version --version <semver>`. Version promotion resolves and verifies
the durable edge locator, then uses only those immutable indexes. It requires
current dedicated HA qualification, exact existing Git-tag target and all
per-component evidence before any version alias write. Different existing image
or release-set destinations fail; identical image aliases need no write.
Promotion performs no image rebuild or image re-signing; only the new release-set
OCI artifact is signed by the current completion workflow.

Actions completion artifacts remain secondary debugging copies with requested
90-day retention. Their expiration does not prevent durable discovery or version
promotion. The verifier never requests/downloads an Actions completion artifact.

## Atomicity, retention and recovery

GHCR has no transaction across six repositories. Build success, candidate
publication, artifact integrity, startup, behavior and HA qualification are
separate states. Only a **valid signed release-set verified by digest** declares
the set complete. Everything before that is candidate/partial state, including
already written image aliases. `release-attack.sh` requires the completed set
and generates a verified digest override before startup. The published-image
mode of `pg-ha-failover-drill.sh` additionally requires a completed version set
with dedicated HA evidence; its old tag-only mode is refused. The standalone
legacy `docker-compose.release.yml` alias template is not a completion verifier:
use `release_set.py verify --compose-output` instead. Other consumer/deployment
integrations must use this verifier before treating a set as released.

Registry retention must preserve completed OCI digests, layers and signatures.
Actions expiration cannot erase this record, but registry deletion/account loss
can. Future defense in depth: mirror the exact completed digest and compact
bundle into versioned retention-locked object storage. No second provider or WORM
mirror is introduced here; perpetual availability is not claimed.

## Local versus remote proof

`check-release-evidence-tests.py` requires native, non-skipped executions of the
release-control, release-set and component completeness harnesses. Fixtures
falsify missing/tampered identities, digests, signatures, classes and HA claims.
`test-release-local-oci.py` performs actual local Distribution push/readback and
Cosign v2.5.2 digest signing/verification: unsigned/tampered artifacts return
native nonzero. Its disposable key does not prove GitHub/Fulcio producer identity;
component signatures/GitHub metadata are transport fixtures in that local test.
Production has no local-key verification bypass.

Actual GHCR artifact compatibility, live keyless identity verification, both
architecture candidate runtime smokes and the new dedicated HA job require later
explicit authorization. No Task-020 release, package mutation, Git tag, dispatch,
deployment, settings change or production-readiness claim follows from local
source/test success.

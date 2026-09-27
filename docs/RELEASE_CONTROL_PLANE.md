# Release control plane

This is the local Task 017 source contract, not evidence of a completed release.
The failed historical run is recorded in
[`evidence/task017-failed-release.json`](evidence/task017-failed-release.json).
Its twelve untagged platform indexes are **PARTIAL_UNSIGNED_BUILD_EVIDENCE**.
Their build-attached SBOM/provenance does not make them a signed, smoke-tested
six-component release. No repair, dispatch, registry mutation or billing change
was performed while preparing this patch.

## Deliberate publication

Normal pull requests, main pushes and tag pushes validate code and never trigger
this release workflow. `.github/workflows/release.yml` accepts only a deliberate
`workflow_dispatch` **from main**, with these inputs:

| Input | Edge channel | Version channel |
|---|---|---|
| `source_sha` | Full lowercase 40-hex current main tip | Full lowercase 40-hex target of an existing version Git tag |
| `channel` | `edge` | `version` |
| `version_tag` | Empty | Existing `v<semver>` tag, including supported prerelease suffixes |

The channel name `edge` means the deliberate development publication path. It
creates immutable `sha-<commit>` tags; **it never moves the legacy `edge` aliases**.
Version publication is also dispatched from main, so an old tagged workflow
cannot acquire release privileges merely because someone pushes its tag. The
workflow never creates or moves a Git tag or creates a GitHub Release.

`scripts/release_gate.py` reads GitHub's API and requires expected repository
identity/default branch, an exact existing source commit, main ancestry, and an
unchanged current workflow-main SHA. Edge requires source == workflow SHA ==
current main. Version peels annotated tags to an exact commit and requires tag
target == requested source, reachable from current main.

Both paths must require a **main-push CI run for exactly that source**, from the
expected repository and CI workflow. Every job must be completed/successful;
each of the fourteen required CI job prefixes must occur exactly once. A PR run,
docs-only skipped run, missing job, duplicate required job or older successful
source cannot satisfy admission. Required-job names are deliberately coupled to
CI's reviewed graph: a rename must update the policy and tests.

Admission is repeated before and after customer tag promotion. A concurrent main
or Git-tag move refuses completion. API/network/authentication failures must refuse admission; an unavailable
response cannot satisfy the policy.

## One component inventory

`release/components.json` defines all six component image names, Dockerfiles and
Compose smoke service mappings. Build and signing matrices derive from the gate's
inventory outputs; verification, content policy, Compose override and promotion
read the same inventory. No parallel four-component verification loop remains.

Both native architectures build each component. Both smoke jobs cryptographically
verify **all six final index digests**, each runtime platform, and every bound
SBOM/provenance statement. The single-node runtime flow executes the server,
three signers, DKG and admin setup. `broauth-admin-disable-user` and
`broauth-patroni` receive signature/content verification on both smoke runners;
the quickstart does not exercise the disable-user operation or Patroni HA runtime.
Those functional paths remain separate tests, not claimed as release smoke.

## Authenticated immutable content

Builds use the immutable remote Git context `https://github.com/dodial582/broauth.git#<source>`.
BuildKit resolves the context commit itself. The verifier checks the SLSA v1
`buildDefinition.externalParameters.configSource` repository URI and `sha1`
digest against the requested source. Local-context VCS hints or an OCI source
label alone cannot pass. See [BuildKit's field definitions](https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md).

Buildx is selected as `v0.37.1`; BuildKit `v0.33.0` and the official
`docker/buildkit-syft-scanner:stable-1` SBOM generator are selected by exact
multi-platform registry digests resolved on 2026-09-27. These tool/image selections
have official upstream release/registry metadata; independent image signature
verification is not claimed. Buildx's version download remains a bootstrap
dependency, not a new external Actions reference. Cosign `v2.5.2` matches the
pinned v3 installer's hash-checked bootstrap.

After both architecture builds, a run/attempt-scoped `candidate-<run>-<attempt>`
index is created. Cosign keylessly signs its immutable index and descendants.
Verification requires the exact certificate identity:

```text
https://github.com/dodial582/broauth/.github/workflows/release.yml@refs/heads/main
```

It additionally constrains issuer `https://token.actions.githubusercontent.com`,
repository `dodial582/broauth`, ref `refs/heads/main`, trigger `workflow_dispatch`,
and producer workflow SHA. See [Sigstore verification policy](https://docs.sigstore.dev/cosign/verifying/verify/).
Signature existence alone is insufficient. Verification failure prevents smoke
and completion. The signed index transitively binds the content-addressed runtime
and attestation descriptors; every fetched manifest/config/statement is hashed
against its descriptor. SPDX and SLSA statement subjects must equal their runtime
manifest digest. Both architectures and exactly one SBOM/provenance pair per
runtime are mandatory. The verifier records all their immutable digests.

No GitHub artifact-attestation service is required. Its former action and
`attestations: write` privilege are removed. BuildKit attached statements are
authenticated transitively by the verified signed index, not described as
GitHub-issued build attestations or an independently certified SLSA level.

## Completion and partial failure

GHCR does not provide a transaction across six image repositories. The workflow
serializes its own publication runs, checks all destination tags before its first
customer-tag write, never overwrites a different existing digest, and checks every
resulting tag's digest. Existing identical tags need no write. There is still a
check/write race against external registry writers; immutable tag policy here is
workflow-enforced, not a claim of registry-side locks or compare-and-swap.

Customer tag writes occur **after all six index signatures, SBOM/provenance
verification, and both native runtime smokes**. No mutable `edge` alias is written.
If one tag write fails, some already-verified source/version tags may exist, but
they do not declare a completed set. The sole completion marker is a signed
`release-set.json` plus Sigstore bundle, uploaded in the final unconditional step
as `complete-edge-release-set` or `complete-version-release-set`, on a successful
main dispatch. A consumer must use the authenticated completion set and its
digests; merely finding six tags, one tag, or an old edge alias is insufficient.

| Failure | Preserved possible state | Completion |
|---|---|---|
| One architecture/component build | Other untagged platform evidence | Refused |
| Candidate join/publish/signature | Some run-scoped candidates or signatures | Refused |
| Missing/bad SBOM/provenance | Candidate evidence | Refused |
| Either smoke architecture | Verified candidate evidence | Refused |
| Source/tag changed during publication | Possibly already verified immutable tags | Refused |
| Promotion halfway or digest changed | Some verified tags; no successful completion proof | Refused |
| Completion signing/verification/upload | Verified tags; absent or failed-run marker | Refused |

The verifier's version path discovers only a **successful exact-source main
dispatch** with a nonexpired `complete-edge-release-set`. It verifies the blob's
signature before parsing/trusting it, checks source/producer/run/smoke completeness,
and reverifies all six immutable indexes and bound statements. Promotion uses
only those digests, never a moving `sha-`/`edge` tag, never rebuilds, and never
resigns images. The version completion blob is signed by the current main workflow
SHA; image producer workflow SHA remains the original exact-source edge SHA.

Actions artifacts have 90-day requested retention, subject to repository policy.
Expiration blocks version promotion. Preserve authenticated completion bundles
externally before expiry if long-term promotion/recovery is required; this patch
does not implement an external archive or claim perpetual availability.

## Token scope and trust limits

| Job | Token permissions | Why |
|---|---|---|
| gate | contents read, actions read | Source, tag, lineage and exact CI reads |
| images | contents read, packages write | Private Git context and push-by-digest platform export |
| publish | contents read, packages write, id-token write | Run-scoped indexes and keyless image signatures |
| smoke | contents read, packages read | Pull/verify immutable artifacts and isolated runtime smoke |
| finalize | contents read, actions read, packages write, id-token write | Recheck admission, immutable source tags, signed completion |
| promote | contents read, actions read, packages write, id-token write | Read authenticated completion, version tags, sign completion only |

No release job has issue-write or attestation-write permission. CI retains its
read-only contents default and receives no registry/OIDC write privilege. Release
contains no `workflow_run`; data artifacts consumed by edge jobs originate only
from that deliberate run. Version consumes authenticated nonexecutable completion
data from a successful main dispatch, never PR code or workflow-run artifacts.

This removes automatic publication and pins external action code. It does not
prevent an authorized writer from changing an incompletely protected main
workflow or a privileged repository administrator from bypassing policy. Required
checks/reviews and effective branch protection remain separate live controls.

## Local proof and remaining live proof

`scripts/check-action-pins.py`, its regression harness, and the bounded workflow
graph guard are wired into the existing read-only CI guard job; this new
wiring has not yet run remotely. `scripts/test-release-control.py`
uses offline API/OCI/command fixtures, with known-bad cases including each missing
component, changed source/tag, missing/skipped/duplicate CI, wrong producer,
signature failure, content hash mismatch, unbound subjects and partial promotion.
It never signs or publishes actual BroAuth artifacts. `actionlint` separately
validates the full YAML/Actions syntax; the bounded guard rejects unsupported
security syntax rather than pretending to be a general YAML parser.

New CI/action versions, native builds, real BuildKit SLSA v1 output, all-six live
keyless signing, smoke, immutable tag copying, and bundle verification have not
executed on this unpushed branch. Local fixture success is not a successful release.
The failed historical publication remains untouched, billing is unresolved, and
no production-readiness claim follows from this source patch.

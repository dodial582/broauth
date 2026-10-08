# Live engineering status — 2026-09-24

This is a working-tree checkpoint, not a release or a production readiness
claim. Re-run the commands before relying on it after any source change.

## Identity and CI

- **FACT:** local `main` and `origin/main` resolve to
  `b87023d6b0b75444dd4cdd411dfd1a71285c6487` (`git rev-parse HEAD`,
  `git ls-remote origin refs/heads/main`, 2026-09-24). The repository is
  `dodial582/broauth`, private (`gh api repos/dodial582/broauth`).
- **LIVE EVIDENCE:** CI run `35919188704` for this exact HEAD failed at the
  verifier regression guard; its cargo test step passed. Release run
  `35922951558` for this HEAD was skipped (`gh run view`, `gh run list`).
  Local changes to the verifier tooling remain uncommitted, so remote CI has
  not validated them.
- **FACT:** an unrelated `.vscode/launch.json` is staged. Keep it separate
  from security patches (`git status --short --branch`).

## New source findings and changes in this working tree

- **SOURCE + TEST EVIDENCE:** `broauth-signer/src/routes/sign.rs` accepts an
  authenticated coordinator's `SigningPackage` without independently
  authorizing its message. The existing
  `signing_ceremony_over_http_produces_a_verifiable_signature` test signs
  arbitrary test bytes and passed. FROST threshold protection alone does
  not stop a compromised coordinator from obtaining an unauthorized group
  signature. Signer authorization remains a production blocker.
- **SOURCE + TEST EVIDENCE:** concurrent first startups previously generated
  different RS256 keys and could overwrite the shared ciphertext. The new
  concurrent RSA test failed on the old code (`/tmp/broauth-rsa-race-red.log`).
  OPAQUE configuration had the same publication race; replacing its new
  atomic publication call with `fs::write` made the concurrency test fail
  (`/tmp/broauth-opaque-mutation-red.log`). Both now publish one encrypted
  file without replacement through `broauth-durable-file`, then reload the
  winner. Read errors other than NotFound fail closed. These tests cover
  concurrent threads on one shared filesystem; they do not prove network
  filesystem durability or multi-node failover.
- **SOURCE + TEST EVIDENCE:** a trusted proxy that appended the actual client
  to client-supplied XFF previously let the client choose the leftmost rate
  limit bucket (`/tmp/broauth-xff-red.log`). The resolver now walks from the
  direct trusted peer backward through explicit IP/CIDR proxy networks and
  uses the nearest untrusted hop. It falls back to the direct peer bucket
  on duplicate headers or a malformed hop on the right-hand path. The full
  router plus PostgreSQL regression test
  passed, failed when the traversal was deliberately reversed, and passed
  again after restoration (`/tmp/broauth-xff-integration-*.log`). The proxy
  must append the source address it observed or overwrite XFF.
- **SOURCE + TEST EVIDENCE:** a validly signed DPoP proof with `iat = 2^63`
  panicked the debug server in `verify_fresh_dpop_proof` before it could
  reject the proof (`/tmp/broauth-dpop-iat-red.log`). Checked conversion and
  subtraction now return the normal unauthorized response; the same
  database-backed router test passed (`/tmp/broauth-dpop-iat-green.log`).
- **SOURCE + TEST EVIDENCE:** a repeated signer `/sign/round1` with the same
  pending `ceremony_id` replaced the first single-use nonce pair, invalidating
  its already returned commitment. Unit and HTTP tests failed on the old
  behavior and on a deliberately disabled duplicate check. The signer now
  returns `409 duplicate_ceremony` while keeping the first commitment; the
  HTTP test completes a valid threshold signature after the rejected retry
  (`/tmp/broauth-signer-duplicate-*.log`). This is pending-ceremony safety,
  not a durable replay defense or independent signer authorization.
- **SOURCE EVIDENCE:** `BROAUTH_SIGNING_ALG=RS256` still holds the entire RSA
  private key in the coordinator process (`rsa_signing.rs`, `config.rs`). It
  is opt-in and does not have FROST's threshold trust boundary.
- **SOURCE EVIDENCE:** `broauth-opaque` uses `opaque-ke` 4.0.1 with
  Ristretto255, SHA-512, TripleDH, and Argon2 (`Cargo.lock`,
  `crates/broauth-opaque/src/cipher_suite.rs`). This identifies the
  implementation; it does not establish RFC 9807 vector parity. The RFC's
  published appendix vectors use the identity KSF, whereas BroAuth chooses
  Argon2, so direct byte equality with those vectors is not a valid test of
  BroAuth's configured suite (see
  [RFC 9807 Appendix C](https://www.rfc-editor.org/rfc/rfc9807.html#appendix-C)).

## Executed gates

- **TEST EVIDENCE:** `SQLX_OFFLINE=true CARGO_BUILD_JOBS=2
  CARGO_INCREMENTAL=0 cargo test --workspace` against disposable SQLx
  databases on the running local PostgreSQL container exited 0: 288 passed,
  0 failed, 38 ignored, 82 suite summaries. Full log:
  `/tmp/broauth-workspace-test-signer-final.log`. This run includes the final
  proxy parser, database-backed spoof regression, DPoP timestamp repair, and
  duplicate pending signer ceremony regression.
- **TEST EVIDENCE:** `SQLX_OFFLINE=true cargo clippy --workspace
  --all-targets -- -D warnings` and `cargo fmt --all -- --check` passed
  on the final Rust source (`/tmp/broauth-signer-final-clippy.log`,
  `/tmp/broauth-final-fmt.log`). Current project static guards and `cargo deny
  check` also exited 0; their logs are under `/tmp/broauth-guard-*.log` and
  `/tmp/broauth-deny-current.log`. The secret guard passed with output
  intentionally suppressed to avoid printing any suspected value.
- **TEST EVIDENCE:** the SDK build, its no-server origin-isolation suite,
  wasm32 clippy, `wasm-pack test --headless --chrome`, and
  `scripts/build-wasm.sh --check` all exited 0 on this working tree. Logs:
  `/tmp/broauth-sdk_build.log`, `/tmp/broauth-sdk_origin.log`,
  `/tmp/broauth-wasm_clippy.log`, `/tmp/broauth-wasm-browser-test.log`, and
  `/tmp/broauth-wasm-bundle-check.log`.
- **TEST EVIDENCE:** `cargo build --workspace` exited 0, then the three
  dedicated production-critical ignored suites used by CI ran: Byzantine
  signers 2/2 and mid-ceremony failure 2/2 against disposable SQLx test
  databases, plus separate OS processes 1/1. The last test deliberately
  connects to the running local development database and leaves a uniquely
  named test registration there; it does not use `#[sqlx::test]`. Logs:
  `/tmp/broauth-build-for-ignored.log` and
  `/tmp/broauth-ignored-*.log`. The other 33 ignored tests were not
  promoted to a blanket pass by these five results.
- **BLOCKED THEN RECOVERED:** an earlier workspace attempt stopped during
  compilation with `No space left on device`, not a test assertion failure
  (`/tmp/broauth-workspace-test-current.log`). `cargo clean -p
  broauth-server` removed 88.3 GiB of ignored, rebuildable package artifacts;
  no tracked file or Docker volume was removed. The rerun above passed.

## Unproven production gates

The modified binary has not been built into an image or exercised through a
real ingress. The Kubernetes base still has `TRUSTED_PROXY_IPS` empty and
pins older image digests; its earlier kind result does not validate this
patch. **LIVE EVIDENCE:** all three pinned BroAuth digests under
`ghcr.io/reasonable582-collab` returned `not found` from authenticated
`docker buildx imagetools inspect` with that owner's stored credentials.
`gh api users/reasonable582-collab/packages/container/broauth-server/versions`
also returned 404. In the current owner namespace,
`ghcr.io/dodial582/broauth-server:sha-1d902a021bdd93595342d5d0b27c13c12303a232`
resolved to an index with Linux amd64 and arm64 images, but it is an older
source commit and is not evidence for the current working tree. A GitHub
Release named `v1.0.0-RC1` exists, while the same tag under the current
owner's GHCR server/signer/DKG packages returned `not found` on this check.
Do not re-point Kubernetes by changing the owner string alone.

The most recent Release workflow marked `success` for source
`4616277e86ae52790cbef04eec5bad5cc0d3981f` (run `35842370095`), but
its image build, publish, promotion, and smoke jobs were all **skipped**;
the conclusion is not a release artifact verdict. Run `35841544258` for
`1d902a021bdd93595342d5d0b27c13c12303a232` actually completed its
build/publish/smoke jobs and produced the current owner's `sha-1d902…` images.

Source-to-image provenance for a current release, an
external OIDC conformance run, independent OPAQUE interoperability, a
production-like PostgreSQL HA/PITR drill, a saturation/soak envelope, and an
external security audit are not established by this checkpoint. The repo is
not production-ready.

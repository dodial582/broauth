# GitHub Actions pin provenance

Verified on 2026-09-26 for the release-control hardening branch. Every SHA below
was resolved independently from the named upstream repository's Git ref and
commit API. Each commit exists in that repository, has GitHub `verified: true`
commit-signature metadata, and contains `action.yml`. For published releases,
the versioned release tag and the former moving major tag resolved to the same
commit. This is evidence for selecting the action code; the 40-character SHA in
the workflows is the actual immutable selector.

| Upstream action | Intended release/ref | Pinned commit | Upstream evidence |
|---|---|---|---|
| `actions/attest-build-provenance` | `v2.4.0` (`v2`) | `actions/attest-build-provenance@e8998f949152b193b063cb0ec769d69d929409be` | [release](https://github.com/actions/attest-build-provenance/releases/tag/v2.4.0) |
| `actions/checkout` | `v7.0.1` (`v7`) | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | [release](https://github.com/actions/checkout/releases/tag/v7.0.1) |
| `actions/download-artifact` | `v4.3.0` (`v4`) | `actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093` | [release](https://github.com/actions/download-artifact/releases/tag/v4.3.0) |
| `actions/setup-node` | `v4.4.0` (`v4`) | `actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020` | [release](https://github.com/actions/setup-node/releases/tag/v4.4.0) |
| `actions/upload-artifact` | `v4.6.2` (`v4`) | `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` | [release](https://github.com/actions/upload-artifact/releases/tag/v4.6.2) |
| `docker/build-push-action` | `v6.19.2` (`v6`) | `docker/build-push-action@10e90e3645eae34f1e60eeb005ba3a3d33f178e8` | [release](https://github.com/docker/build-push-action/releases/tag/v6.19.2) |
| `docker/login-action` | `v3.7.0` (`v3`) | `docker/login-action@c94ce9fb468520275223c153574b00df6fe4bcc9` | [release](https://github.com/docker/login-action/releases/tag/v3.7.0) |
| `docker/metadata-action` | `v5.10.0` (`v5`) | `docker/metadata-action@c299e40c65443455700f0fdfc63efafe5b349051` | [release](https://github.com/docker/metadata-action/releases/tag/v5.10.0) |
| `docker/setup-buildx-action` | `v3.12.0` (`v3`) | `docker/setup-buildx-action@8d2750c68a42422c14e847fe6c8ac0403b4cbd6f` | [release](https://github.com/docker/setup-buildx-action/releases/tag/v3.12.0) |
| `dtolnay/rust-toolchain` | signed `master` branch snapshot; `v1` ref currently agrees | `dtolnay/rust-toolchain@02cb101ec7c40f2c49e1d9714d64511d8e1b74de` | [commit](https://github.com/dtolnay/rust-toolchain/commit/02cb101ec7c40f2c49e1d9714d64511d8e1b74de) |
| `dtolnay/rust-toolchain` | signed `nightly` branch snapshot; no published release | `dtolnay/rust-toolchain@be39649afda95dbf70f87cce95f68b8d5797b296` | [commit](https://github.com/dtolnay/rust-toolchain/commit/be39649afda95dbf70f87cce95f68b8d5797b296) |
| `sigstore/cosign-installer` | `v3.9.1` (`v3`) | `sigstore/cosign-installer@398d4b0eeef1380460a10c8013a76f728fb906ac` | [release](https://github.com/sigstore/cosign-installer/releases/tag/v3.9.1) |

`dtolnay/rust-toolchain`'s `master` action code receives the explicit Rust
`1.98.1` toolchain input from release-critical CI jobs. The `nightly` action
snapshot itself defaults its toolchain input to `nightly`; the fuzz job's
`cargo +nightly` commands and the source-of-truth comment in
`rust-toolchain.toml` show that a moving nightly compiler is intentional.
Pinning action code does not change either compiler selection. A dated nightly
would be a separate, tested compiler change.

The `nightly` branch has no versioned release, so its evidence is limited to
its upstream branch ref, verified commit, and action manifest. The commit
signature status comes from GitHub's API; it was not independently reverified
with an upstream signing key. All refs should be re-audited when updated.

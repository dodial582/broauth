#!/usr/bin/env bash
# One Rust toolchain, and no floating base images, for everything that builds
# or tests a release.
#
# Why this exists, specifically
# ----------------------------
# At RC1, CI ran `cargo test` on whatever `dtolnay/rust-toolchain@stable`
# resolved to (rustc 1.98.1 on 2026-09-21) while the shipped binaries were
# built in `rust:1.98.0-bookworm`; and every runtime stage used
# `debian:bookworm-slim` by tag, so rebuilding identical source produced
# different images as the tag moved (docs/DESIGN_DELTA.md #175).
#
# Rules:
#   1. rust-toolchain.toml sets `channel = "<X.Y.Z>"` - an exact version.
#   2. Every `dtolnay/rust-toolchain` step in .github/workflows names that
#      version through its explicit toolchain input. Action code is separately
#      pinned by check-action-pins.py. Only fuzz may request a date-pinned
#      nightly (`nightly-YYYY-MM-DD`); the floating `nightly` channel is refused.
#   3. Every Dockerfile `FROM rust:...` uses `rust:<X.Y.Z>-...`.
#   4. Every Dockerfile `FROM` (other than a named build stage) is pinned by
#      `@sha256:` digest.
# Run shape: fails if it finds no workflow toolchain step or no Dockerfile.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

exec python3 - <<'PY'
import glob, re, sys

fail = []
m = re.search(r'^\s*channel\s*=\s*"(\d+\.\d+\.\d+)"\s*$',
              open("rust-toolchain.toml").read(), re.M)
if not m:
    sys.exit('FAIL: rust-toolchain.toml must set channel = "<X.Y.Z>" (an exact version)')
want = m.group(1)

steps = 0
for wf in sorted(glob.glob(".github/workflows/*.yml")):
    lines = open(wf).read().split("\n")
    job = None
    for i, line in enumerate(lines):
        j = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if j:
            job = j.group(1)
        u = re.search(r"uses:\s*dtolnay/rust-toolchain@(\S+)", line)
        if not u:
            continue
        steps += 1
        ref = u.group(1)
        where = f"{wf}:{i + 1} (job {job})"
        block = "\n".join(lines[i + 1:i + 6])
        t = re.search(r'toolchain:\s*"?([0-9A-Za-z.\-]+)"?', block)
        got = t.group(1) if t else ref
        if job == "fuzz" and re.fullmatch(r"nightly-\d{4}-\d{2}-\d{2}", got):
            continue
        if got != want:
            fail.append(f"{where}: toolchain {got!r}, rust-toolchain.toml says {want!r}")

dockerfiles = sorted(glob.glob("docker/*.Dockerfile") + glob.glob("docker/*/Dockerfile"))
stages = set()
for df in dockerfiles:
    for i, line in enumerate(open(df).read().split("\n")):
        f = re.match(r"^FROM\s+(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
        if not f:
            continue
        image, stage = f.group(1), f.group(2)
        if stage:
            stages.add(stage)
        where = f"{df}:{i + 1}"
        if image in stages:
            continue
        if "@sha256:" not in image:
            fail.append(f"{where}: {image} is not pinned by digest")
        r = re.match(r"rust:(\d+\.\d+\.\d+)-", image)
        if image.startswith("rust:") and (not r or r.group(1) != want):
            fail.append(f"{where}: {image.split('@')[0]}, rust-toolchain.toml says {want}")

if steps == 0 or not dockerfiles:
    fail.append(f"vacuous scan: {steps} workflow toolchain steps, {len(dockerfiles)} Dockerfiles")
for f in fail:
    print("FAIL: " + f, file=sys.stderr)
if fail:
    sys.exit(1)
print(f"==> OK: toolchain {want} in {steps} workflow steps (date-pinned nightly only for fuzz) and every "
      f"rust builder; every FROM in {len(dockerfiles)} Dockerfiles pinned by digest")
PY

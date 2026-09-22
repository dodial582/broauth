#!/usr/bin/env bash
# Builds broauth-web (the browser login page's OPAQUE/DPoP wasm module) into
# the two places it is consumed, from one command, and can verify that what
# is committed still matches a fresh build.
#
#   ./scripts/build-wasm.sh           rebuild both copies in place
#   ./scripts/build-wasm.sh --check   fail if either committed copy has drifted
#
# WHY THIS EXISTS
# ---------------
# This artifact is consumed from two paths:
#
#   crates/broauth-web/static/pkg   served by broauth-server at
#                                   /v1/oidc/login/pkg/* - the login page AND
#                                   the admin console both load it from here
#   sdk/broauth-client/vendor       shipped inside the @broauth/client npm
#                                   package (its package.json `files`)
#
# Two copies of one artifact with nothing tying them together drift, and it
# is silent when they do. It already happened twice, and both times the
# failure was invisible until something reached for a missing export:
#
#   * the canonical copy was gitignored, so a fresh clone's login page 404'd
#     on its own JavaScript;
#   * the vendored copy went stale and lacked `DpopKey.fromSeed`, which
#     silently turned an admin-console security probe into a false pass -
#     the probe could not sign a DPoP proof, so every request it made was
#     rejected at the proof layer and appeared to prove credential
#     enforcement that had never actually been exercised.
#
# This script is the tie. `--check` is the enforcement, wired into CI.
#
# REPRODUCIBILITY
# ---------------
# Verified, not assumed: with the path remapping below, two builds of the
# same commit from two different directories produce a byte-identical
# .wasm. Without it the binary embeds ~33 absolute $HOME paths, so CI
# (/home/runner) could never match a developer's machine and a byte
# comparison would fail on every run - a check that cries wolf gets deleted.
# The wasm-pack version is pinned for the same reason: it selects the
# wasm-opt build that determines the final bytes.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CANONICAL="$REPO_ROOT/crates/broauth-web/static/pkg"
VENDORED="$REPO_ROOT/sdk/broauth-client/vendor"
# The three files the consumers actually load. wasm-pack also emits
# package.json/.gitignore, which are build scaffolding, not artifacts.
ARTIFACTS=(broauth_web.js broauth_web_bg.wasm broauth_web.d.ts)
WASM_PACK_VERSION="0.15.0"

source "$HOME/.cargo/env" 2>/dev/null || true

CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1

# --- one build environment, everywhere -------------------------------------
# Unless we are already inside it, the build is delegated to the same pinned
# container docker/broauth-server.Dockerfile uses. This is not belt and
# braces; it is the only way the byte comparison below can mean anything.
#
# Getting a wasm binary to be reproducible across two machines took
# eliminating, in order: 33 embedded $HOME paths; the rustup toolchain
# DIRECTORY NAME (`stable-...` vs `1.98.0-...`); and whether the `rust-src`
# component is installed, which decides between a real sysroot path and
# rustc's virtual `/rustc/<hash>/` one. That got 61,402 differing bytes down
# to 12 - and the last 12 came from the wasm-bindgen CLI itself, where a
# locally cached binary reported `0.2.127 (a579ee62b)` and walrus 0.26.4
# against the container's `0.2.127` and 0.26.5.
#
# Each of those was a separate discovery, and the next environment would
# bring its own. Pinning the environment ends the category instead of
# playing whack-a-mole with its members.
if [ "${BROAUTH_WASM_IN_CONTAINER:-0}" != "1" ]; then
    if ! command -v docker >/dev/null 2>&1; then
        echo "error: docker is required to build the wasm bundle reproducibly." >&2
        echo "       Set BROAUTH_WASM_IN_CONTAINER=1 to build natively instead," >&2
        echo "       accepting that the bytes will depend on this machine." >&2
        exit 1
    fi
    # Pinned by DIGEST, not tag. `rust:1.98-bookworm` is a moving tag: it was
    # rustc 1.98.0 when the committed bundle was built, and later became 1.98.1
    # (digest 9a73a508...). CI pulled the new image and built different bytes -
    # 331,364 against 332,392 - from an unchanged commit, while a machine with
    # the old image cached still matched. A tag cannot pin an environment.
    echo "==> Building in the pinned container (docker/broauth-server.Dockerfile, wasm-builder stage: $(grep -m1 -oE 'rust:[0-9.]+-bookworm@sha256:[0-9a-f]{8}' "$REPO_ROOT/docker/broauth-server.Dockerfile")...)"
    docker build --target wasm-builder -t broauth-wasm-builder \
        -f "$REPO_ROOT/docker/broauth-server.Dockerfile" "$REPO_ROOT" >/dev/null
    STAGING="$(mktemp -d)"; trap 'rm -rf "$STAGING"' EXIT
    CID="$(docker create broauth-wasm-builder)"
    docker cp "$CID:/build/crates/broauth-web/static/pkg/." "$STAGING/" >/dev/null
    docker rm "$CID" >/dev/null

    if [ "$CHECK" = "1" ]; then
        fail=0
        for target in "$CANONICAL" "$VENDORED"; do
            for f in "${ARTIFACTS[@]}"; do
                rel="${target#"$REPO_ROOT/"}/$f"
                if [ ! -f "$target/$f" ]; then
                    echo "DRIFT: $rel is MISSING but is required at runtime." >&2
                    fail=1
                elif ! cmp -s "$STAGING/$f" "$target/$f"; then
                    echo "DRIFT: $rel does not match a fresh build." >&2
                    printf '       committed  %8s bytes  %s\n' \
                        "$(stat -c%s "$target/$f")" "$(sha256sum "$target/$f" | cut -c1-16)" >&2
                    printf '       freshbuild %8s bytes  %s\n' \
                        "$(stat -c%s "$STAGING/$f")" "$(sha256sum "$STAGING/$f" | cut -c1-16)" >&2
                    fail=1
                fi
            done
        done
        if [ "$fail" = "1" ]; then
            echo >&2
            echo "The committed wasm bundle is out of date with its source." >&2
            echo "Run ./scripts/build-wasm.sh and commit the result." >&2
            exit 1
        fi
        echo "==> OK: both committed copies match a fresh build, byte for byte."
        exit 0
    fi

    mkdir -p "$CANONICAL" "$VENDORED"
    for f in "${ARTIFACTS[@]}"; do
        cp "$STAGING/$f" "$CANONICAL/$f"; cp "$STAGING/$f" "$VENDORED/$f"
    done
    echo "==> Done."
    for f in "${ARTIFACTS[@]}"; do
        printf '    %-22s %8s bytes  %s\n' "$f" \
            "$(stat -c%s "$CANONICAL/$f")" "$(sha256sum "$CANONICAL/$f" | cut -c1-16)"
    done
    exit 0
fi
# --- from here down: running INSIDE the pinned container -------------------

if ! command -v wasm-pack >/dev/null 2>&1 \
   || [ "$(wasm-pack --version | awk '{print $2}')" != "$WASM_PACK_VERSION" ]; then
    echo "==> Installing wasm-pack $WASM_PACK_VERSION"
    cargo install wasm-pack --version "$WASM_PACK_VERSION" --locked
fi
rustup target add wasm32-unknown-unknown >/dev/null

# Strip machine-specific absolute paths so the output depends on the source,
# not on where it was built.
# The sysroot is remapped by its real resolved path, not via RUSTUP_HOME:
# the toolchain DIRECTORY NAME is part of it and differs between
# environments that are otherwise identical - `stable-x86_64-unknown-linux-gnu`
# on a rustup machine, `1.98.0-x86_64-unknown-linux-gnu` in
# rust:1.98-bookworm. Remapping only RUSTUP_HOME leaves that name embedded,
# which alone made the same commit, same rustc and same wasm-pack produce
# 61,267 differing bytes between a local build and the Docker image.
# There is deliberately NO RUSTUP_HOME rule: it matches the sysroot path
# first and rewrites it to /rustup/toolchains/<name>/..., leaving the very
# directory name this rule exists to erase.
RUST_SYSROOT="$(rustc --print sysroot)"
RUSTC_COMMIT="$(rustc -vV | awk '/^commit-hash/{print $2}')"
# Order matters: when several rules match one path, the LAST one wins. The
# rust-src rule is therefore last, so it beats the broader sysroot rule for
# standard-library paths.
#
# Why rust-src needs its own rule: a machine WITHOUT the `rust-src`
# component records std paths as rustc's virtual
# `/rustc/<commit-hash>/library/...`, while a machine WITH it records the
# real on-disk sysroot path. Same compiler, same source, different bytes -
# 61,402 of them between this host and rust:1.98-bookworm. Rewriting the
# local sysroot copy onto rustc's own virtual prefix makes both environments
# agree, and that prefix is already keyed to the exact compiler commit.
export RUSTFLAGS="${RUSTFLAGS:-} \
--remap-path-prefix=$RUST_SYSROOT=/rust \
--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry=/cargo/registry \
--remap-path-prefix=$REPO_ROOT=/build \
--remap-path-prefix=$RUST_SYSROOT/lib/rustlib/src/rust=/rustc/$RUSTC_COMMIT"

BUILD_DIR="$CANONICAL"
if [ "$CHECK" = "1" ]; then
    BUILD_DIR="$(mktemp -d)"
    trap 'rm -rf "$BUILD_DIR"' EXIT
fi

echo "==> Building broauth-web  (rustc $(rustc --version | awk '{print $2}'), wasm-pack $WASM_PACK_VERSION)"
wasm-pack build --target web --out-dir "$BUILD_DIR" "$REPO_ROOT/crates/broauth-web" >/dev/null

if [ "$CHECK" = "0" ]; then
    echo "==> Syncing the vendored copy shipped in @broauth/client"
    mkdir -p "$VENDORED"
    for f in "${ARTIFACTS[@]}"; do cp "$CANONICAL/$f" "$VENDORED/$f"; done
    echo "==> Done."
    for f in "${ARTIFACTS[@]}"; do
        printf '    %-22s %8s bytes  %s\n' "$f" \
            "$(stat -c%s "$CANONICAL/$f")" "$(sha256sum "$CANONICAL/$f" | cut -c1-16)"
    done
    exit 0
fi

# --- --check: the committed copies must match this fresh build -------------
fail=0
for target in "$CANONICAL" "$VENDORED"; do
    for f in "${ARTIFACTS[@]}"; do
        rel="${target#"$REPO_ROOT/"}/$f"
        if [ ! -f "$target/$f" ]; then
            echo "DRIFT: $rel is MISSING but is required at runtime." >&2
            fail=1
        elif ! cmp -s "$BUILD_DIR/$f" "$target/$f"; then
            echo "DRIFT: $rel does not match a fresh build." >&2
            printf '       committed %8s bytes  %s\n' \
                "$(stat -c%s "$target/$f")" "$(sha256sum "$target/$f" | cut -c1-16)" >&2
            printf '       freshbuild %8s bytes  %s\n' \
                "$(stat -c%s "$BUILD_DIR/$f")" "$(sha256sum "$BUILD_DIR/$f" | cut -c1-16)" >&2
            fail=1
        fi
    done
done

if [ "$fail" = "1" ]; then
    cat >&2 <<EOF

The committed wasm bundle is out of date with its source. Run:

    ./scripts/build-wasm.sh

and commit the result. If the bytes differ but you changed nothing, check
that your toolchain matches CI's - this build used rustc \
$(rustc --version | awk '{print $2}') and wasm-pack $WASM_PACK_VERSION.
EOF
    exit 1
fi
echo "==> OK: both committed copies match a fresh build, byte for byte."

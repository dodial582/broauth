#!/usr/bin/env bash
# Builds broauth-web (the browser login page's OPAQUE/DPoP wasm module) and
# regenerates its wasm-bindgen JS bindings directly into
# crates/broauth-web/static/pkg - the exact directory broauth-server serves
# at /v1/oidc/login/pkg/*. Closes docs/DESIGN_DELTA.md item 46: this used to
# be three manual steps (cargo build --release --target
# wasm32-unknown-unknown; run the wasm-bindgen CLI; copy its output into
# static/pkg) done by hand once, with no guarantee the wasm-bindgen CLI
# version even matched the wasm-bindgen crate version pinned in Cargo.lock -
# a real, if latent, source of drift this script now closes by installing
# the CLI at the exact resolved version, every run.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CRATE_DIR="$REPO_ROOT/crates/broauth-web"
OUT_DIR="$CRATE_DIR/static/pkg"

source "$HOME/.cargo/env" 2>/dev/null || true

echo "==> Ensuring wasm32-unknown-unknown target is installed"
rustup target add wasm32-unknown-unknown

echo "==> Resolving the exact wasm-bindgen version pinned in Cargo.lock"
# wasm-bindgen's own CLI/crate versions must match exactly - a mismatch is a
# hard error at bindgen time, not a warning. Read the real resolved version
# out of the lockfile rather than hardcoding a version here that could
# silently drift out of sync with a future `cargo update`.
PINNED_VERSION="$(awk '/^name = "wasm-bindgen"$/{getline; print; exit}' "$REPO_ROOT/Cargo.lock" | cut -d '"' -f2)"
if [ -z "$PINNED_VERSION" ]; then
    echo "error: could not find wasm-bindgen's resolved version in Cargo.lock" >&2
    exit 1
fi
echo "    pinned version: $PINNED_VERSION"

INSTALLED_VERSION="$(wasm-bindgen --version 2>/dev/null | awk '{print $2}' || true)"
if [ "$INSTALLED_VERSION" != "$PINNED_VERSION" ]; then
    echo "==> Installing wasm-bindgen-cli $PINNED_VERSION (found: ${INSTALLED_VERSION:-none})"
    cargo install wasm-bindgen-cli --version "$PINNED_VERSION" --locked
else
    echo "    wasm-bindgen-cli $INSTALLED_VERSION already installed"
fi

echo "==> Building broauth-web for wasm32-unknown-unknown (release)"
(cd "$REPO_ROOT" && cargo build -p broauth-web --release --target wasm32-unknown-unknown)

WASM_FILE="$REPO_ROOT/target/wasm32-unknown-unknown/release/broauth_web.wasm"
if [ ! -f "$WASM_FILE" ]; then
    echo "error: expected build output not found at $WASM_FILE" >&2
    exit 1
fi

echo "==> Generating wasm-bindgen JS bindings into $OUT_DIR"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
wasm-bindgen --target web --out-dir "$OUT_DIR" "$WASM_FILE"

echo "==> Done. Served by broauth-server at /v1/oidc/login/pkg/*"
ls -la "$OUT_DIR"

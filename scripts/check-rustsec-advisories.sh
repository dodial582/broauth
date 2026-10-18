#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

REPO_ROOT="$repo_root"
. "$REPO_ROOT/scripts/lib/preflight-disk.sh"
require_disk || exit 1

manifests=(
    Cargo.toml
    crates/broauth-token/fuzz/Cargo.toml
    crates/broauth-server/fuzz/Cargo.toml
    crates/broauth-opaque/fuzz/Cargo.toml
    crates/broauth-frost/fuzz/Cargo.toml
    crates/policies/default-policy/Cargo.toml
    tools/rate_limit_falsification/Cargo.toml
)

for manifest in "${manifests[@]}"; do
    echo "checking RustSec advisories for $manifest"
    cargo deny \
        --locked \
        --config "$repo_root/deny.toml" \
        --manifest-path "$manifest" \
        check advisories
done

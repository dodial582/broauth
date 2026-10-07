#!/usr/bin/env bash
# Guards the policy sandbox's falsification tests against SILENTLY NOT RUNNING.
#
# Why this exists, specifically
# ----------------------------
# These tests are the evidence behind the sandbox's security claims: the 50ms
# epoch-interruption cap, the 10MB memory ceiling, and the refusal to hand a
# guest any host import including WASI. For a period they did not run in CI at
# all - `cargo test` does not build the wasm32 guest they load, so they failed
# on every clean checkout, and nobody noticed because the pipeline had never
# been green on them to begin with.
#
# A normal `cargo test` invocation catches a test that FAILS. It does not
# catch a test that stops existing, gets `#[ignore]`d, or gets filtered out of
# the run - and "the test quietly stopped running" is the failure that
# actually happened here. So this asserts on the shape of the run itself:
#
#   * the binary must exist and exit 0
#   * at least EXPECTED_MIN tests must have PASSED
#   * zero ignored, zero filtered out
#
# Adding tests keeps this green. Deleting one, ignoring one, or filtering the
# run turns it red.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

# A cargo build that runs out of disk reports ~20 linker errors, not ENOSPC.
# Fail first, with the shortfall. See scripts/lib/preflight-disk.sh.
. "$REPO_ROOT/scripts/lib/preflight-disk.sh"
require_disk || exit 1

# Raise this when tests are added, never lower it to make a red build green.
EXPECTED_MIN=11

echo "==> Building the wasm32 guest policy the sandbox tests load"
cargo build --release --target wasm32-unknown-unknown \
    --manifest-path crates/policies/default-policy/Cargo.toml

echo "==> Running the sandbox falsification suite"
out="$(cargo test -p broauth-policy-host --test sandbox_tests -- --format terse 2>&1)" || {
    echo "$out"
    echo "FAIL: the policy sandbox suite did not exit 0." >&2
    exit 1
}
echo "$out"

line="$(printf '%s\n' "$out" | grep -E '^test result:' | tail -1 || true)"
if [ -z "$line" ]; then
    echo "FAIL: no 'test result:' line - the suite did not run at all." >&2
    exit 1
fi

num() { printf '%s\n' "$line" | sed -nE "s/.* ([0-9]+) $1.*/\1/p"; }
passed="$(num passed)"; failed="$(num failed)"
ignored="$(num ignored)"; filtered="$(num 'filtered out')"

echo "==> passed=$passed failed=$failed ignored=$ignored filtered_out=$filtered (minimum expected: $EXPECTED_MIN)"

fail=0
[ "${failed:-1}" = "0" ]   || { echo "FAIL: $failed sandbox test(s) failed." >&2; fail=1; }
[ "${ignored:-1}" = "0" ]  || { echo "FAIL: $ignored sandbox test(s) are #[ignore]d. These must always run." >&2; fail=1; }
[ "${filtered:-1}" = "0" ] || { echo "FAIL: $filtered sandbox test(s) were filtered out of the run." >&2; fail=1; }
if [ "${passed:-0}" -lt "$EXPECTED_MIN" ]; then
    echo "FAIL: only $passed sandbox tests passed, expected at least $EXPECTED_MIN." >&2
    echo "      A test was deleted, renamed out of this binary, or never ran." >&2
    fail=1
fi

[ "$fail" = "0" ] || exit 1
echo "==> OK: $passed sandbox falsification tests ran and passed, none skipped."

#!/usr/bin/env bash
# Guards the DPoP verifier regression suites against SILENTLY NOT RUNNING.
#
# Why this exists, specifically
# ----------------------------
# Nine real defects were found in `examples/protected-api/`'s verifiers by
# hand-run drills - an O(n) replay sweep that degraded under load, a missing
# single-flight that amplified one cache expiry into thirty issuer calls,
# unbounded cache age that served a revoked token forever, a staleness check
# that could never fire, a refused connection surfacing as 500, a 503 carrying
# an authentication challenge, a cold start that drained 1.78M feed events, and
# the fallback cascade that took down an untouched bystander. Several are
# security-relevant. None of them were covered by `cargo test --workspace`,
# because they are not Rust.
#
# `node --test` and `unittest` catch a test that FAILS. Neither catches a test
# that stops existing, gets skipped, or gets filtered out of the run - and
# "the suite quietly stopped running" is precisely how this class of defect
# came back. So this asserts on the shape of the run itself:
#
#   * both suites must exit 0
#   * at least EXPECTED_MIN tests must have PASSED in each
#   * zero skipped, zero todo, zero failed
#
# Adding tests keeps this green. Deleting one, skipping one, or filtering the
# run turns it red.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

# Raise these when tests are added, never lower them to make a red build green.
NODE_EXPECTED_MIN=16
PY_EXPECTED_MIN=13

TEST_DIR="examples/protected-api/test"
fail=0

# ---------------------------------------------------------------- Node ---
echo "==> Running the Node verifier regression suite"
# The reporter is named explicitly. Without it, Node 20 (the version a GitHub
# runner has unless one is installed) switches to TAP whenever output is not a
# terminal and prints "# tests 18" instead of "ℹ tests 18". The first real CI
# run passed all 18 tests and still failed here with "no test summary"; Node 24
# prints the spec format either way, which is why it passed locally. Measured
# in node:20-bookworm-slim: default reporter 0 "ℹ tests" lines, spec 1.
node_out="$(node --test --test-reporter=spec "$TEST_DIR"/*.test.mjs 2>&1)" || {
    echo "$node_out"
    echo "FAIL: the Node verifier suite did not exit 0." >&2
    exit 1
}
echo "$node_out" | grep -E '^(✔|✖|ℹ)' || true

nnum() { printf '%s\n' "$node_out" | sed -nE "s/^ℹ $1 ([0-9]+)$/\1/p" | tail -1; }
n_tests="$(nnum tests)"; n_pass="$(nnum pass)"; n_fail="$(nnum fail)"
n_skip="$(nnum skipped)"; n_todo="$(nnum todo)"

if [ -z "${n_tests:-}" ]; then
    echo "FAIL: no test summary from node --test - the suite did not run at all." >&2
    exit 1
fi
echo "==> node: tests=$n_tests pass=$n_pass fail=$n_fail skipped=$n_skip todo=$n_todo (minimum expected: $NODE_EXPECTED_MIN)"
[ "${n_fail:-1}" = "0" ] || { echo "FAIL: $n_fail Node verifier test(s) failed." >&2; fail=1; }
[ "${n_skip:-1}" = "0" ] || { echo "FAIL: $n_skip Node test(s) were skipped. These must always run." >&2; fail=1; }
[ "${n_todo:-1}" = "0" ] || { echo "FAIL: $n_todo Node test(s) are marked todo." >&2; fail=1; }
if [ "${n_pass:-0}" -lt "$NODE_EXPECTED_MIN" ]; then
    echo "FAIL: only $n_pass Node tests passed, expected at least $NODE_EXPECTED_MIN." >&2
    echo "      A test was deleted, renamed out of this file, or never ran." >&2
    fail=1
fi

# -------------------------------------------------------------- Python ---
echo "==> Running the Python verifier regression suite"
py_out="$(python3 -m unittest discover -s "$TEST_DIR" -v 2>&1)" || {
    echo "$py_out"
    echo "FAIL: the Python verifier suite did not exit 0." >&2
    exit 1
}
echo "$py_out" | tail -5

p_ran="$(printf '%s\n' "$py_out" | sed -nE 's/^Ran ([0-9]+) tests? in .*/\1/p' | tail -1)"
if [ -z "${p_ran:-}" ]; then
    echo "FAIL: no 'Ran N tests' line - the Python suite did not run at all." >&2
    exit 1
fi
# unittest reports skips as "OK (skipped=N)" / "(expected failures=N)".
p_skipped="$(printf '%s\n' "$py_out" | sed -nE 's/.*skipped=([0-9]+).*/\1/p' | tail -1)"
p_skipped="${p_skipped:-0}"
echo "==> python: ran=$p_ran skipped=$p_skipped (minimum expected: $PY_EXPECTED_MIN)"
[ "$p_skipped" = "0" ] || { echo "FAIL: $p_skipped Python test(s) were skipped." >&2; fail=1; }
if [ "${p_ran:-0}" -lt "$PY_EXPECTED_MIN" ]; then
    echo "FAIL: only $p_ran Python tests ran, expected at least $PY_EXPECTED_MIN." >&2
    fail=1
fi

# `unittest discover` silently reports success when it finds NOTHING, which is
# the same silent-no-op this script exists to catch. Both modules must appear.
for mod in test_verify_dpop test_contract; do
    if ! printf '%s\n' "$py_out" | grep -q "$mod"; then
        echo "FAIL: the Python suite ran but discovered no tests from $mod." >&2
        fail=1
    fi
done

# The shared corpus is only protection if every runner actually reads it. A
# corpus that shrinks, or a runner whose applies_to filter stops matching,
# would leave the cross-implementation checks vacuously green.
corpus="tests/fixtures/dpop-contract.json"
[ -f "$corpus" ] || { echo "FAIL: the shared DPoP corpus $corpus is missing." >&2; exit 1; }
cases="$(python3 -c "import json;print(len(json.load(open('$corpus'))['cases']))")"
echo "==> shared corpus: $cases cases (docs/DPOP_VERIFIER_CONTRACT.md)"
if [ "$cases" -lt 31 ]; then
    echo "FAIL: the shared corpus has only $cases cases, expected at least 31." >&2
    fail=1
fi

[ "$fail" = "0" ] || exit 1
echo "==> OK: $n_pass Node and $p_ran Python verifier tests ran and passed, none skipped,"
echo "    including both runners over the $cases-case shared contract corpus."

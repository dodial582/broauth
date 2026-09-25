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
# `node --test` and `unittest` catch a test that FAILS. Neither proves that a
# required test file was selected. This guard asserts on the shape of the run:
#
#   * both suites must exit 0
#   * required Node and Python files must each run independently
#   * no Node failure, skip, or todo and no Python skip
#   * coarse minimum counts catch a catastrophic drop in coverage
#
# An individual passing test may be added or removed without changing this
# guard; required-file participation is the structural invariant.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

# Coarse floors, not exact test counts. Review any proposed reduction.
NODE_EXPECTED_MIN=16
PY_EXPECTED_MIN=13

TEST_DIR="examples/protected-api/test"
fail=0

# ---------------------------------------------------------------- Node ---
echo "==> Running the Node verifier regression suite"
# Resolve the full file set before invoking Node. An unmatched glob must not be
# passed through as a literal path, and either required file must be selected.
shopt -s nullglob
node_files=("$TEST_DIR"/*.test.mjs)
shopt -u nullglob
[ "${#node_files[@]}" -gt 0 ] || { echo "FAIL: no Node .test.mjs files found in $TEST_DIR." >&2; exit 1; }
for required in verifier.test.mjs contract.test.mjs; do
    required_path="$TEST_DIR/$required"
    [ -f "$required_path" ] || { echo "FAIL: required Node test file $required_path is missing." >&2; exit 1; }
    selected=0
    for selected_path in "${node_files[@]}"; do
        [ "$selected_path" = "$required_path" ] && selected=1
    done
    [ "$selected" -eq 1 ] || { echo "FAIL: required Node test file $required_path was not selected." >&2; exit 1; }
done
printf '==> node files: %s\n' "${node_files[*]}"
# The reporter is named explicitly. Without it, Node 20 (the version a GitHub
# runner has unless one is installed) switches to TAP whenever output is not a
# terminal and prints "# tests 18" instead of "ℹ tests 18". The first real CI
# run passed all 18 tests and still failed here with "no test summary"; Node 24
# prints the spec format either way, which is why it passed locally. Measured
# in node:20-bookworm-slim: default reporter 0 "ℹ tests" lines, spec 1.
node_out="$(node --test --test-reporter=spec "${node_files[@]}" 2>&1)" || {
    echo "$node_out"
    echo "FAIL: the Node verifier suite did not exit 0." >&2
    exit 1
}
echo "$node_out" | grep -E '^(✔|✖|ℹ)' || true

nnum() { printf '%s\n' "$1" | sed -nE "s/^ℹ $2 ([0-9]+)$/\1/p" | tail -1; }
n_tests="$(nnum "$node_out" tests)"; n_pass="$(nnum "$node_out" pass)"; n_fail="$(nnum "$node_out" fail)"
n_skip="$(nnum "$node_out" skipped)"; n_todo="$(nnum "$node_out" todo)"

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
    fail=1
fi

# The full-suite count cannot prove that either required file participated.
for required in verifier.test.mjs contract.test.mjs; do
    required_path="$TEST_DIR/$required"
    required_out="$(node --test --test-reporter=spec "$required_path" 2>&1)" || {
        echo "$required_out"
        echo "FAIL: required Node test file $required_path did not exit 0." >&2
        exit 1
    }
    r_tests="$(nnum "$required_out" tests)"; r_fail="$(nnum "$required_out" fail)"
    r_skip="$(nnum "$required_out" skipped)"; r_todo="$(nnum "$required_out" todo)"
    echo "==> node file: $required tests=${r_tests:-0} fail=${r_fail:-missing} skipped=${r_skip:-missing} todo=${r_todo:-missing}"
    if [ -z "$r_tests" ] || [ "$r_tests" -lt 1 ]; then
        echo "FAIL: required Node test file $required_path ran no tests." >&2
        fail=1
    fi
    [ "${r_fail:-missing}" = 0 ] || { echo "FAIL: required Node test file $required_path reported failures." >&2; fail=1; }
    [ "${r_skip:-missing}" = 0 ] || { echo "FAIL: required Node test file $required_path reported skips." >&2; fail=1; }
    [ "${r_todo:-missing}" = 0 ] || { echo "FAIL: required Node test file $required_path reported todos." >&2; fail=1; }
done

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

# Empty-discovery exit behavior varies by Python version. Run each required
# file directly: a module name in a warning or traceback is not proof that any
# of its tests executed.
required_ran=0
for mod in test_verify_dpop test_contract; do
    mod_out="$(python3 -m unittest discover -s "$TEST_DIR" -p "$mod.py" -v 2>&1)" || {
        echo "$mod_out"
        echo "FAIL: the Python $mod verifier suite did not exit 0." >&2
        exit 1
    }
    mod_ran="$(printf '%s\n' "$mod_out" | sed -nE 's/^Ran ([0-9]+) tests? in .*/\1/p' | tail -1)"
    mod_skipped="$(printf '%s\n' "$mod_out" | sed -nE 's/.*skipped=([0-9]+).*/\1/p' | tail -1)"
    mod_skipped="${mod_skipped:-0}"
    echo "==> python module: $mod ran=${mod_ran:-0} skipped=$mod_skipped"
    if [ -z "$mod_ran" ] || [ "$mod_ran" -lt 1 ]; then
        echo "FAIL: the Python suite ran but discovered no tests from $mod." >&2
        fail=1
    else
        required_ran=$((required_ran + mod_ran))
    fi
    if [ "$mod_skipped" != 0 ]; then
        echo "FAIL: $mod skipped $mod_skipped Python test(s)." >&2
        fail=1
    fi
done
if [ "$p_ran" -lt "$required_ran" ]; then
    echo "FAIL: full Python discovery ran $p_ran tests, fewer than the $required_ran required-file tests." >&2
    fail=1
fi

# Validate the canonical corpus file and its coarse case-count floor. The Node
# and Python contract tests separately load this file and check applicability;
# this count check alone does not establish runner wiring.
corpus="tests/fixtures/dpop-contract.json"
[ -f "$corpus" ] || { echo "FAIL: the shared DPoP corpus $corpus is missing." >&2; exit 1; }
cases="$(python3 - "$corpus" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    data = json.load(source)
if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
    raise SystemExit("corpus cases must be an array")
print(len(data["cases"]))
PY
)" || { echo "FAIL: the shared DPoP corpus is invalid." >&2; exit 1; }
echo "==> shared corpus: $cases cases (docs/DPOP_VERIFIER_CONTRACT.md)"
if [ "$cases" -lt 31 ]; then
    echo "FAIL: the shared corpus has only $cases cases, expected at least 31." >&2
    fail=1
fi

[ "$fail" = "0" ] || exit 1
echo "==> OK: $n_pass Node and $p_ran Python verifier tests ran and passed, none skipped,"
echo "    including both runners over the $cases-case shared contract corpus."

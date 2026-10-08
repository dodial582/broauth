#!/usr/bin/env bash
# Exercise the real verifier guard against isolated test and corpus fixtures.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_GUARD="${1:-$SCRIPT_DIR/check-verifier-tests.sh}"
REAL_PYTHON="$(command -v python3)"
work="$(mktemp -d /tmp/broauth-verifier-guard.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$work/bin"

cat > "$work/bin/node" <<'NODE'
#!/usr/bin/env bash
set -euo pipefail
test_mode=0
reporter=0
files=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --test)
            [ "$test_mode" -eq 0 ] || exit 2
            test_mode=1; shift ;;
        --test-reporter=spec)
            [ "$reporter" -eq 0 ] || exit 2
            reporter=1; shift ;;
        --test-reporter)
            [ "$reporter" -eq 0 ] && [ "$#" -ge 2 ] && [ "$2" = spec ] || exit 2
            reporter=1; shift 2 ;;
        -*)
            exit 2 ;;
        *)
            files+=("$1"); shift ;;
    esac
done
[ "$test_mode" -eq 1 ] && [ "$reporter" -eq 1 ] && [ "${#files[@]}" -gt 0 ] || exit 2

test_dir=examples/protected-api/test
shopt -s nullglob
discovered=("$test_dir"/*.test.mjs)
shopt -u nullglob
[ "${#discovered[@]}" -gt 0 ] || exit 2
for file in "${files[@]}"; do
    [[ "$file" == "$test_dir/"*.test.mjs ]] && [ -f "$file" ] || exit 2
done

kind=''
if [ "${#files[@]}" -eq "${#discovered[@]}" ]; then
    same=1
    for expected in "${discovered[@]}"; do
        matches=0
        for file in "${files[@]}"; do
            [ "$file" != "$expected" ] || matches=$((matches + 1))
        done
        [ "$matches" -eq 1 ] || same=0
    done
    [ "$same" -eq 0 ] || kind=full
fi
if [ -z "$kind" ] && [ "${#files[@]}" -eq 1 ]; then
    case "${files[0]}" in
        "$test_dir/verifier.test.mjs") kind=verifier ;;
        "$test_dir/contract.test.mjs") kind=contract ;;
    esac
fi
[ -n "$kind" ] || exit 2
printf '%s\n' "$kind" >> "$VERIFIER_NODE_CALLS"

tests=21
case "$kind" in
    verifier) tests=19 ;;
    contract) tests=2 ;;
esac
fail=0; skipped=0; todo=0
case "$VERIFIER_NODE_CASE:$kind" in
    zero_verifier:verifier|zero_contract:contract) tests=0 ;;
    failing_verifier:verifier|failing_contract:contract) tests=1; fail=1 ;;
    skipped_verifier:verifier|skipped_contract:contract) tests=1; skipped=1 ;;
    todo_verifier:verifier|todo_contract:contract) tests=1; todo=1 ;;
esac
pass=$((tests - fail - skipped - todo))
printf 'ℹ tests %s\nℹ pass %s\nℹ fail %s\nℹ skipped %s\nℹ todo %s\n' \
    "$tests" "$pass" "$fail" "$skipped" "$todo"
[ "$fail" -eq 0 ]
NODE

cat > "$work/bin/python3" <<'PYTHON'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "-m" ] && [ "${2:-}" = "unittest" ]; then
    shift 2
    [ "${1:-}" = discover ] || exit 2
    shift
    start=''; pattern=''; seen_start=0; seen_pattern=0; verbose=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -s|--start-directory)
                [ "$seen_start" -eq 0 ] && [ "$#" -ge 2 ] || exit 2
                seen_start=1; start="$2"; shift 2 ;;
            -p|--pattern)
                [ "$seen_pattern" -eq 0 ] && [ "$#" -ge 2 ] || exit 2
                seen_pattern=1; pattern="$2"; shift 2 ;;
            -v|--verbose)
                [ "$verbose" -eq 0 ] || exit 2
                verbose=1; shift ;;
            *) exit 2 ;;
        esac
    done
    [ "$seen_start" -eq 1 ] && [ "$start" = examples/protected-api/test ] && [ "$verbose" -eq 1 ] || exit 2
    case "$pattern" in
        '') [ "$seen_pattern" -eq 0 ] || exit 2 ;;
        test_verify_dpop.py|test_contract.py) ;;
        *) exit 2 ;;
    esac

    dpop=test_verify_dpop; contract=test_contract; padding=0; decoy=''
    case "$VERIFIER_PY_CASE" in
        both_present) padding=1048577 ;;
        large_present) padding=2097153 ;;
        dpop_absent) dpop=test_unrelated ;;
        contract_absent) contract=test_unrelated ;;
        both_absent) dpop=test_unrelated; contract=test_unrelated ;;
        uppercase_dpop) dpop=TEST_VERIFY_DPOP ;;
        uppercase_contract) contract=TEST_CONTRACT ;;
        dpop_decoy_only) dpop=test_unrelated; contract=test_unrelated; decoy='warning: test_verify_dpop' ;;
        contract_decoy_only) dpop=test_unrelated; contract=test_unrelated; decoy='warning: test_contract' ;;
        both_decoy_only) dpop=test_unrelated; contract=test_unrelated; decoy='warning: test_verify_dpop test_contract' ;;
        dpop_real_contract_decoy) contract=test_unrelated; decoy='warning: test_contract' ;;
        contract_real_dpop_decoy) dpop=test_unrelated; decoy='warning: test_verify_dpop' ;;
        traceback_only) dpop=test_unrelated; contract=test_unrelated; decoy='File /tmp/test_verify_dpop.py
File /tmp/test_contract.py' ;;
        error_diagnostic) dpop=test_unrelated; contract=test_unrelated; decoy='unittest error diagnostic: test_verify_dpop test_contract' ;;
        *) exit 2 ;;
    esac
    ran=0
    if [ -z "$pattern" ] || { [ "$pattern" = test_verify_dpop.py ] && [ "$dpop" = test_verify_dpop ]; }; then
        for ((n = 1; n <= 15; n++)); do
            printf 'test_%02d (%s.Case.test_%02d) ... ok\n' "$n" "$dpop" "$n"
        done
        ran=$((ran + 15))
    fi
    if [ -z "$pattern" ] || { [ "$pattern" = test_contract.py ] && [ "$contract" = test_contract ]; }; then
        for ((n = 1; n <= 2; n++)); do
            printf 'test_%02d (%s.Case.test_%02d) ... ok\n' "$n" "$contract" "$n"
        done
        ran=$((ran + 2))
    fi
    [ -z "$decoy" ] || printf '%s\n' "$decoy"
    if [ -z "$pattern" ] && [ "$padding" -gt 0 ]; then
        head -c "$padding" /dev/zero | tr '\000' x
        printf '\n'
    fi
    printf '\n----------------------------------------------------------------------\nRan %s tests in 0.001s\n\nOK\n' "$ran"
elif [ "${1:-}" = "-" ] || [ "${1:-}" = "-c" ]; then
    exec "$VERIFIER_REAL_PYTHON" "$@"
else
    exit 2
fi
PYTHON
chmod +x "$work/bin/node" "$work/bin/python3"

prepare_root() {
    local name="$1" count="${2:-32}"
    local root="$work/$name"
    mkdir -p "$root/scripts" "$root/examples/protected-api/test" "$root/tests/fixtures"
    cp "$SOURCE_GUARD" "$root/scripts/check-verifier-tests.sh"
    : > "$root/examples/protected-api/test/verifier.test.mjs"
    : > "$root/examples/protected-api/test/contract.test.mjs"
    : > "$root/examples/protected-api/test/stub-issuer.mjs"
    mkdir -p "$root/elsewhere"
    : > "$root/elsewhere/other.test.mjs"
    "$REAL_PYTHON" - "$root/tests/fixtures/dpop-contract.json" "$count" <<'PY'
import json
import sys
with open(sys.argv[1], "w", encoding="utf-8") as target:
    json.dump({"cases": [{} for _ in range(int(sys.argv[2]))]}, target)
PY
}

replace_full_node_command() {
    local root="$1" replacement="$2"
    "$REAL_PYTHON" - "$root/scripts/check-verifier-tests.sh" "$replacement" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
source = path.read_text()
old = 'node --test --test-reporter=spec "${node_files[@]}"'
if source.count(old) != 1:
    raise SystemExit("cannot locate exactly one full Node command")
path.write_text(source.replace(old, sys.argv[2], 1))
PY
}

run_guard() {
    local name="$1" py_case="${2:-both_present}" node_case="${3:-normal}"
    local root="$work/$name"
    local guard="$root/scripts/check-verifier-tests.sh"
    local -a bash_options=(--noprofile --norc -e -o pipefail)
    case "$py_case" in
        uppercase_dpop|uppercase_contract) bash_options+=(-O nocasematch) ;;
    esac
    : > "$root/node-calls"
    guard_exit=0
    VERIFIER_PY_CASE="$py_case" VERIFIER_NODE_CASE="$node_case" \
    VERIFIER_NODE_CALLS="$root/node-calls" VERIFIER_REAL_PYTHON="$REAL_PYTHON" \
    PATH="$work/bin:$PATH" \
    bash "${bash_options[@]}" "$guard" > "$root/result.log" 2>&1 || guard_exit=$?
}

node_calls_complete() {
    local root="$work/$1"
    grep -Fxq full "$root/node-calls" &&
    grep -Fxq verifier "$root/node-calls" &&
    grep -Fxq contract "$root/node-calls"
}

failed=0
report() {
    local name="$1" expected="$2" observed="$3" diagnostic="${4:-}"
    local result=PASS
    [ "$expected" = "$observed" ] || result=FAIL
    if [ -n "$diagnostic" ] && ! grep -Fq "$diagnostic" "$work/$name/result.log"; then
        result=FAIL
    fi
    printf '%s expected=%s observed=%s guard_exit=%s result=%s\n' \
        "$name" "$expected" "$observed" "$guard_exit" "$result"
    if [ "$result" = FAIL ]; then
        cat "$work/$name/result.log" >&2
        failed=1
    fi
}

echo '==> Node command and required-file matrix'
for name in valid_full verifier_missing contract_missing both_missing wrong_directory unrelated_file empty_glob \
            omit_test omit_reporter wrong_reporter unknown_option subset_verifier_only valid_reorder valid_file_reorder additional_file \
            zero_verifier zero_contract failing_verifier failing_contract skipped_verifier skipped_contract \
            todo_verifier todo_contract; do
    prepare_root "$name"
    root="$work/$name"
    expected=FAIL
    diagnostic=''
    node_case=normal
    if [ "$name" = valid_full ] || [ "$name" = valid_reorder ] ||
       [ "$name" = valid_file_reorder ] || [ "$name" = additional_file ]; then
        expected=PASS
    fi
    case "$name" in
        verifier_missing) rm "$root/examples/protected-api/test/verifier.test.mjs"; diagnostic='required Node test file' ;;
        contract_missing) rm "$root/examples/protected-api/test/contract.test.mjs"; diagnostic='required Node test file' ;;
        both_missing) rm "$root/examples/protected-api/test/verifier.test.mjs" "$root/examples/protected-api/test/contract.test.mjs"; diagnostic='no Node .test.mjs files' ;;
        wrong_directory) replace_full_node_command "$root" 'node --test --test-reporter=spec elsewhere/other.test.mjs' ;;
        unrelated_file) replace_full_node_command "$root" "node --test --test-reporter=spec \"\$TEST_DIR\"/stub-issuer.mjs" ;;
        empty_glob) replace_full_node_command "$root" "node --test --test-reporter=spec \"\$TEST_DIR\"/absent-*.test.mjs" ;;
        omit_test) replace_full_node_command "$root" "node --test-reporter=spec \"\${node_files[@]}\"" ;;
        omit_reporter) replace_full_node_command "$root" "node --test \"\${node_files[@]}\"" ;;
        wrong_reporter) replace_full_node_command "$root" "node --test --test-reporter=tap \"\${node_files[@]}\"" ;;
        unknown_option) replace_full_node_command "$root" "node --test --unknown-verifier-option --test-reporter=spec \"\${node_files[@]}\"" ;;
        subset_verifier_only) replace_full_node_command "$root" "node --test --test-reporter=spec \"\$TEST_DIR\"/verifier.test.mjs" ;;
        valid_reorder) replace_full_node_command "$root" "node --test-reporter=spec --test \"\${node_files[@]}\"" ;;
        valid_file_reorder) replace_full_node_command "$root" "node --test --test-reporter=spec \"\${node_files[1]}\" \"\${node_files[0]}\"" ;;
        additional_file) : > "$root/examples/protected-api/test/future.test.mjs" ;;
        zero_verifier|zero_contract|failing_verifier|failing_contract|skipped_verifier|skipped_contract|todo_verifier|todo_contract)
            node_case="$name" ;;
    esac
    run_guard "$name" both_present "$node_case"
    observed=FAIL
    if [ "$guard_exit" -eq 0 ] && node_calls_complete "$name" &&
       grep -Fq '==> OK:' "$root/result.log"; then
        observed=PASS
    fi
    case "$name" in
        zero_verifier|zero_contract) diagnostic='ran no tests' ;;
        failing_verifier|failing_contract) diagnostic='did not exit 0' ;;
        skipped_verifier|skipped_contract) diagnostic='reported skips' ;;
        todo_verifier|todo_contract) diagnostic='reported todos' ;;
    esac
    report "$name" "$expected" "$observed" "$diagnostic"
done

echo '==> Python discovery matrix'
for py_case in both_present dpop_absent contract_absent both_absent uppercase_dpop uppercase_contract large_present \
               dpop_decoy_only contract_decoy_only both_decoy_only dpop_real_contract_decoy \
               contract_real_dpop_decoy traceback_only error_diagnostic; do
    name="python_$py_case"
    prepare_root "$name"
    run_guard "$name" "$py_case"
    expected=FAIL
    diagnostic='discovered no tests from'
    case "$py_case" in
        both_present|large_present) expected=PASS; diagnostic='' ;;
    esac
    observed=FAIL
    if [ "$guard_exit" -eq 0 ] && node_calls_complete "$name" &&
       grep -Fq '==> OK:' "$work/$name/result.log"; then
        observed=PASS
    fi
    report "$name" "$expected" "$observed" "$diagnostic"
done

echo '==> canonical corpus outcome matrix'
for corpus_case in valid_32 minimum_31 below_minimum_30 empty missing malformed wrong_structure; do
    name="corpus_$corpus_case"
    count=32
    case "$corpus_case" in
        minimum_31) count=31 ;;
        below_minimum_30) count=30 ;;
        empty) count=0 ;;
    esac
    prepare_root "$name" "$count"
    root="$work/$name"
    expected=PASS
    diagnostic=''
    case "$corpus_case" in
        below_minimum_30|empty) expected=FAIL; diagnostic='shared corpus has only' ;;
        missing) rm "$root/tests/fixtures/dpop-contract.json"; expected=FAIL; diagnostic='corpus tests/fixtures/dpop-contract.json is missing' ;;
        malformed) printf '{invalid json' > "$root/tests/fixtures/dpop-contract.json"; expected=FAIL; diagnostic='shared DPoP corpus is invalid' ;;
        wrong_structure) printf '{"cases":{}}' > "$root/tests/fixtures/dpop-contract.json"; expected=FAIL; diagnostic='shared DPoP corpus is invalid' ;;
    esac
    run_guard "$name"
    observed=FAIL
    if [ "$guard_exit" -eq 0 ] && node_calls_complete "$name" &&
       grep -Fq '==> OK:' "$root/result.log"; then
        observed=PASS
    fi
    report "$name" "$expected" "$observed" "$diagnostic"
done

exit "$failed"

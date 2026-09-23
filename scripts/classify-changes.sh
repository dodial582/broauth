#!/usr/bin/env bash
# Decide whether a range of commits can only have changed DOCUMENTATION.
#
#   scripts/classify-changes.sh <base-sha> <head-sha>   -> prints "code=true|false"
#   scripts/classify-changes.sh --self-test             -> runs the table below
#
# Why this exists, specifically
# ----------------------------
# A docs-only commit does not need the 30-minute Docker E2E, the fuzz sweep or
# a published image, and paying for them teaches people to avoid documenting
# things. But a classifier that is wrong in the *other* direction is far worse:
# it would let a code change reach a published, signed image without the tests
# that gate it ever running.
#
# So this is an ALLOWLIST, and it fails closed twice over:
#
#   1. A path is documentation only if it matches DOCS_ONLY below. Anything
#      else - a new directory, a renamed file, a path nobody thought about -
#      counts as code. Adding a path here is a deliberate, reviewable act.
#   2. If the range cannot be read at all (an unknown base, a force-push, a
#      shallow clone, an empty diff), the answer is code=true. "I could not
#      tell" must never come out as "nothing to test".
#
# Being wrong in the safe direction costs CI minutes. Being wrong in the unsafe
# direction cannot happen through this script alone anyway: release.yml's gate
# independently requires that the test, E2E and security-critical jobs actually
# RAN and SUCCEEDED on the commit it is about to publish, so a change
# misclassified as docs-only publishes nothing at all (DESIGN_DELTA #184).
set -uo pipefail

# Documentation, and nothing that any image, binary or test can read.
# NOT here, on purpose: scripts/** (guards and drills), .github/** (the
# workflows themselves), docker-compose*.yml, examples/**, deny.toml,
# rust-toolchain.toml, Cargo.lock, and every file under crates/.
DOCS_ONLY=(
    '^docs/.*\.md$'
    '^[A-Z0-9_]+\.md$'            # README.md, QUICKSTART.md, SECURITY.md, ...
    '^\.github/.*\.md$'           # issue/PR templates that are pure prose
    '^LICENSE$'
    '^docs/evidence/actions-runs\.tsv$'
    '^docs/evidence/reference-allowlist\.tsv$'
)

is_docs_path() {
    local p="$1" re
    for re in "${DOCS_ONLY[@]}"; do
        [[ "$p" =~ $re ]] && return 0
    done
    return 1
}

# classify <newline-separated paths> -> echoes true|false (true == code)
classify_paths() {
    local paths="$1" p
    [ -z "${paths//[[:space:]]/}" ] && { echo true; return; }   # nothing readable -> code
    while IFS= read -r p; do
        [ -z "$p" ] && continue
        is_docs_path "$p" || { echo true; return; }
    done <<<"$paths"
    echo false
}

self_test() {
    local fail=0 got
    # each case: expected|paths (space separated)
    local -a CASES=(
        'false|docs/DESIGN_DELTA.md'
        'false|README.md QUICKSTART.md docs/OPERATIONS.md'
        'false|docs/evidence/actions-runs.tsv docs/DESIGN_DELTA.md'
        'true|crates/broauth-server/src/main.rs'
        'true|docs/DESIGN_DELTA.md crates/broauth-server/src/main.rs'
        'true|scripts/check-no-secrets.sh'
        'true|.github/workflows/ci.yml'
        'true|docker-compose.yml'
        'true|Cargo.lock'
        'true|deny.toml'
        'true|examples/quickstart.mjs'
        'true|docs/notes.txt'
        'true|some/new/thing.rs'
        'true|'
    )
    local c expected paths
    for c in "${CASES[@]}"; do
        expected="${c%%|*}"; paths="${c#*|}"
        got="$(classify_paths "$(printf '%s\n' ${paths:+$paths})")"
        if [ "$got" = "$expected" ]; then
            echo "    ok   code=$got   <- ${paths:-(no paths)}"
        else
            echo "    FAIL expected code=$expected got code=$got   <- ${paths:-(no paths)}" >&2
            fail=1
        fi
    done
    [ "$fail" = 0 ] || { echo "FAIL: classifier self-test" >&2; exit 1; }
    echo "==> OK: ${#CASES[@]} classifier cases, each fails closed to code when unsure"
}

if [ "${1:-}" = "--self-test" ]; then
    echo "==> classify-changes self-test"
    self_test
    exit 0
fi

base="${1:-}"; head="${2:-}"
if [ -z "$base" ] || [ -z "$head" ]; then
    echo "code=true"
    echo "::notice::classify-changes: no commit range given, treating as code" >&2
    exit 0
fi
# An all-zero base is a branch's first push: no readable range, so code.
if [[ "$base" =~ ^0+$ ]] || ! git cat-file -e "$base^{commit}" 2>/dev/null \
                         || ! git cat-file -e "$head^{commit}" 2>/dev/null; then
    echo "code=true"
    echo "::notice::classify-changes: cannot read $base..$head, treating as code" >&2
    exit 0
fi
changed="$(git diff --name-only "$base" "$head" 2>/dev/null)"
if [ -z "${changed//[[:space:]]/}" ]; then
    echo "code=true"
    echo "::notice::classify-changes: empty diff for $base..$head, treating as code" >&2
    exit 0
fi
verdict="$(classify_paths "$changed")"
echo "code=$verdict"
{
    echo "classify-changes $base..$head -> code=$verdict"
    printf '%s\n' "$changed" | sed 's/^/  /'
} >&2

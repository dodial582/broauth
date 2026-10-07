#!/usr/bin/env bash
# Every scripts/check-*.sh that runs cargo must call require_disk first.
#
# Why this is a guard and not a convention
# ----------------------------------------
# scripts/lib/preflight-disk.sh only helps if it is actually called. A future
# script (or a future agent) that adds `cargo build` to a check and forgets
# the preflight reintroduces exactly the failure it exists to prevent: ENOSPC
# surfacing as ~20 linker errors that read like a code defect (DESIGN_DELTA,
# 2026-10-05). A convention cannot fail a build; this can.
#
# The rule, deliberately narrow: a check script that invokes cargo OUTSIDE a
# comment must source preflight-disk.sh and call require_disk. Scripts that
# only mention cargo in prose are untouched - that is why the match strips
# comments first, and why this guard has its own self-test below.
#
#   scripts/check-disk-preflight.sh              # assert
#   scripts/check-disk-preflight.sh --self-test  # prove the assertion can fail
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

LIB="scripts/lib/preflight-disk.sh"

# Non-comment line that invokes cargo with a subcommand that builds.
invokes_cargo() {
    grep -vE '^[[:space:]]*#' "$1" \
        | grep -qE '(^|[^-[:alnum:]])cargo +(build|test|clippy|run|fmt|deny)'
}

calls_preflight() {
    grep -qE 'require_disk' "$1" && grep -qE 'preflight-disk\.sh' "$1"
}

main() {
    [ -f "$LIB" ] || { echo "FAIL: $LIB is missing - the preflight library itself was removed." >&2; exit 1; }

    local checked=0 cargo_users=0 fail=0
    for f in scripts/check-*.sh; do
        [ "$f" = "scripts/check-disk-preflight.sh" ] && continue
        checked=$((checked + 1))
        if invokes_cargo "$f"; then
            cargo_users=$((cargo_users + 1))
            if calls_preflight "$f"; then
                printf '==> OK   %s invokes cargo and calls require_disk\n' "$f"
            else
                printf 'FAIL: %s invokes cargo but never calls require_disk (source %s and call it after REPO_ROOT).\n' \
                    "$f" "$LIB" >&2
                fail=1
            fi
        fi
    done

    # Run shape: if the scan found nothing to check, the guard is asserting
    # nothing and must say so rather than exit 0 looking healthy.
    [ "$checked" -gt 0 ] || { echo "FAIL: no scripts/check-*.sh were scanned." >&2; exit 1; }
    [ "$cargo_users" -gt 0 ] || {
        echo "FAIL: no check script invokes cargo - either the detector broke or the scripts changed; review before trusting this green." >&2
        exit 1
    }

    [ "$fail" -eq 0 ] || exit 1
    printf '==> OK: %s of %s check scripts invoke cargo, and each calls require_disk.\n' \
        "$cargo_users" "$checked"
}

# Proves the assertion can go red, so a green run means something.
self_test() {
    # NOT `local`: the EXIT trap fires after this function has returned, so a
    # function-scoped variable is already gone by then and `set -u` aborts.
    SELFTEST_TMP="$(mktemp -d)"
    trap 'rm -rf "${SELFTEST_TMP:-}"' EXIT
    cp -r scripts "$SELFTEST_TMP/scripts"
    # A check script that builds but forgets the preflight.
    printf '#!/usr/bin/env bash\nset -euo pipefail\ncargo build --release\n' \
        > "$SELFTEST_TMP/scripts/check-forgot-preflight.sh"
    if ( cd "$SELFTEST_TMP" && REPO_ROOT="$SELFTEST_TMP" bash scripts/check-disk-preflight.sh >/dev/null 2>&1 ); then
        echo "FAIL: self-test - the guard passed a script that invokes cargo without require_disk." >&2
        exit 1
    fi
    echo "==> OK: self-test - a cargo-invoking check script without require_disk is rejected."
}

if [ "${1:-}" = "--self-test" ]; then
    self_test
else
    main
fi

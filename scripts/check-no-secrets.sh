#!/usr/bin/env bash
# Guards the tree against COMMITTED SECRETS, and guards itself against being
# vacuously green.
#
# Why this exists, specifically
# ----------------------------
# Six real age private identities live in this repo's local-dev compose files
# (see the allowlist below). They are labeled LOCAL-DEV-ONLY, they gate only
# throwaway dev stacks, and they were verified absent from the published RC1
# images (docs/DESIGN_DELTA.md #168). That is a deliberate, bounded exposure.
# What must never happen is a *seventh* key - or a bearer token, or a real
# database credential - landing anywhere else without anyone noticing.
#
# A plain `grep -q && exit 1` catches a secret that is added. It does NOT catch
# the regex silently ceasing to match anything (a pattern typo, a renamed
# fixture, a scan that walks zero files) - and "the check quietly stopped
# checking" is the failure this project has already hit four times. So every
# pattern carries a POSITIVE CONTROL: it must still match a known fixture. If a
# control stops matching, this script goes red and demands a human re-point it,
# rather than passing because it found nothing anywhere.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

# Raise this when patterns are added, never lower it to make a red build green.
EXPECTED_CHECKS=3

# Lines that are obviously not credentials, in any file.
PLACEHOLDER='REPLACE_ME|CHANGEME|<password>|\$\{|\$\(|EXAMPLE|example\.com'

fail=0
checks=0

# scan <name> <regex> <positive-control-file> <allowlisted paths...>
scan() {
    local name="$1" re="$2" control="$3"; shift 3
    local -a excl=()
    local p
    for p in "$@"; do excl+=(":!$p"); done
    excl+=(':!target' ':!**/node_modules/**')

    # POSITIVE CONTROL: the pattern must still match its known fixture, or this
    # whole check is vacuous and must not be reported as a pass.
    if ! git grep -qE "$re" -- "$control" 2>/dev/null; then
        echo "FAIL[$name]: positive control did not match in $control." >&2
        echo "       The pattern no longer detects anything it is supposed to detect." >&2
        echo "       Re-point this check (scripts/check-no-secrets.sh) before trusting it." >&2
        fail=1
        return
    fi

    local hits
    hits="$(git grep -nE "$re" -- "${excl[@]}" 2>/dev/null | grep -vE "$PLACEHOLDER" || true)"
    if [ -n "$hits" ]; then
        echo "FAIL[$name]: secret-shaped content outside the allowlist:" >&2
        printf '%s\n' "$hits" | sed 's/^/       /' >&2
        fail=1
    else
        echo "==> OK[$name]: control matched in $control; no occurrences outside the allowlist"
    fi
    checks=$((checks + 1))
}

echo "==> Scanning tracked files for committed secrets (allowlist is explicit below)"

# --- 1. age private identities -------------------------------------------
# Allowlist: EXACTLY the two local-dev compose files. These carry six
# LOCAL-DEV-ONLY identities, documented as such in docker-compose.yml's header,
# and verified absent from the published RC1 images. Nothing else may hold one.
scan "age-key" \
    'AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{20}' \
    'docker-compose.yml' \
    'docker-compose.yml' 'docker-compose.quorum-3of5.yml'

# --- 2. bearer tokens -----------------------------------------------------
# Token-SHAPED only (no hyphens/underscores in the value), so descriptive test
# strings like "irrelevant-proxy-does-not-check-this" are not flagged while the
# real 64-hex signer tokens are. Same two-file allowlist as the age keys.
scan "bearer-token" \
    'bearer[_-]?token["'"'"' :=]+"?[A-Za-z0-9+/=]{32,}' \
    'docker-compose.yml' \
    'docker-compose.yml' 'docker-compose.quorum-3of5.yml'

# --- 3. database URLs carrying credentials --------------------------------
# NOTE (deviation, deliberate and documented): the age-key/bearer allowlist is
# exactly two files, but the dev/CI *database* password legitimately appears in
# three more. Each is a throwaway, non-production credential:
#   docker-compose.yml / .ha.yml / .lb.yml -> broauth_dev_password, the local
#       dev stack's Postgres, same LOCAL-DEV-ONLY fixture set.
#   .github/workflows/ci.yml -> broauth_ci_password, the password of an
#       ephemeral CI service container that exists only for one job.
# Placeholders (<password>, REPLACE_ME) are filtered by $PLACEHOLDER, so
# deploy/kubernetes/base/secrets.example.yaml needs no allowlist entry.
scan "db-credentials" \
    'postgres(ql)?://[A-Za-z0-9_.-]+:[^@[:space:]"]+@' \
    'docker-compose.yml' \
    'docker-compose.yml' 'docker-compose.ha.yml' 'docker-compose.lb.yml' \
    '.github/workflows/ci.yml'

echo "==> checks run=$checks (minimum expected: $EXPECTED_CHECKS)"
if [ "$checks" -lt "$EXPECTED_CHECKS" ]; then
    echo "FAIL: only $checks of $EXPECTED_CHECKS secret checks ran - one never executed." >&2
    fail=1
fi

[ "$fail" = "0" ] || exit 1
echo "==> OK: $checks secret patterns checked, each positively controlled, none skipped."

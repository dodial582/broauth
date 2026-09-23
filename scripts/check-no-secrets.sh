#!/usr/bin/env bash
# Guards the tree against COMMITTED SECRETS, and guards itself against being
# vacuously green.
#
# Why this exists, specifically
# ----------------------------
# This repository used to ship six real age identities and five signer bearer
# tokens in its local-dev compose files, on the argument that they were
# labeled LOCAL-DEV-ONLY and gated only throwaway stacks. Since DESIGN_DELTA
# #185 they are generated per installation by scripts/init-secrets.sh into a
# gitignored .env, and the KEY-MATERIAL ALLOWLIST BELOW IS EMPTY: no age
# identity and no bearer token may appear in ANY tracked file, with no
# exceptions to argue about. The old values remain in git history, where they
# are dead fixtures protecting nothing.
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
EXPECTED_CHECKS=4

# Lines that are obviously not credentials, in any file.
PLACEHOLDER='REPLACE_ME|CHANGEME|<password>|\$\{|\$\(|EXAMPLE|example\.com'

fail=0
checks=0

# A pattern with an EMPTY allowlist has no fixture left in the tree to prove it
# still matches anything - and "found nothing" would then be indistinguishable
# from "stopped looking". So the control is synthesised here, outside the
# repository, and the pattern must match it. A typo in the regex fails this
# before it can report a clean tree.
CONTROL_DIR="$(mktemp -d)"
trap 'rm -rf "$CONTROL_DIR"' EXIT
printf 'BROAUTH_AGE_IDENTITY: "AGE-SECRET-KEY-1%s"\n' "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ" >"$CONTROL_DIR/age.txt"
printf 'SIGNER_BEARER_TOKEN: "%s"\n' "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" >"$CONTROL_DIR/bearer.txt"
# The '@' and the password are spliced in at runtime (\x40, %s) so these lines
# do not themselves match the patterns below - this script is a tracked file and
# is scanned like any other.
printf 'DATABASE_URL: postgres://broauth:%s\x40postgres:5432/broauth\n' "some_real_password" >"$CONTROL_DIR/db.txt"
printf 'POSTGRES_PASSWORD: %s\n' "some_real_password" >"$CONTROL_DIR/pwenv.txt"

# scan_synthetic <name> <regex> <synthetic-control-file> [allowlisted paths...]
# With no allowlisted paths - the case for all key material since #185 - the
# tree must contain NO match at all. The control proves the regex still works.
scan_synthetic() {
    local name="$1" re="$2" control="$3"; shift 3
    local -a excl=()
    local p
    for p in "$@"; do excl+=(":!$p"); done
    if ! grep -qE "$re" "$control"; then
        echo "FAIL[$name]: positive control did not match the synthetic sample." >&2
        echo "       The pattern no longer detects anything it is supposed to detect." >&2
        fail=1
        return
    fi
    local hits
    hits="$(git grep -nE "$re" -- "${excl[@]}" ':!target' ':!**/node_modules/**' 2>/dev/null | grep -vE "$PLACEHOLDER" || true)"
    if [ -n "$hits" ]; then
        if [ "${#excl[@]}" -eq 0 ]; then
            echo "FAIL[$name]: key material in a tracked file - the allowlist for this pattern is EMPTY:" >&2
        else
            echo "FAIL[$name]: secret-shaped content outside the allowlist:" >&2
        fi
        printf '%s\n' "$hits" | sed 's/^/       /' >&2
        fail=1
    else
        if [ "${#excl[@]}" -eq 0 ]; then
            echo "==> OK[$name]: control matched the synthetic sample; zero occurrences in any tracked file"
        else
            echo "==> OK[$name]: control matched the synthetic sample; no occurrences outside the allowlist (${#excl[@]} path(s))"
        fi
    fi
    checks=$((checks + 1))
}

echo "==> Scanning tracked files for committed secrets (allowlist is explicit below)"

# --- 1. age private identities -------------------------------------------
# ALLOWLIST: EMPTY. Since #185 every identity is generated per installation
# into a gitignored .env, so an age identity in a tracked file is a defect with
# no legitimate exception - including in a compose file, a doc or a test.
scan_synthetic "age-key" \
    'AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{20}' \
    "$CONTROL_DIR/age.txt"

# --- 2. bearer tokens -----------------------------------------------------
# ALLOWLIST: EMPTY, same reasoning. Token-SHAPED only (no hyphens/underscores
# in the value), so descriptive test strings like
# "irrelevant-proxy-does-not-check-this" are not flagged while a real 64-hex
# signer token is. Case-insensitive since #185: the old pattern was lower-case only, so the five
# `SIGNER_BEARER_TOKEN:` values that sat in the compose files for months never
# matched it. The guard reported a clean tree while shipping them.
scan_synthetic "bearer-token" \
    '[Bb][Ee][Aa][Rr][Ee][Rr][_-]?[Tt][Oo][Kk][Ee][Nn]["'"'"' :=]+"?[A-Za-z0-9+/=]{32,}' \
    "$CONTROL_DIR/bearer.txt"

# --- 3. database URLs carrying credentials --------------------------------
# The compose stacks' passwords are generated per installation since #185, so
# the only allowlisted occurrence left is the ephemeral Postgres service
# container CI creates for one job and throws away. Its password is not a
# credential to anything that outlives the job.
scan_synthetic "db-credentials" \
    'postgres(ql)?://[A-Za-z0-9_.-]+:[^@[:space:]"]+@' \
    "$CONTROL_DIR/db.txt" \
    '.github/workflows/ci.yml'

# --- 4. passwords in plain environment variables --------------------------
# The URL pattern above only sees credentials inside a connection string. A
# bare `POSTGRES_PASSWORD: hunter2` is just as committed, and the inventory for
# #185 found four of them that no pattern here had ever looked at. Same
# allowlist as #3: CI's throwaway service container.
scan_synthetic "password-env" \
    '(POSTGRES_PASSWORD|PGPASSWORD|PATRONI_[A-Z_]*PASSWORD)[[:space:]]*[:=][[:space:]]*"?[A-Za-z0-9_./+-]{8,}' \
    "$CONTROL_DIR/pwenv.txt" \
    '.github/workflows/ci.yml'

echo "==> checks run=$checks (minimum expected: $EXPECTED_CHECKS)"
if [ "$checks" -lt "$EXPECTED_CHECKS" ]; then
    echo "FAIL: only $checks of $EXPECTED_CHECKS secret checks ran - one never executed." >&2
    fail=1
fi

[ "$fail" = "0" ] || exit 1
echo "==> OK: $checks secret patterns checked, each positively controlled, none skipped."

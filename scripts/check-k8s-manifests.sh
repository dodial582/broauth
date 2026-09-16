#!/usr/bin/env bash
# Guards the Kubernetes base manifests against SILENTLY REGRESSING.
#
# Why this exists, specifically
# ----------------------------
# A live kind run (docs/DESIGN_DELTA.md #165) found the DKG `wait-for-signers`
# init container hangs forever when its `/dev/tcp/<host>/<port>` probe runs
# under `/bin/sh`: the image's /bin/sh is dash, which has no `/dev/tcp` builtin,
# so the loop can never succeed and the whole DKG ceremony never starts
# (Init:0/2). The fix pins that init to `/bin/bash`. Nothing else exercises
# these manifests - `cargo test` does not, and the full k8s-validate.sh needs a
# live cluster - so a revert to `/bin/sh` would pass every existing check and
# only surface on a real deployment. This is the same "the check silently never
# ran" shape as check-policy-sandbox.sh and check-verifier-tests.sh.
#
# These assertions need NO cluster. They read the manifests statically and
# assert on the SHAPE of the run itself:
#
#   * the file and the container block being asserted on must be found
#     (a manifest that changed shape must turn this red, not vacuously green)
#   * at least EXPECTED_MIN assertions must actually be evaluated
#   * every assertion must hold
#
# Adding assertions keeps this green. Removing one, or a manifest drifting so an
# assertion can no longer find its target, turns it red.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

BASE="deploy/kubernetes/base"

# Raise this when assertions are added, never lower it to make a red build green.
EXPECTED_MIN=1

ran=0
fail=0

echo "==> Static assertions on $BASE (no cluster needed)"

# --- Assertion 1: DKG wait-for-signers probes /dev/tcp under /bin/bash -------
dkg="$BASE/dkg-job.yaml"
if [ ! -f "$dkg" ]; then
    echo "FAIL: $dkg is missing - the base changed shape." >&2
    exit 1
fi
# The wait-for-signers container block, up to the next container.
wfs="$(awk '/- name: wait-for-signers/{c=1} c&&/- name: install-signers-json/{c=0} c' "$dkg")"
if [ -z "$wfs" ]; then
    echo "FAIL: could not find the wait-for-signers init container in $dkg." >&2
    echo "      The manifest changed shape; this guard can no longer assert on it." >&2
    exit 1
fi
# Inspect only the real command, never comments (which name both shells):
# strip whole-line YAML comments first, then read the interpreter and probe.
code="$(printf '%s\n' "$wfs" | grep -vE '^[[:space:]]*#')"
shell="$(printf '%s\n' "$code" | grep -oE '/bin/(bash|sh)' | head -1)"
if printf '%s\n' "$code" | grep -q '/dev/tcp'; then
    ran=$((ran + 1))
    if [ "$shell" = "/bin/bash" ]; then
        echo "==> OK: DKG wait-for-signers probes with /dev/tcp under /bin/bash"
    else
        echo "FAIL: DKG wait-for-signers uses /dev/tcp under '${shell:-unknown}', not /bin/bash." >&2
        echo "      dash has no /dev/tcp, so the ceremony would hang forever." >&2
        echo "      See docs/DESIGN_DELTA.md #165." >&2
        fail=1
    fi
else
    # The probe no longer uses /dev/tcp. That is a legitimate rewrite, but this
    # guard can then no longer assert the shell invariant - fail loudly so a
    # human re-points it (a silently N/A guard is exactly what this file exists
    # to prevent), and confirms the replacement tool is actually in the image.
    echo "FAIL: wait-for-signers no longer uses /dev/tcp - this shell guard is now" >&2
    echo "      vacuous. Update scripts/check-k8s-manifests.sh to assert whatever" >&2
    echo "      the probe uses now (and that the image ships it)." >&2
    fail=1
fi

echo "==> assertions evaluated=$ran (minimum expected: $EXPECTED_MIN)"
if [ "$ran" -lt "$EXPECTED_MIN" ]; then
    echo "FAIL: only $ran assertion(s) ran, expected at least $EXPECTED_MIN - a check never ran." >&2
    fail=1
fi

[ "$fail" = "0" ] || exit 1
echo "==> OK: $ran K8s manifest assertion(s) ran and passed, none skipped."

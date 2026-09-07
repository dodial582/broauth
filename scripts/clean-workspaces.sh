#!/usr/bin/env bash
# DEV-ENVIRONMENT HYGIENE. Not part of the product, not shipped in any image,
# not run by CI. It exists because of a real incident on a development machine,
# described below.
#
#   ./scripts/clean-workspaces.sh            # report only, deletes nothing
#   ./scripts/clean-workspaces.sh --force    # actually remove
#   ./scripts/clean-workspaces.sh --force --include-primary   # this repo too
#
# WHY
# ---
# Verifying from a fresh clone is a standing rule for this repository, and a
# fresh clone that runs the test suite grows a ~20GB `target/`. Five of them
# accumulated across one working session, reached 86GB, filled the root
# filesystem, and Postgres PANICked mid-checkpoint:
#
#   PANIC: could not write to file "pg_logical/replorigin_checkpoint.tmp":
#          No space left on device
#
# The database recovered by itself on restart with nothing lost. The lesson is
# not that recovery works - it is that nothing was reclaiming these, and a
# dev-machine outage is a poor way to discover that.
#
# WHAT IT REMOVES
# ---------------
# Cargo `target/` directories only, in places this project's own workflow
# creates them. Every one is a build artifact and rebuilds from source. It
# does NOT touch Docker volumes, `.policy-live/`, `.pgdata/`, secrets, or any
# git checkout itself - only build output inside them.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

FORCE=0
INCLUDE_PRIMARY=0
for arg in "$@"; do
    case "$arg" in
        --force|-f) FORCE=1 ;;
        --include-primary) INCLUDE_PRIMARY=1 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

# Candidate roots, in the order this project actually creates them.
CANDIDATES=()

# 1. Redirected CARGO_TARGET_DIRs used when building a clone whose checkout
#    lives on a small tmpfs. These belong to nobody once the clone is gone.
for d in "$HOME"/.cache/broauth-*-target; do
    [ -d "$d" ] && CANDIDATES+=("$d")
done

# 2. target/ inside any git worktree of this repository other than the primary.
if git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    while read -r wt; do
        [ -z "$wt" ] && continue
        [ "$wt" = "$REPO_ROOT" ] && continue
        [ -d "$wt/target" ] && CANDIDATES+=("$wt/target")
    done < <(git -C "$REPO_ROOT" worktree list --porcelain 2>/dev/null \
             | awk '/^worktree /{print $2}')
fi

# 3. target/ inside throwaway clones under the agent scratchpad and /tmp.
for base in /tmp/claude-*/*/*/scratchpad /tmp; do
    [ -d "$base" ] || continue
    while read -r t; do
        [ -n "$t" ] && CANDIDATES+=("$t")
    done < <(find "$base" -maxdepth 3 -type d -name target 2>/dev/null)
done

# 4. The primary checkout, only when asked.
if [ "$INCLUDE_PRIMARY" = "1" ] && [ -d "$REPO_ROOT/target" ]; then
    CANDIDATES+=("$REPO_ROOT/target")
fi

if [ "${#CANDIDATES[@]}" -eq 0 ]; then
    echo "Nothing to clean."
    exit 0
fi

# De-duplicate: a clone's target/ is often a symlink into ~/.cache, so the same
# bytes can be reached by two paths. Resolve before measuring or the report
# double-counts.
declare -A seen=()
TARGETS=()
for c in "${CANDIDATES[@]}"; do
    real="$(readlink -f "$c" 2>/dev/null || echo "$c")"
    [ -e "$real" ] || continue
    if [ -z "${seen[$real]+x}" ]; then
        seen[$real]=1
        TARGETS+=("$real")
    fi
done

echo "Cargo build directories found:"
total_kb=0
for t in "${TARGETS[@]}"; do
    kb="$(du -sk "$t" 2>/dev/null | cut -f1)"
    total_kb=$((total_kb + kb))
    printf '  %8s  %s\n' "$(du -sh "$t" 2>/dev/null | cut -f1)" "$t"
done
printf '  %8s  TOTAL\n' "$(numfmt --to=iec --from-unit=1024 "$total_kb" 2>/dev/null || echo "${total_kb}K")"

if [ "$FORCE" != "1" ]; then
    echo
    echo "Report only. Re-run with --force to remove them."
    echo "(The primary checkout at $REPO_ROOT is excluded; add --include-primary.)"
    exit 0
fi

echo
for t in "${TARGETS[@]}"; do
    rm -rf "$t" && echo "  removed $t"
done
# A clone whose target/ was a symlink into a now-deleted cache dir is left
# with a dangling link; clear those so the next `cargo build` recreates a
# real directory instead of failing.
for c in "${CANDIDATES[@]}"; do
    [ -L "$c" ] && [ ! -e "$c" ] && rm -f "$c" && echo "  removed dangling symlink $c"
done
echo
echo "Disk after:"
df -h "$REPO_ROOT" | tail -1

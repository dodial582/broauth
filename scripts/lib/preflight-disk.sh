#!/usr/bin/env bash
# Fail before cargo does, with a number, instead of 20 fake compile errors.
#
# Why this exists, specifically
# ----------------------------
# Running out of disk during a cargo build does not say "out of disk". It says
#
#     rustc-LLVM ERROR: IO failure on output stream: No space left on device
#     error: linking with `cc` failed: exit status: 1
#     error: could not compile `broauth-server` (test "api_tests")
#     ... x20
#
# which is indistinguishable from a code defect, and was twice read as one
# (2026-10-05). The root cause was a 62 GiB `target/` on a 99%-full
# filesystem. Both runs were lost to diagnosis, not to the build.
#
# The floor, measured rather than guessed
# ---------------------------------------
# `cargo clean && CARGO_INCREMENTAL=0 cargo test --workspace`, sampling
# `df` and `du target` every 5 s, twice:
#
#   run 1 (aborted at 52/84 suites)  consumed 18.4 GiB, peak target 18.2 GiB
#   run 2 (complete, 307 passed)     consumed 18.4 GiB, peak target 18.2 GiB
#
# Both agree, so DEFAULT_FLOOR_GIB is 25: the measured 18.4 plus headroom for
# the transient linker objects that are exactly where ENOSPC struck. Raise it
# if `cargo test --workspace` grows; do not lower it on the strength of one
# green run on a quiet machine.
#
# Usage, after the caller has set REPO_ROOT:
#
#     . "$REPO_ROOT/scripts/lib/preflight-disk.sh"
#     require_disk || exit 1          # 25 GiB
#     require_disk 40 || exit 1       # a bigger job
#
# Honest limits: this checks free space at one instant, on the filesystem
# holding `target/`. It cannot see a concurrent build eating the same disk,
# and it does not reserve anything.

# shellcheck shell=bash

DEFAULT_FLOOR_GIB=25

require_disk() {
    local need_gib="${1:-$DEFAULT_FLOOR_GIB}"
    local target="${CARGO_TARGET_DIR:-${REPO_ROOT:-.}/target}"
    # The parent, because target/ itself may not exist yet on a clean tree.
    local probe
    probe="$(dirname "$target")"
    [ -d "$probe" ] || probe="."

    local avail_gib mount
    avail_gib="$(df -BG --output=avail "$probe" 2>/dev/null | tail -1 | tr -dc '0-9')"
    mount="$(df --output=target "$probe" 2>/dev/null | tail -1)"

    if [ -z "$avail_gib" ]; then
        echo "FAIL: cannot read free space for $probe - refusing to start a build blind." >&2
        return 1
    fi
    if [ "$avail_gib" -ge "$need_gib" ]; then
        return 0
    fi

    # One message, naming the shortfall and only the safe places to reclaim.
    local have_target
    have_target="$(du -sh "$target" 2>/dev/null | cut -f1)"
    {
        echo "FAIL: not enough disk for a cargo build."
        echo "      ${avail_gib}GiB free on ${mount:-?}, ${need_gib}GiB required - SHORT BY $((need_gib - avail_gib))GiB."
        echo "      A cold 'cargo test --workspace' consumes 18.4GiB (measured twice, 2026-10-05)."
        echo "      Reclaim safely:"
        echo "        cargo clean                 # this worktree's target/ is currently ${have_target:-absent}"
        echo "        docker builder prune        # build cache only - touches no volume and no running image"
        echo "      Do NOT reclaim by removing docker volumes or anything under ~/broauth-evidence."
    } >&2
    return 1
}

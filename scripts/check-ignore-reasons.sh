#!/usr/bin/env bash
# Guards against an `#[ignore]` that does not say why the test is ignored, and
# guards itself against being vacuously green.
#
# Why this exists, specifically
# ----------------------------
# `cargo test --workspace`'s summary reports "N ignored" and nothing else. Every ignored
# test in this repo is a live-stack drill, a real-process test, or a
# measurement - each needs something specific before it means anything. At RC1
# eight of them were bare `#[ignore]`, so the only way to learn what they
# needed was to read the file, and the README's description of the ignored set
# was wrong for exactly that reason (docs/DESIGN_DELTA.md #170). A reason is
# printed by the test runner on every run (`test <name> ... ignored, <reason>`),
# so it travels with the test. (`cargo test -- --list` does not print it.)
#
# Rule: every `#[ignore ...]` attribute on a line of its own in a tracked `.rs`
# file must be `#[ignore = "<non-empty reason>"]`. Bare `#[ignore]`, an empty
# reason, and a `cfg_attr(..., ignore)` without a reason all fail.
#
# Run shape: a scan that walks zero files, or a pattern that silently stops
# matching, would report "no bare ignores" and pass. So (1) the matcher must
# still classify two inline fixtures correctly (a POSITIVE CONTROL), and (2) the
# scan must walk at least one .rs file and find at least one ignore attribute.
# There is deliberately no fixed floor (an earlier version required >= 35, the
# RC1 count): un-ignoring a test is an improvement and must not turn this red.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

ANY='^[[:space:]]*#\[(ignore|cfg_attr\(.*ignore)'
GOOD='#\[(ignore|cfg_attr\(.*ignore)[[:space:]]*=[[:space:]]*"[^"]*[^"[:space:]][^"]*"'

# POSITIVE CONTROL: the classifier must reject a bare/empty ignore and accept a
# reasoned one. If either assertion fails, the patterns are broken.
if ! printf '    #[ignore]\n' | grep -qE "$ANY" \
   || printf '    #[ignore]\n' | grep -qE "$GOOD" \
   || printf '#[ignore = ""]\n' | grep -qE "$GOOD" \
   || ! printf '#[ignore = "live: needs the stack"]\n' | grep -qE "$GOOD"; then
    echo "FAIL: positive control - the ignore classifier no longer tells a bare" >&2
    echo "      #[ignore] from a reasoned one. Fix scripts/check-ignore-reasons.sh." >&2
    exit 1
fi
echo "==> OK: control - bare and empty-reason ignores rejected, reasoned ignore accepted"

rs_files="$(git ls-files -- '*.rs' ':!target' | wc -l | tr -d ' ')"
all="$(git grep -nE "$ANY" -- '*.rs' ':!target' || true)"
total=0
[ -n "$all" ] && total="$(printf '%s\n' "$all" | wc -l | tr -d ' ')"

if [ "$rs_files" -eq 0 ] || [ "$total" -eq 0 ]; then
    echo "FAIL: vacuous scan - $rs_files .rs files walked, $total #[ignore] attributes found." >&2
    echo "      The scan is broken (or every ignore was removed - then delete this guard)." >&2
    exit 1
fi

bare="$(printf '%s\n' "$all" | grep -vE "$GOOD" || true)"
if [ -n "$bare" ]; then
    echo "FAIL: #[ignore] without a reason - write #[ignore = \"what it needs\"]:" >&2
    printf '%s\n' "$bare" | sed 's/^/       /' >&2
    exit 1
fi

echo "==> OK: all $total #[ignore] attributes carry a reason ($rs_files .rs files scanned)"

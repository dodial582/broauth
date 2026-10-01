#!/usr/bin/env bash
# Guards the docs against citing things that do not exist or did not execute.
#
# Why this exists, specifically
# ----------------------------
# The recurring defect in this repo's docs has not been wrong numbers but
# references to nothing: a commit hash that never existed in this repository
# (docs/DESIGN_DELTA.md #168) and "ran in CI" claims for guards whose runs
# executed 0 steps (docs/AUDIT_PACKAGE.md, corrected 2026-09-21). Both are
# mechanically checkable, so they are checked.
#
# Rules, over every tracked *.md file:
#   1. Every 7-40 char lower-case hex token (not preceded by `sha256:`, not
#      all digits) must resolve with `git cat-file -e <token>^{commit}` -
#      unless docs/evidence/reference-allowlist.tsv lists it with a reason.
#      An allowlisted `cited-as-nonexistent` token must still NOT resolve, and
#      an allowlist entry that is no longer cited anywhere fails (stale). An
#      entry may name the one file its exemption applies to (4th column), so a
#      deliberately fake hash quoted in one doc cannot hide the same hash
#      injected anywhere else.
#   2. Every Actions run ID (11 digits, starting with 3) must appear in
#      docs/evidence/actions-runs.tsv, a snapshot of the GitHub API. A run
#      that executed 0 steps may be cited only in a paragraph that says so
#      ("0 steps", "billing", "blocked", "never executed", ...): a 0-step
#      run is evidence that nothing ran, never evidence that something did.
#
# The snapshot exists because some runs live in a private repository CI cannot
# read (the old dodialfayed583-source/broauth). Every run prints how many cited
# runs per repository were checked only against the snapshot. `--live-here`
# (what CI runs) re-verifies the rows on the current repository with the job's
# own token. `--live` re-queries every snapshot row through `gh api` (the run must
# exist and its executed-step count must match); `--refresh` rewrites the
# snapshot for any newly cited run IDs. Both need `gh` authenticated with read
# access to the repository named in each row.
#
# Reachability: every cited commit and every cited run's head commit must be
# reachable from an APPROVED remote ref - main, archive/*, or a tag - read with
# `git ls-remote origin` at check time (fails closed if the remote cannot be
# read). Existing in the local clone is not enough.
#
# Run shape: fails if no Markdown was scanned, if no commit token or no run ID
# was found, if the snapshot is empty, or if the clone is shallow (every hash
# would fail to resolve - fetch full history: actions/checkout fetch-depth: 0).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

MODE="${1:-}"
if [ "$(git rev-parse --is-shallow-repository)" = "true" ]; then
    echo "FAIL: shallow clone - commit citations cannot be resolved. Fetch full history." >&2
    exit 1
fi

exec python3 - "$MODE" <<'PY'
import re, subprocess, sys

mode = sys.argv[1]
ALLOW = "docs/evidence/reference-allowlist.tsv"
RUNS = "docs/evidence/actions-runs.tsv"
HEX = re.compile(r"(?<![0-9A-Za-z:/@_.-])([0-9a-f]{7,40})(?![0-9A-Za-z_-])")
RUN = re.compile(r"(?<!\d)(3\d{10})(?!\d)")
ZERO = re.compile(r"\b0 steps\b|executed 0\b|\bzero steps\b|\b0-step\b|not started|"
                  r"\bbilling\b|\bblocked\b|never executed|executed \*\*0 steps", re.I)

def rows(path):
    with open(path, encoding="utf-8") as fh:
        return [l.rstrip("\n").split("\t") for l in fh if l.strip() and not l.startswith("#")]

def resolves(tok):
    return subprocess.run(["git", "cat-file", "-e", tok + "^{commit}"],
                          capture_output=True).returncode == 0

# Approved refs, read from the REMOTE, never from local refs: a commit that
# exists only in one clone (or only behind a stale remote-tracking ref for a
# branch the remote has deleted) is not evidence anyone else can check. That
# gap let this guard pass locally and fail in CI (DESIGN_DELTA #175).
APPROVED = re.compile(r"^refs/(heads/main|heads/archive/.+|tags/.+)$")
ls = subprocess.run(["git", "ls-remote", "origin"], capture_output=True, text=True)
if ls.returncode != 0 or not ls.stdout.strip():
    sys.exit("FAIL: cannot list the remote's refs (git ls-remote origin) - "
             "reachability cannot be checked, so nothing is verified.")
approved_tips = {}
for line in ls.stdout.splitlines():
    sha, ref = line.split("\t")
    ref = ref[:-3] if ref.endswith("^{}") else ref   # peeled annotated tag
    if APPROVED.match(ref):
        approved_tips[ref] = sha
missing_tips = [r for r, sha in approved_tips.items() if not resolves(sha)]
if missing_tips:
    sys.exit("FAIL: approved remote refs not present locally (fetch them first): "
             + ", ".join(missing_tips[:5]))
reachable = set(subprocess.run(["git", "rev-list", *sorted(set(approved_tips.values()))],
                               capture_output=True, text=True, check=True).stdout.split())

# A citation may name a TREE as well as a commit. "source commit <c>, tree <t>"
# is the sharpest identity a local audit can give - the tree is what was
# actually read, and it is immune to a commit being amended underneath it.
# This guard used to resolve every token with `^{commit}` only, so a genuine
# tree hash failed exactly like a fabricated one (docs/REVOCATION_COMPLETENESS.md).
# Accept a tree ONLY when it is the tree of a commit reachable from an approved
# remote ref: an invented 40-hex string still resolves to nothing, and a tree
# from someone's unpushed work is still refused.
reachable_trees = set()
if reachable:
    _trees = subprocess.run(["git", "rev-list", "--format=%T", "--no-commit-header",
                             *sorted(set(approved_tips.values()))],
                            capture_output=True, text=True, check=True).stdout.split()
    reachable_trees = set(_trees)

def approved_tree(tok):
    """Full SHA of tok if it is the tree of an approved-reachable commit."""
    full = subprocess.run(["git", "rev-parse", "-q", "--verify", tok + "^{tree}"],
                          capture_output=True, text=True).stdout.strip()
    return full if full in reachable_trees else None

def approved(tok):
    """Full SHA of tok if it is reachable from an approved remote ref, else None."""
    full = subprocess.run(["git", "rev-parse", "-q", "--verify", tok + "^{commit}"],
                          capture_output=True, text=True).stdout.strip()
    return full if full in reachable else None

allow = {r[0]: r[1] for r in rows(ALLOW)}
# Optional 4th column: the only file in which the exemption applies.
scope = {r[0]: r[3] for r in rows(ALLOW) if len(r) > 3 and r[3]}
runs = {r[0]: r for r in rows(RUNS)}
files = subprocess.run(["git", "ls-files", "*.md"], capture_output=True,
                       text=True, check=True).stdout.split()
fail = []
trees_checked = 0
hexes, runids = {}, {}
for f in files:
    with open(f, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    # The paragraph around each line (blank-line delimited): a sentence that
    # says "executed 0 steps" often wraps onto the next line.
    para, start = [], 0
    for i, l in enumerate(lines + [""]):
        if not l.strip():
            para += [" ".join(lines[start:i])] * (i - start + 1)
            start = i + 1
    for n, line in enumerate(lines, 1):
        for m in HEX.finditer(line):
            t = m.group(1)
            if t.isdigit() or "sha256:" in line[max(0, m.start() - 8):m.start()]:
                continue
            hexes.setdefault(t, []).append(f"{f}:{n}")
        for m in RUN.finditer(line):
            runids.setdefault(m.group(1), []).append((f"{f}:{n}", para[n - 1]))

if not files or not runs:
    sys.exit("FAIL: nothing to check (no Markdown files, or an empty run snapshot) - vacuous.")

# --refresh: add snapshot rows for newly cited runs, via gh.
if mode == "--refresh":
    import json
    missing = [r for r in runids if r not in runs]
    # Repositories already in the snapshot, plus this clone's own GitHub
    # repository (runs move with the repo: 2026-09-22 migration, #173).
    repos = {r[1] for r in runs.values()}
    here = subprocess.run(["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
                          capture_output=True, text=True)
    if here.returncode == 0 and here.stdout.strip():
        repos.add(here.stdout.strip())
    repos = sorted(repos)
    with open(RUNS, "a", encoding="utf-8") as out:
        for rid in missing:
            for repo in repos:
                p = subprocess.run(["gh", "api", f"repos/{repo}/actions/runs/{rid}"],
                                   capture_output=True, text=True)
                if p.returncode:
                    continue
                meta = json.loads(p.stdout)
                jobs = json.loads(subprocess.run(
                    ["gh", "api", f"repos/{repo}/actions/runs/{rid}/jobs?per_page=100&filter=all"],
                    capture_output=True, text=True, check=True).stdout)
                steps = sum(len(j["steps"]) for j in jobs["jobs"])
                out.write("\t".join([rid, repo, str(steps), meta["name"], meta["head_sha"],
                                     meta["created_at"], str(meta["conclusion"])]) + "\n")
                print(f"added {rid} ({repo}, {steps} steps)")
                break
            else:
                print(f"NOT FOUND in {repos}: {rid}")
    sys.exit(0)

# 1. commit citations
commits_checked = 0
for t, where in sorted(hexes.items()):
    kind = allow.get(t)
    if kind and t in scope:
        outside = [w for w in where if not w.startswith(scope[t] + ":")]
        if outside:
            fail.append(f"{t} is exempt only in {scope[t]} but is cited at {', '.join(outside[:3])}")
        where = [w for w in where if w.startswith(scope[t] + ":")]
        if not where:
            continue
    if kind == "not-a-commit":
        continue
    if kind == "cited-as-nonexistent":
        if resolves(t):
            fail.append(f"{t} is allowlisted as nonexistent but now resolves ({where[0]})")
        continue
    commits_checked += 1
    if not resolves(t):
        # Not a commit - it may still be a legitimately cited TREE.
        if approved_tree(t):
            trees_checked += 1
            continue
        fail.append(f"commit {t} does not exist in this repository - cited at {', '.join(where[:3])}")
    elif not approved(t):
        fail.append(f"commit {t} exists locally but is not reachable from an approved remote ref "
                    f"(main, archive/*, tags) - cited at {', '.join(where[:3])}")
for t in allow:
    if t not in hexes:
        fail.append(f"allowlist entry {t} is no longer cited anywhere - remove it from {ALLOW}")

# 2. run citations
for rid, cites in sorted(runids.items()):
    row = runs.get(rid)
    if not row:
        fail.append(f"run {rid} is not in {RUNS} (cited at {cites[0][0]}); run with --refresh, then review")
        continue
    if not resolves(row[4]):
        fail.append(f"run {rid}'s head commit {row[4][:7]} does not exist in this repository")
    elif not approved(row[4]):
        fail.append(f"run {rid}'s head commit {row[4][:7]} is not reachable from an approved remote ref "
                    f"(main, archive/*, tags)")
    if row[2] == "0":
        for where, line in cites:
            if not ZERO.search(line):  # `line` is the enclosing paragraph
                fail.append(f"run {rid} executed 0 steps but is cited as evidence at {where} "
                            f"without saying so")

# --live: re-verify the snapshot itself.
if mode == "--live":
    import json
    for rid, row in sorted(runs.items()):
        p = subprocess.run(["gh", "api", f"repos/{row[1]}/actions/runs/{rid}/jobs?per_page=100&filter=all"],
                           capture_output=True, text=True)
        if p.returncode:
            fail.append(f"--live: run {rid} not readable in {row[1]}")
            continue
        steps = sum(len(j["steps"]) for j in json.loads(p.stdout)["jobs"])
        if str(steps) != row[2]:
            fail.append(f"--live: run {rid} has {steps} steps, snapshot says {row[2]}")
    print(f"==> --live: re-verified {len(runs)} snapshot rows against the GitHub API")

# --live-here: re-verify the rows on THIS repository - what CI's own token can
# read - and say exactly how many rows could only be checked against the
# committed snapshot because they live in a repository this token cannot read
# (the old, private dodialfayed583-source/broauth).
if mode == "--live-here":
    import json, os
    here = os.environ.get("GITHUB_REPOSITORY") or subprocess.run(
        ["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
        capture_output=True, text=True).stdout.strip()
    if not here:
        sys.exit("FAIL: --live-here cannot determine this repository")
    live = 0
    for rid, row in sorted(runs.items()):
        if row[1] != here:
            continue
        p = subprocess.run(["gh", "api", f"repos/{here}/actions/runs/{rid}/jobs?per_page=100&filter=all"],
                           capture_output=True, text=True)
        if p.returncode:
            fail.append(f"--live-here: run {rid} is recorded as on {here} but is not readable there")
            continue
        steps = sum(len(j["steps"]) for j in json.loads(p.stdout)["jobs"])
        if str(steps) != row[2]:
            fail.append(f"--live-here: run {rid} has {steps} steps, snapshot says {row[2]}")
        live += 1
    print(f"==> --live-here: {live} snapshot rows on {here} re-verified against the GitHub API")
    # FAIL CLOSED. Verifying 0 rows live is a pass only when the snapshot claims
    # no rows on this repository at all: then there is genuinely nothing here to
    # re-check. If the snapshot DOES claim rows here and none were verified, the
    # live check silently did nothing - a skip, a filter that stopped matching,
    # or an API that answered without being read - and "0 verified" must never
    # read as "all good". (Rows for other repositories stay snapshot-only by
    # design: CI's token cannot read them. Counted from the snapshot itself, not
    # from the loop, so a broken loop cannot also hide the expectation.)
    expected_here = sum(1 for row in runs.values() if row[1] == here)
    if expected_here and live == 0:
        fail.append(f"--live-here: the snapshot records {expected_here} run(s) on {here}, "
                    f"but 0 were re-verified live - the live check verified nothing")

if commits_checked == 0 or not runids:
    fail.append(f"vacuous scan: {commits_checked} commit citations, {len(runids)} run IDs found")

for f in fail:
    print("FAIL: " + f, file=sys.stderr)
if fail:
    sys.exit(1)
zero = sum(1 for r in runids if runs[r][2] == "0")
# Say, every time, which cited runs were checked only against the snapshot.
import collections
by_repo = collections.Counter(runs[r][1] for r in runids)
verified_live_repo = None
if mode == "--live-here":
    import os
    verified_live_repo = os.environ.get("GITHUB_REPOSITORY") or subprocess.run(
        ["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
        capture_output=True, text=True).stdout.strip()
for repo, n in sorted(by_repo.items()):
    how = ("re-verified live" if mode == "--live" or repo == verified_live_repo
           else "checked against the committed snapshot only (not live)")
    print(f"==> cited run IDs on {repo}: {n} - {how}")
print(f"==> {trees_checked} cited tree object(s), each the tree of an approved-reachable commit")
print(f"==> OK: {commits_checked} commit citations resolve; {len(allow)} allowlisted non-commits; "
      f"{len(runids)} run IDs in the snapshot ({zero} with 0 steps, each cited as such) "
      f"across {len(files)} Markdown files")
PY

#!/usr/bin/env python3
"""Flag sentences that assert CI *execution* without saying which run.

Why this exists, specifically
-----------------------------
docs/AUDIT_PACKAGE.md said two guards "have been observed failing on an
injected regression in CI" when no run had ever done so (corrected 2026-09-21),
and deploy/kubernetes/README.md said assertions "run in CI" that had never
executed. Since 2026-09-16 every Actions run has executed 0 steps, so a
sentence saying something ran in CI is only checkable if it names the run.

Rule: a sentence that says something ran / passed / failed / was observed /
executed in CI must carry either
  * an Actions run ID (an 11-digit number starting with 3), or
  * an explicit negation ("never ran/executed/run in CI", "never in CI",
    "0 steps", "not yet run", ...).
A sentence that only says something is *wired into* / *added to* CI is not an
execution claim and is not flagged.

This is a lint, not proof: a hit is a sentence a human must trace or reword.

NOT WIRED INTO CI, deliberately. Measured 2026-09-21 on README, the
announcement draft and the 19 reviewer-path docs: 24 hits, hand-classified as
9 real execution claims without a run ID (all since traced or scoped; see
docs/DESIGN_DELTA.md #170) and 15 false positives - design descriptions
("gated to main's green CI"), configuration facts ("CI never sets it") and
statements of absence. False-positive rate 15/24 = 62.5%. It also works per
sentence, so a claim traced one sentence later or elsewhere in the same ledger
entry is still flagged. As a gate it would train people to reword sentences
rather than trace them; run it by hand with --report during doc review.

Usage: scripts/check-ci-claims.py [FILE.md ...]   (default: every tracked
*.md). Exit 1 if any sentence is flagged. `--report` prints hits but exits 0.
"""
import re
import subprocess
import sys

CI = r"(?:\bCI\b|GitHub Actions|\bActions\b(?= run)|\bworkflow run\b|ci\.yml)"
EXEC = (
    r"\b(?:ran|runs|run|running|passed|passes|pass|passing|green|red|failed|fails|"
    r"failing|observed|executed|executes|exercised|verified|confirmed|caught|"
    r"catches|succeeded|went red|goes red|turned red|turns red)\b"
)
# Evidence that makes the sentence checkable, or honest about not having run.
RUN_ID = r"\b3\d{10}\b"
NEGATION = (
    r"\bnever\b[^.]{0,60}\b(?:ran|run|runs|executed|execute|observed|in CI)\b|"
    r"\bnot (?:yet )?(?:been )?(?:run|executed|observed)\b|"
    r"\b0 steps\b|\bzero steps\b|\bbilling\b|\bblocked run\b|\bunobserved\b|"
    r"\bno (?:CI )?run\b|\bwould\b|\bwill\b|\bshould\b|\bmust\b|\bonce\b[^.]{0,40}\brestored\b"
)
WIRING_ONLY = r"\b(?:wired into|added to|added in|job in|runs? on every push|step of)\b"

SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z*`(\[_~])")


def sentences(text):
    # Paragraph-level join so a sentence wrapped across lines is one unit;
    # table rows and list items are their own paragraphs.
    for block in re.split(r"\n\s*\n|\n(?=\s*[|*-] )|\n(?=\s*\d+\. )", text):
        flat = " ".join(line.strip() for line in block.splitlines())
        yield from SENT.split(flat)


def lines_of(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def check(path):
    text = lines_of(path)
    # Skip fenced code: commands are not claims.
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    hits = []
    for s in sentences(text):
        if not re.search(CI, s):
            continue
        # The execution verb must sit near the CI mention (same clause-ish).
        near = False
        for m in re.finditer(CI, s):
            window = s[max(0, m.start() - 80): m.end() + 80]
            if re.search(EXEC, window, re.I):
                near = True
                break
        if not near:
            continue
        if re.search(RUN_ID, s) or re.search(NEGATION, s, re.I):
            continue
        if re.search(WIRING_ONLY, s, re.I) and not re.search(
            r"\b(?:passed|failed|observed|green|red|executed|ran)\b", s, re.I
        ):
            continue
        hits.append(s.strip())
    return hits


def main(argv):
    report = "--report" in argv
    files = [a for a in argv if not a.startswith("--")]
    if not files:
        files = subprocess.run(
            ["git", "ls-files", "*.md"], capture_output=True, text=True, check=True
        ).stdout.split()
    if not files:
        print("FAIL: no Markdown files to scan - the check would pass vacuously.", file=sys.stderr)
        return 1
    total = 0
    for f in files:
        for h in check(f):
            total += 1
            print(f"{f}: {h[:300]}")
    print(f"==> {total} CI-execution claim(s) without a run ID or explicit negation, in {len(files)} file(s)")
    return 0 if (report or total == 0) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

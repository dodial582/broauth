#!/usr/bin/env python3
"""Draw the seeded random sample of DESIGN_DELTA claim lines used for the
citation-validity check (docs/DESIGN_DELTA.md #170, #171).

Committed so the sample can be re-drawn exactly: the population definition and
the draw below are the code that drew the 2026-09-21 sample, recovered verbatim
from that session. Run against the DESIGN_DELTA revision it was drawn from:

    scripts/sample-dd-claims.py --rev 23dfaa2          # population=306, 40 lines

Population: non-blank, non-heading lines of docs/DESIGN_DELTA.md that look like
a claim (a number with a unit, an N/N ratio, "N of M", "N passed/failed/
ignored", or verified/observed/measured/proven/confirmed), excluding lines
written by the 2026-09-21 reconciliation itself. Draw: Python's `random`
(Mersenne Twister), `random.seed(SEED); random.sample(population, N)` - stable
across CPython 3.x for integer seeds.

Output: one line per sampled claim, `L<line>\t<text>`. Checking each citation
is a separate, manual step (see #170).
"""
import argparse
import random
import re
import subprocess
import sys

CLAIM = re.compile(
    r'(\d[\d,.]*\s*(ms|µs|s|sec|seconds|min|%|MiB|MB|GB|req/s|rps|qps|logins/s|/s|cores?|x|×)\b)'
    r'|(\b\d[\d,]*\s*/\s*\d[\d,]*\b)'  # N/N ratios
    r'|(\b\d[\d,]*\s+of\s+\d[\d,]*\b)'  # N of M
    r'|(\b\d+\s+(passed|failed|ignored)\b)'
    r'|\b(verified|observed|measured|proven|confirmed)\b', re.I)


def population(lines):
    return [i for i, l in enumerate(lines)
            if l.strip() and not l.strip().startswith('#') and CLAIM.search(l)
            and 'reconciliation 2026-09-21' not in l and '2026-09-21' not in l]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rev', required=True, help='git revision of docs/DESIGN_DELTA.md to sample')
    ap.add_argument('--seed', type=int, default=20260921)
    ap.add_argument('-n', type=int, default=40)
    a = ap.parse_args()
    text = subprocess.run(['git', 'show', f'{a.rev}:docs/DESIGN_DELTA.md'],
                          capture_output=True, text=True, check=True).stdout
    lines = text.split('\n')
    pop = population(lines)
    random.seed(a.seed)
    sample = sorted(random.sample(pop, a.n))
    print(f'# rev={a.rev} population={len(pop)} seed={a.seed} n={a.n} python={sys.version.split()[0]}')
    for i in sample:
        print(f'L{i + 1}\t{re.sub(r"\s+", " ", lines[i].strip())[:160]}')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Require all release policy harnesses to execute natively, without skips."""
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
SUITES={'test-release-control.py':34,'test-release-set.py':16,'test-component-evidence.py':8}


def main():
    for name,minimum in SUITES.items():
        process=subprocess.run([sys.executable,str(ROOT/'scripts'/name)],capture_output=True,text=True,check=False)
        print(process.stdout,end='');print(process.stderr,end='',file=sys.stderr)
        if process.returncode:
            print(f'{name}: native exit {process.returncode}',file=sys.stderr);return process.returncode
        counts=re.findall(r'^Ran (\d+) tests? in ',process.stderr,re.M)
        if len(counts)!=1 or int(counts[0])<minimum or re.search(r'\bskipped\b',process.stderr,re.I) or not re.search(r'^OK$',process.stderr,re.M):
            print(f'{name}: missing, reduced or skipped test execution',file=sys.stderr);return 1
        print(f'{name}: native exit 0; {counts[0]} executed; none skipped')
    return 0


if __name__=='__main__':sys.exit(main())

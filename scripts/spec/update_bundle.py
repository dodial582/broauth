#!/usr/bin/env python3
"""Compute/update the content-addressed BroAuth spec bundle manifest.

The manifest excludes itself and the generated validation report to avoid a
cycle. Running without --write is read only and prints only the digest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / 'docs/spec'
SCRIPTS = ROOT / 'scripts/spec'
MANIFEST = SPEC / 'registry/bundle_manifest.json'
EXCLUDE = {MANIFEST.resolve(), (SPEC / 'registry/validation_report.json').resolve()}
SHA = '11dab01a999a0e8746de3b96702a3f963adf1ebe'
TREE = 'c15e1b06e414a1cb4fa9b6171baefa1ecd90e135'


def compute() -> dict:
    files = sorted(p for directory in [SPEC, SCRIPTS] for p in directory.rglob('*')
                   if p.is_file() and p.resolve() not in EXCLUDE and '__pycache__' not in p.parts)
    entries = [{'path':str(p.relative_to(ROOT)), 'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
               for p in files]
    body = {'schema_version':1, 'canonical_source_sha':SHA, 'canonical_source_tree':TREE,
            'excluded':['docs/spec/registry/bundle_manifest.json',
                        'docs/spec/registry/validation_report.json'], 'files':entries}
    body['bundle_sha256'] = hashlib.sha256(json.dumps(body, sort_keys=True,
                             separators=(',', ':')).encode()).hexdigest()
    return body


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='update spec manifest in the isolated spec worktree')
    args = parser.parse_args()
    body = compute()
    if args.write:
        MANIFEST.write_text(json.dumps(body, indent=2) + '\n')
    else:
        current = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else None
        if current != body:
            print('bundle manifest differs; run with --write after reviewing changes')
            return 1
    print('bundle sha256 ' + body['bundle_sha256'] + ' (' + str(len(body['files'])) + ' files)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

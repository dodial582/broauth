#!/usr/bin/env python3
"""Exercise real guard exits against independent workflow fixtures."""

from pathlib import Path
import subprocess
import sys
import tempfile

GUARD = Path(__file__).with_name('check-action-pins.py')
SHA = '0123456789abcdef0123456789abcdef01234567'
PREFIX = 'name: fixture\non:\n  push:\njobs:\n  probe:\n    runs-on: ubuntu-latest\n    steps:\n'


def run_case(name: str, body: str, expected_ok: bool, suffix: str = '.yml') -> None:
    with tempfile.TemporaryDirectory(prefix='broauth-action-pins-') as temp:
        directory = Path(temp) / 'workflows'
        directory.mkdir()
        (directory / f'fixture{suffix}').write_text(PREFIX + body, encoding='utf-8')
        proc = subprocess.run([sys.executable, str(GUARD), '--workflow-dir', str(directory)],
                              capture_output=True, text=True, check=False)
        observed_ok = proc.returncode == 0
        if observed_ok != expected_ok:
            raise AssertionError(f'{name}: expected {expected_ok}, got exit {proc.returncode}: '
                                 f'{proc.stdout}{proc.stderr}')
        print(f'{name}: {"GREEN" if observed_ok else "RED"} (exit {proc.returncode})')


def main() -> int:
    valid = f'      - uses: actions/checkout@{SHA} # v7.0.1\n'
    run_case('valid full SHA and local action', valid + '      - uses: ./.github/actions/local\n', True)
    run_case('quoted SHA, spaces, comments, YAML extension',
             f'      - uses : "actions/checkout@{SHA}"   # signed release\n'
             '      # - uses: actions/checkout@v7\n'
             '      - run: |\n'
             '          echo "uses: actions/checkout@master"\n', True, '.yaml')
    for name, value in [
        ('mutable tag', 'actions/checkout@v7'),
        ('mutable branch', 'dtolnay/rust-toolchain@master'),
        ('moving nightly branch', 'dtolnay/rust-toolchain@nightly'),
        ('short SHA', 'actions/checkout@0123456789abcdef'),
        ('arbitrary branch', 'example/action@release'),
        ('expression ref', '${{ inputs.action }}'),
        ('container tag', 'docker://alpine:latest'),
    ]:
        run_case(name, f'      - uses: {value}\n', False)
    run_case('mutable nested action',
             f'      - uses: actions/checkout@{SHA}\n'
             '      - name: nested\n'
             '        uses: example/nested@v1\n', False)
    run_case('inline mapping cannot bypass parser', '      - { uses: actions/checkout@v7 }\n', False)
    run_case('missing uses scalar', '      - uses:\n', False)
    with tempfile.TemporaryDirectory(prefix='broauth-action-pins-empty-') as temp:
        proc = subprocess.run([sys.executable, str(GUARD), '--workflow-dir', temp],
                              capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            raise AssertionError('empty workflow directory passed')
        print(f'empty workflow directory: RED (exit {proc.returncode})')
    proc = subprocess.run([sys.executable, str(GUARD)], capture_output=True,
                          text=True, check=False)
    if proc.returncode:
        raise AssertionError(f'actual workflows failed: {proc.stderr}')
    print(f'actual workflows: GREEN (exit {proc.returncode}; {proc.stdout.strip()})')
    return 0


if __name__ == '__main__':
    sys.exit(main())

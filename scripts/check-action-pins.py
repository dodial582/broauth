#!/usr/bin/env python3
"""Fail closed on mutable external GitHub Actions references in every workflow."""

import argparse
from pathlib import Path
import re
import sys

USE_KEY = re.compile(r'^\s*(?:-\s*)?(?:uses|"uses"|\'uses\')\s*:\s*(.*?)\s*$')
OTHER_USE_KEY = re.compile(r'\buses\s*:')
BLOCK_START = re.compile(r'^\s*(?:-\s*)?[^#]+:\s*[|>][+-]?\s*(?:#.*)?$')
SCALAR = re.compile(r'''\s*(?:"([^"]+)"|'([^']+)'|([^\s#]+))\s*(?:#.*)?''')
EXTERNAL = re.compile(r'([A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)*)@([0-9a-fA-F]{40})\Z')


def validate_reference(raw: str) -> str | None:
    match = SCALAR.fullmatch(raw)
    if not match:
        return 'unsupported or empty uses scalar'
    value = next(group for group in match.groups() if group is not None)
    if value.startswith('./'):
        if value == './' or '//' in value or '..' in Path(value).parts or '@' in value:
            return 'invalid local action path'
        return None
    if EXTERNAL.fullmatch(value):
        return None
    return f'mutable or unsupported external action reference: {value}'


def check_file(path: Path) -> tuple[int, list[str]]:
    references = 0
    errors: list[str] = []
    block_indent: int | None = None
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(' '))
        if block_indent is not None:
            if indent > block_indent:
                continue
            block_indent = None
        if line.lstrip().startswith('#'):
            continue
        match = USE_KEY.match(line)
        if match:
            references += 1
            error = validate_reference(match.group(1))
            if error:
                errors.append(f'{path}:{number}: {error}')
            continue
        # Reject inline mappings and aliases that the simple line parser does
        # not understand. A future workflow may not bypass the guard by changing
        # YAML presentation rather than the action reference itself.
        if OTHER_USE_KEY.search(line.split(' #', 1)[0]):
            errors.append(f'{path}:{number}: unsupported uses syntax')
            continue
        if BLOCK_START.match(line):
            block_indent = indent
    return references, errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--workflow-dir', type=Path,
                        default=Path(__file__).resolve().parents[1] / '.github/workflows')
    args = parser.parse_args()
    files = sorted(path for path in args.workflow_dir.rglob('*')
                   if path.is_file() and path.suffix in {'.yml', '.yaml'})
    if not files:
        print(f'no workflow files found in {args.workflow_dir}', file=sys.stderr)
        return 1
    count = 0
    errors: list[str] = []
    for path in files:
        try:
            n, found = check_file(path)
        except (OSError, UnicodeError) as exc:
            errors.append(f'{path}: cannot read workflow: {exc}')
            continue
        count += n
        errors.extend(found)
    if count == 0:
        errors.append(f'{args.workflow_dir}: no uses entries found; inspect workflow discovery')
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print(f'action pins verified: {count} uses entries in {len(files)} workflow files')
    return 0


if __name__ == '__main__':
    sys.exit(main())

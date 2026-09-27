#!/usr/bin/env python3
"""Check the deliberately restricted release workflow security graph.

This checks block mappings at known indentation, rejecting duplicate keys and
unsupported security syntax. actionlint remains the full YAML/Actions validator.
No YAML dependency is downloaded into the read-only CI job.
"""
import json
from pathlib import Path
import re
import sys

from release_gate import ROOT, PolicyError, require


def blocks(text, indent):
    lines = text.splitlines()
    result = {}
    starts = []
    for i, line in enumerate(lines):
        match = re.fullmatch(r' {' + str(indent) + r'}([A-Za-z_][A-Za-z0-9_-]*):(?:\s+(.*))?', line)
        if match:
            key, value = match.groups()
            require(key not in result, f'duplicate workflow key: {key}')
            result[key] = [value or '', '']
            starts.append((i, key))
    for n, (i, key) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        result[key][1] = '\n'.join(lines[i + 1:end])
    return result


def scalar(mapping, key):
    require(key in mapping, f'missing workflow key: {key}')
    return mapping[key][0].split(' #', 1)[0].strip()


def check(text):
    require('\t' not in text, 'tabs are unsupported in the release contract')
    # Anchors, merges, tags and quoted security keys make this bounded parser
    # ambiguous. They are unnecessary here and fail closed rather than ignored.
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        require(not re.search(r'^\s*(?:<<:|[\x22\x27](?:on|permissions|jobs|needs|if)|[^#]*:\s*[&*!])', line),
                'unsupported YAML alias/tag/quoted security key')
    top = blocks(text, 0)
    require(scalar(top, 'on') == '', 'release events must be a block mapping')
    events = blocks(top['on'][1], 2)
    require(set(events) == {'workflow_dispatch'} and scalar(events, 'workflow_dispatch') == '',
            'publication must have only an explicit dispatch trigger')
    require(scalar(top, 'permissions') == '', 'permissions must be explicit block mappings')
    default = blocks(top['permissions'][1], 2)
    require(set(default) == {'contents'} and scalar(default, 'contents') == 'read',
            'workflow default permissions must be contents read only')
    concurrency = blocks(top['concurrency'][1], 2)
    require(scalar(concurrency, 'group') == 'broauth-release-control-plane'
            and scalar(concurrency, 'cancel-in-progress') == 'false', 'publication must serialize without cancellation')
    jobs = blocks(top['jobs'][1], 2)
    expected = {
        'gate': ({'contents': 'read', 'actions': 'read'}, None),
        'images': ({'contents': 'read', 'packages': 'write'}, 'gate'),
        'publish': ({'contents': 'read', 'packages': 'write', 'id-token': 'write'}, '[gate, images]'),
        'smoke': ({'contents': 'read', 'packages': 'read'}, '[gate, publish]'),
        'finalize': ({'contents': 'read', 'actions': 'read', 'packages': 'write', 'id-token': 'write'}, '[gate, publish, smoke]'),
        'qualify': ({'contents': 'read', 'actions': 'read', 'packages': 'read'}, 'gate'),
        'promote': ({'contents': 'read', 'actions': 'read', 'packages': 'write', 'id-token': 'write'}, '[gate, qualify]'),
    }
    require(set(jobs) == set(expected), 'release job graph differs from the reviewed contract')
    for name, (permissions, needs) in expected.items():
        require(jobs[name][0] == '', 'jobs must use block mappings')
        fields = blocks(jobs[name][1], 4)
        require(scalar(fields, 'permissions') == '', 'job permissions must be explicit')
        actual = blocks(fields['permissions'][1], 6)
        require({k: scalar(actual, k) for k in actual} == permissions, f'{name}: unexpected token permissions')
        require(needs is None and 'needs' not in fields or needs is not None and scalar(fields, 'needs') == needs,
                f'{name}: unsafe release dependency graph')
        condition = scalar(fields, 'if')
        if name == 'gate':
            require(condition == "github.repository == 'dodial582/broauth' && github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch'",
                    'gate must enforce expected repository, main and dispatch')
        else:
            channel = 'version' if name in {'promote', 'qualify'} else 'edge'
            require(condition == f"needs.gate.outputs.channel == '{channel}'", f'{name}: unsafe job condition')
        steps = fields['steps'][1]
        if 'id-token' in permissions:
            require('cosign sign' in steps if name=='publish' else 'scripts/release_set.py complete ' in steps, f'{name}: OIDC permission without signing')
        if 'actions/checkout@' in steps:
            require('ref: ${{ github.sha }}' in steps and 'persist-credentials: false' in steps,
                    f'{name}: checkout must use trusted immutable workflow source')
    build = jobs['images'][1]
    require('target: ${{ fromJSON(needs.gate.outputs.targets) }}' in build, 'build matrix must use the component inventory')
    require('context: https://github.com/dodial582/broauth.git#${{ needs.gate.outputs.sha }}' in build,
            'build must resolve exact immutable Git context')
    require('provenance: mode=max,version=v1' in build and re.search(r'sbom: generator=\S+@sha256:[0-9a-f]{64}', build),
            'bound provenance and immutable SBOM generator required')
    require('image: ${{ fromJSON(needs.gate.outputs.images) }}' in jobs['publish'][1],
            'publish matrix must use the same inventory')
    require('scripts/release_verify.py verify --indexes' in jobs['smoke'][1]
            and '--compose "$RUNNER_TEMP/release-digests.yml"' in jobs['smoke'][1],
            'smoke must verify the complete inventory and deploy only its digests')
    require('scripts/release_smoke.py run --candidate' in jobs['smoke'][1], 'all-six native component smoke required')
    require('scripts/release_verify.py find-complete' in jobs['qualify'][1]
            and 'scripts/release_ha.py --release-set' in jobs['qualify'][1]
            and 'name: ha-${{ matrix.arch.name }}' in jobs['qualify'][1], 'dedicated authenticated HA qualification required')
    for name, marker in [('finalize', 'complete-edge-release-set'), ('promote', 'complete-version-release-set')]:
        steps = blocks(jobs[name][1], 4)['steps'][1]
        positions = [steps.find('scripts/release_verify.py promote '), steps.rfind('scripts/release_gate.py'),
                     steps.find('scripts/release_set.py complete '), steps.rfind('- uses: actions/upload-artifact@')]
        require(all(p >= 0 for p in positions) and positions == sorted(positions), f'{name}: completion ordering is unsafe')
        require('--evidence ' in steps, f'{name}: per-component evidence absent')
        last = steps[positions[-1]:]
        require(f'name: {marker}' in last and 'if-no-files-found: error' in last
                and 'continue-on-error: true' in last
                and not re.search(r'^\s*(?:if:|- )', '\n'.join(last.splitlines()[1:]), re.M),
                f'{name}: convenience completion copy must be final and unconditional')
    version = jobs['promote'][1]
    require('scripts/release_verify.py find-complete' in version and '--parent-release-set "$PARENT_REF"' in version
            and 'combine --ha' in version and '--ha "$RUNNER_TEMP/ha.json"' in version,
            'version requires durable exact-source completion and native HA qualification')
    require('docker/build-push-action@' not in version, 'version must not rebuild')
    return {name: {'permissions': permissions, 'needs': needs} for name, (permissions, needs) in expected.items()}


if __name__ == '__main__':
    try:
        graph = check((ROOT / '.github/workflows/release.yml').read_text())
        print(json.dumps({'trigger': 'workflow_dispatch only', 'jobs': graph}, sort_keys=True, indent=2))
        print('PASS: explicit publication, complete component path, least privilege and completion ordering')
    except (PolicyError, OSError, KeyError) as exc:
        print(f'release workflow refused: {exc}', file=sys.stderr)
        sys.exit(1)

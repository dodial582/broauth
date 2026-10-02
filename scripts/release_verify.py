#!/usr/bin/env python3
"""Verify complete immutable OCI sets; promotion is enabled only inside Actions."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from release_gate import (DIGEST, IDENTITY, ISSUER, REPOSITORY, SHA, WORKFLOW,
                          VERSION_TAG, GitHub, PolicyError, components, require)

ACCEPT = ','.join(('application/vnd.oci.image.index.v1+json',
                   'application/vnd.oci.image.manifest.v1+json',
                   'application/vnd.docker.distribution.manifest.list.v2+json',
                   'application/vnd.docker.distribution.manifest.v2+json'))
PRODUCER = {'repository': REPOSITORY, 'workflow': WORKFLOW,
            'identity': IDENTITY, 'issuer': ISSUER, 'event': 'workflow_dispatch'}


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def hash_digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def checked_json(raw, digest):
    require(DIGEST.fullmatch(digest or '') is not None, 'invalid content digest')
    require(hash_digest(raw) == digest, 'OCI content hash mismatch')
    return json.loads(raw)


def signature_flags(workflow_sha):
    require(SHA.fullmatch(workflow_sha or '') is not None, 'invalid producer workflow SHA')
    return ['--certificate-identity', IDENTITY, '--certificate-oidc-issuer', ISSUER,
            '--certificate-github-workflow-repository', REPOSITORY,
            '--certificate-github-workflow-ref', 'refs/heads/main',
            '--certificate-github-workflow-sha', workflow_sha,
            '--certificate-github-workflow-trigger', 'workflow_dispatch']


def command(args):
    # No shell, token arguments, or output suppression through a pipeline.
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    if result.returncode:
        print(f'tool failed with native exit {result.returncode}: {args[0]} {args[1]}', file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        raise PolicyError('required release tool failed')
    return result.stdout


class Registry:
    """Pull-only GHCR client. Mutations use an explicitly gated Docker command."""
    def __init__(self, image):
        self.image = image
        require(image in {c['image'] for c in components()}, 'unknown registry component')
        token = os.environ.get('GH_TOKEN', '')
        actor = os.environ.get('GITHUB_ACTOR', '')
        require(token and actor, 'GH_TOKEN and GITHUB_ACTOR required for private registry reads')
        auth = base64.b64encode(f'{actor}:{token}'.encode()).decode()
        query = urlencode({'service': 'ghcr.io', 'scope': f'repository:dodial582/{image}:pull'})
        request = Request('https://ghcr.io/token?' + query, headers={'Authorization': 'Basic ' + auth})
        try:
            with urlopen(request, timeout=30) as response:
                self.token = json.load(response)['token']
        except HTTPError as exc:
            raise PolicyError(f'registry token exchange failed: HTTP {exc.code}') from None
        except URLError:
            raise PolicyError('registry token exchange failed: transport unavailable') from None

    def read(self, kind, ref, missing_ok=False):
        request = Request(f'https://ghcr.io/v2/dodial582/{self.image}/{kind}/{ref}',
                          headers={'Authorization': 'Bearer ' + self.token, 'Accept': ACCEPT})
        try:
            with urlopen(request, timeout=60) as response:
                raw = response.read(64 * 1024 * 1024 + 1)
                require(len(raw) <= 64 * 1024 * 1024, 'registry document exceeds size limit')
                return raw
        except HTTPError as exc:
            if missing_ok and exc.code == 404:
                return None
            raise PolicyError(f'registry read failed for {self.image}: HTTP {exc.code}') from None
        except URLError:
            raise PolicyError('registry read failed: transport unavailable') from None

    def manifest(self, digest):
        return self.read('manifests', digest)

    def blob(self, digest):
        return self.read('blobs', digest)

    def tag_digest(self, tag):
        raw = self.read('manifests', tag, missing_ok=True)
        return hash_digest(raw) if raw is not None else None


def verify_index(manifest, blob, index_digest, source):
    """Verify bytes, both platforms, subjects, and BuildKit's resolved Git input."""
    index = checked_json(manifest(index_digest), index_digest)
    descriptors = index.get('manifests', [])
    runtimes = {}
    attestations = {}
    for desc in descriptors:
        platform = desc.get('platform', {})
        annotations = desc.get('annotations', {})
        if platform.get('os') == 'linux' and platform.get('architecture') in {'amd64', 'arm64'}:
            arch = platform['architecture']
            require(arch not in runtimes, 'duplicate runtime architecture')
            runtimes[arch] = desc['digest']
        elif annotations.get('vnd.docker.reference.type') == 'attestation-manifest':
            subject = annotations.get('vnd.docker.reference.digest')
            require(subject not in attestations, 'duplicate attestation manifest')
            attestations[subject] = desc['digest']
        else:
            raise PolicyError('unexpected OCI index descriptor')
    require(set(runtimes) == {'amd64', 'arm64'}, 'both runtime architectures are required')
    require(set(attestations) == set(runtimes.values()), 'every runtime needs its bound attestation manifest')
    result = {}
    for arch, runtime_digest in runtimes.items():
        runtime = checked_json(manifest(runtime_digest), runtime_digest)
        config_digest = runtime['config']['digest']
        config = checked_json(blob(config_digest), config_digest)
        require(config.get('os') == 'linux' and config.get('architecture') == arch,
                'runtime configuration platform mismatch')
        require(config.get('config', {}).get('Labels', {}).get('org.opencontainers.image.revision') == source,
                'runtime source label mismatch')
        attestation_digest = attestations[runtime_digest]
        attestation = checked_json(manifest(attestation_digest), attestation_digest)
        found = {}
        for layer in attestation.get('layers', []):
            require(layer.get('mediaType') == 'application/vnd.in-toto+json', 'unexpected attestation layer')
            statement = checked_json(blob(layer['digest']), layer['digest'])
            subjects = statement.get('subject', [])
            require(subjects and all(s.get('digest', {}).get('sha256') == runtime_digest[7:] for s in subjects),
                    'attestation subject is not the runtime manifest digest')
            kind = statement.get('predicateType')
            require(kind not in found, 'duplicate attestation predicate')
            if kind == 'https://slsa.dev/provenance/v1':
                source_config = statement.get('predicate', {}).get('buildDefinition', {}).get('externalParameters', {}).get('configSource', {})
                uri = source_config.get('uri', '')
                require(uri.split('#', 1)[0] == f'https://github.com/{REPOSITORY}.git'
                        and source_config.get('digest', {}).get('sha1') == source,
                        'provenance does not resolve the intended immutable repository Git context')
            elif kind != 'https://spdx.dev/Document':
                raise PolicyError('unexpected attestation predicate')
            found[kind] = layer['digest']
        require(set(found) == {'https://spdx.dev/Document', 'https://slsa.dev/provenance/v1'},
                'each runtime requires one SPDX SBOM and one SLSA provenance statement')
        result[arch] = {'runtime_digest': runtime_digest, 'attestation_digest': attestation_digest,
                        'sbom_digest': found['https://spdx.dev/Document'],
                        'provenance_digest': found['https://slsa.dev/provenance/v1']}
    return result


def validate_set(value, source=None, state=None):
    require(value.get('schema') == 1 and value.get('producer') == PRODUCER, 'unexpected release-set producer/schema')
    require(SHA.fullmatch(value.get('source', '')) is not None, 'invalid release-set source')
    require(value.get('workflow_sha') == value['source'], 'edge producer workflow did not use the exact source')
    if source is not None:
        require(value['source'] == source, 'release-set source mismatch')
    if state is not None:
        require(value.get('state') == state, 'release set has no completion proof')
    expected = {c['image'] for c in components()}
    records = value.get('components', [])
    require(isinstance(records, list) and len(records) == len(expected), 'incomplete release component set')
    require({r.get('image') for r in records} == expected, 'release components differ from inventory')
    for record in records:
        require(DIGEST.fullmatch(record.get('index_digest', '')) is not None, 'invalid component index digest')
        require(set(record.get('platforms', {})) == {'amd64', 'arm64'}, 'incomplete component platform set')
        for platform in record['platforms'].values():
            require(set(platform) == {'runtime_digest', 'attestation_digest', 'sbom_digest', 'provenance_digest'},
                    'incomplete verified platform metadata')
            require(all(DIGEST.fullmatch(d or '') for d in platform.values()), 'invalid platform content digest')
    require(isinstance(value.get('release_run_id'), int) and value['release_run_id'] > 0,
            'missing producing release run')
    require(isinstance(value.get('ci_run_id'), int) and value['ci_run_id'] > 0, 'missing exact-source CI evidence')
    return value


def verify_records(records, source, workflow_sha, registry_factory=Registry, run=command):
    expected = {c['image'] for c in components()}
    require(len(records) == len(expected) and {r.get('image') for r in records} == expected,
            'smoke verification must cover every inventory component exactly once')
    result = []
    for record in sorted(records, key=lambda r: r['image']):
        name, digest = record['image'], record['index_digest']
        require(DIGEST.fullmatch(digest or '') is not None, 'invalid staged index digest')
        image = f'ghcr.io/dodial582/{name}@{digest}'
        run(['cosign', 'verify', *signature_flags(workflow_sha), image])
        registry = registry_factory(name)
        platforms = verify_index(registry.manifest, registry.blob, digest, source)
        result.append({'image': name, 'index_digest': digest, 'platforms': platforms})
        print(f'verified immutable signatures, SBOM and Git provenance: {name}@{digest}')
    return result


def read_staged(directory, source, workflow_sha, run_id):
    files = sorted(Path(directory).glob('*.json'))
    records = []
    for path in files:
        record = json.loads(path.read_text())
        require(set(record) == {'schema', 'image', 'index_digest', 'source', 'workflow_sha', 'release_run_id'},
                'unexpected staged record schema')
        require(record['schema'] == 1 and record['source'] == source
                and record['workflow_sha'] == workflow_sha and record['release_run_id'] == run_id,
                'staged record belongs to another source/workflow/run')
        records.append(record)
    return records


def compose_override(value):
    by_name = {r['image']: r for r in value['components']}
    lines = ['services:']
    for component in components():
        for service in component['compose_services']:
            ref = f'ghcr.io/dodial582/{component["image"]}@{by_name[component["image"]]["index_digest"]}'
            lines.extend([f'  {service}:', f'    image: {ref}', '    pull_policy: always'])
    return '\n'.join(lines) + '\n'


def promote(value, tag, registry_factory=Registry, run=command):
    validate_set(value)
    require(tag == 'sha-' + value['source'] or tag == value.get('version'), 'unapproved customer-facing tag')
    require(tag != 'edge', 'mutable edge aliases are deliberately not published')
    require(tag == 'sha-' + value['source'] or VERSION_TAG.fullmatch('v' + tag), 'invalid version tag')
    planned = []
    # Read every destination before the first mutation. Authentication/network
    # failures are errors, not evidence that an immutable version tag is absent.
    for record in value['components']:
        registry = registry_factory(record['image'])
        current = registry.tag_digest(tag)
        require(current is None or current == record['index_digest'],
                f'existing immutable tag differs for {record["image"]}; refusing overwrite')
        planned.append((record, registry, current is None))
    for record, registry, absent in planned:
        image = f'ghcr.io/dodial582/{record["image"]}'
        if absent:
            run(['docker', 'buildx', 'imagetools', 'create', '--tag', f'{image}:{tag}',
                 f'{image}@{record["index_digest"]}'])
        require(registry.tag_digest(tag) == record['index_digest'], 'promoted index digest changed')
    return value


def stage(image, directory, source, workflow_sha, run_id, attempt, run=command):
    require(image in {c['image'] for c in components()}, 'unknown staging component')
    require(source == workflow_sha and SHA.fullmatch(source or ''), 'staging source/workflow mismatch')
    files = sorted(Path(directory).iterdir())
    require(len(files) == 2 and all(p.is_file() and p.stat().st_size == 0
            and DIGEST.fullmatch('sha256:' + p.name) for p in files),
            'staging requires exactly two empty platform-digest records')
    require(run_id > 0 and attempt > 0, 'invalid staging run identity')
    candidate = f'candidate-{run_id}-{attempt}'
    uri = f'ghcr.io/dodial582/{image}'
    run(['docker', 'buildx', 'imagetools', 'create', '--tag', f'{uri}:{candidate}',
         *[f'{uri}@sha256:{p.name}' for p in files]])
    result = json.loads(run(['docker', 'buildx', 'imagetools', 'inspect',
                             f'{uri}:{candidate}', '--format', '{{json .Manifest}}']))
    digest = result.get('digest', '')
    require(DIGEST.fullmatch(digest), 'staging did not produce an immutable index digest')
    return {'schema': 1, 'image': image, 'index_digest': digest, 'source': source,
            'workflow_sha': workflow_sha, 'release_run_id': run_id}


def find_complete(api, source, directory, run=command, registry_factory=Registry):
    repository_id = api.get(f'repos/{REPOSITORY}')['id']
    query = urlencode({'head_sha': source, 'event': 'workflow_dispatch', 'branch': 'main', 'status': 'success'})
    runs = api.pages(f'repos/{REPOSITORY}/actions/workflows/release.yml/runs?{query}', 'workflow_runs')
    for candidate in runs:
        if not (candidate.get('event') == 'workflow_dispatch' and candidate.get('head_sha') == source
                and candidate.get('head_branch') == 'main' and candidate.get('status') == 'completed'
                and candidate.get('conclusion') == 'success' and candidate.get('path') == WORKFLOW
                and candidate.get('repository', {}).get('id') == repository_id
                and candidate.get('head_repository', {}).get('id') == repository_id):
            continue
        artifacts = api.pages(f'repos/{REPOSITORY}/actions/runs/{candidate["id"]}/artifacts', 'artifacts')
        matches = [a for a in artifacts if a.get('name') == 'complete-edge-release-set' and not a.get('expired')]
        if len(matches) != 1:
            continue
        with tempfile.TemporaryDirectory(prefix='broauth-release-set-') as temporary:
            run(['gh', 'run', 'download', str(candidate['id']), '--repo', REPOSITORY,
                 '--name', 'complete-edge-release-set', '--dir', temporary])
            paths = {p.relative_to(temporary).as_posix(): p for p in Path(temporary).rglob('*') if p.is_file()}
            require(set(paths) == {'release-set.json', 'release-set.sigstore.json'}, 'unexpected completion artifact files')
            manifest_path = paths['release-set.json']
            run(['cosign', 'verify-blob', '--bundle', str(paths['release-set.sigstore.json']),
                 *signature_flags(source), str(manifest_path)])
            value = validate_set(json.loads(manifest_path.read_text()), source, 'complete')
            require(value.get('channel') == 'edge' and value['release_run_id'] == candidate['id'],
                    'completion artifact is not an exact-source edge publication')
            require(value.get('smoke_architectures') == ['amd64', 'arm64'], 'both smoke architectures did not complete')
            # No mutable source tag is trusted; every digest is pulled and its
            # authenticated content is checked again before version promotion.
            observed = verify_records(value['components'], source, source, run=run, registry_factory=registry_factory)
            require(observed == value['components'], 'completion metadata differs from current immutable content')
            Path(directory).mkdir(parents=True, exist_ok=True)
            for name, path in paths.items():
                (Path(directory) / name).write_bytes(path.read_bytes())
            return value
    raise PolicyError('no authenticated complete edge set from a successful exact-source main dispatch')


def mutations_allowed():
    require(os.environ.get('GITHUB_ACTIONS') == 'true'
            and os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch'
            and os.environ.get('GITHUB_REF') == 'refs/heads/main'
            and os.environ.get('GITHUB_REPOSITORY') == REPOSITORY,
            'registry promotion is disabled outside this explicit main Actions dispatch')


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='operation', required=True)
    stage_parser = commands.add_parser('stage')
    stage_parser.add_argument('--image', required=True)
    stage_parser.add_argument('--directory', type=Path, required=True)
    stage_parser.add_argument('--source', required=True)
    stage_parser.add_argument('--output-dir', type=Path, required=True)
    verify = commands.add_parser('verify')
    verify.add_argument('--indexes', type=Path, required=True)
    verify.add_argument('--source', required=True)
    verify.add_argument('--workflow-sha', required=True)
    verify.add_argument('--run-id', type=int, required=True)
    verify.add_argument('--ci-run-id', type=int, required=True)
    verify.add_argument('--output', type=Path, required=True)
    verify.add_argument('--compose', type=Path)
    combine = commands.add_parser('combine-smoke')
    combine.add_argument('--directory', type=Path, required=True)
    combine.add_argument('--source', required=True)
    combine.add_argument('--output', type=Path, required=True)
    complete = commands.add_parser('find-complete')
    complete.add_argument('--source', required=True)
    complete.add_argument('--directory', type=Path, required=True)
    promote_parser = commands.add_parser('promote')
    promote_parser.add_argument('--manifest', type=Path, required=True)
    promote_parser.add_argument('--tag', required=True)
    promote_parser.add_argument('--channel', choices=['edge', 'version'], required=True)
    promote_parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.operation == 'stage':
            mutations_allowed()
            value = stage(args.image, args.directory, args.source, os.environ['GITHUB_SHA'],
                          int(os.environ['GITHUB_RUN_ID']), int(os.environ['GITHUB_RUN_ATTEMPT']))
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / (args.image + '.json')).write_bytes(canonical(value))
            with open(os.environ['GITHUB_OUTPUT'], 'a') as stream:
                stream.write(f'digest={value["index_digest"]}\n')
        elif args.operation == 'verify':
            require(args.source == args.workflow_sha and SHA.fullmatch(args.source or ''), 'edge source/workflow mismatch')
            records = read_staged(args.indexes, args.source, args.workflow_sha, args.run_id)
            verified = verify_records(records, args.source, args.workflow_sha)
            value = {'schema': 1, 'producer': PRODUCER, 'source': args.source, 'workflow_sha': args.workflow_sha,
                     'release_run_id': args.run_id, 'ci_run_id': args.ci_run_id,
                     'state': 'verified-candidate', 'channel': 'edge', 'components': verified}
            validate_set(value, args.source, 'verified-candidate')
            args.output.write_bytes(canonical(value))
            if args.compose:
                args.compose.write_text(compose_override(value))
        elif args.operation == 'combine-smoke':
            files = {p.name: p for p in args.directory.glob('*.json')}
            require(set(files) == {'smoke-amd64.json', 'smoke-arm64.json'}, 'both smoke results are required')
            first = validate_set(json.loads(files['smoke-amd64.json'].read_text()), args.source, 'verified-candidate')
            second = validate_set(json.loads(files['smoke-arm64.json'].read_text()), args.source, 'verified-candidate')
            require(first == second, 'smoke jobs did not verify the same immutable component set')
            first['smoke_architectures'] = ['amd64', 'arm64']
            args.output.write_bytes(canonical(first))
        elif args.operation == 'find-complete':
            find_complete(GitHub(), args.source, args.directory)
        elif args.operation == 'promote':
            mutations_allowed()
            value = validate_set(json.loads(args.manifest.read_text()))
            require(value.get('smoke_architectures') == ['amd64', 'arm64'], 'promotion lacks both smoke proofs')
            require(value.get('state') in {'verified-candidate', 'complete'}, 'invalid promotion state')
            if args.channel == 'version':
                require(value.get('state') == 'complete' and value.get('channel') == 'edge', 'version requires a completed edge set')
                require(VERSION_TAG.fullmatch('v' + args.tag), 'invalid version tag')
                value['version'] = args.tag
            else:
                require(args.tag == 'sha-' + value['source'], 'edge channel only creates immutable source tags')
            promote(value, args.tag)
            value['state'] = 'complete'
            value['channel'] = args.channel
            value['completed_release_run_id'] = int(os.environ['GITHUB_RUN_ID'])
            value['completion_workflow_sha'] = os.environ['GITHUB_SHA']
            args.output.write_bytes(canonical(value))
        return 0
    except (PolicyError, OSError, ValueError, KeyError) as exc:
        print(f'release verification refused: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

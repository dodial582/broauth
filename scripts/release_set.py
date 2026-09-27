#!/usr/bin/env python3
"""Durable, signed OCI release-set truth. No implicit publication or log trust."""
import argparse
import copy
import datetime
import json
import math
import os
from pathlib import Path
import re
import sys
from urllib.parse import urljoin, urlsplit, urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

from release_gate import (ROOT, REPOSITORY, WORKFLOW, IDENTITY, ISSUER, SHA, DIGEST,
                          VERSION_TAG, GitHub, PolicyError, components, require, successful_ci, tag_commit, REQUIRED_CI)
from release_verify import (Registry, canonical, hash_digest, checked_json, command,
                            signature_flags, verify_records, mutations_allowed)

FORMAT = 'broauth.release-set'
MEDIA = 'application/vnd.broauth.release-set.v1+json'
OCI_MEDIA = 'application/vnd.oci.image.manifest.v1+json'
RECORD_IMAGE = 'broauth-release-set'
RECORD_REPOSITORY = 'ghcr.io/dodial582/' + RECORD_IMAGE
REPOSITORY_ID = 1382462881
CLASSES = ('ARTIFACT_INTEGRITY', 'STARTUP_SMOKE', 'BEHAVIORAL_SMOKE', 'HA_OR_FAILURE_QUALIFICATION')
ARCHES = ('amd64', 'arm64')
POLICY = json.loads((ROOT / 'release/evidence-policy.json').read_text())
SIGNATURE_POLICY = {'identity': IDENTITY, 'issuer': ISSUER, 'repository': REPOSITORY,
                    'ref': 'refs/heads/main', 'trigger': 'workflow_dispatch'}
LIMIT = 4 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        raise PolicyError('artifact upload redirect refused')


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')


def timestamp(value):
    require(isinstance(value, str) and value.endswith('Z'), 'UTC timestamp required')
    try:
        parsed = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise PolicyError('invalid UTC timestamp') from None
    require(parsed.utcoffset() == datetime.timedelta(0), 'UTC timestamp required')


def policy(component, channel):
    require(component in POLICY['components'] and channel in {'edge', 'version'}, 'unknown component/channel')
    result = {}
    for kind in CLASSES:
        if kind == 'ARTIFACT_INTEGRITY':
            invariants = ['signed_index', 'both_architectures', 'source_revision', 'sbom_subject', 'provenance_subject', 'git_context']
        elif kind == 'HA_OR_FAILURE_QUALIFICATION':
            invariants = POLICY['ha_version_invariants'] if component == 'broauth-patroni' and channel == 'version' else []
        else:
            invariants = POLICY['components'][component][kind]
        reason = ''
        if not invariants:
            reason = ('Operational SQL/startup is covered separately; no independent Patroni application protocol.'
                      if kind == 'BEHAVIORAL_SMOKE' else
                      'Edge is development admission without an HA claim; version requires the dedicated exact-digest HA gate.'
                      if component == 'broauth-patroni' else
                      'Failure qualification is outside lightweight component smoke; exact-source security CI is separately required.')
        result[kind] = {'requirement': 'REQUIRED' if invariants else 'NOT_REQUIRED_WITH_REASON',
                        'reason': reason, 'invariants': invariants}
    return result


def report(component, record, arch, kind, invariants, details=None):
    """Call only after native command success and explicit invariant assertions."""
    value = {'schema_version': 1, 'component': component, 'index_digest': record['index_digest'],
             'runtime_digest': record['platforms'][arch]['runtime_digest'], 'architecture': arch,
             'evidence_class': kind, 'outcome': 'PASS', 'native_exit': 0,
             'invariants': sorted(invariants), 'timestamp': utc(), 'runner': 'linux/' + arch,
             'details': details or {}}
    return {'sha256': hash_digest(canonical(value)), 'record': value}


def validate_ha_details(value):
    for key in ('native_exit', 'healthy_replicas_before', 'acked_before_kill', 'acked_after_kill', 'lost',
                'auth_success_before', 'auth_success_after', 'auth_failures_observed'):
        require(type(value.get(key)) is int and value[key] >= 0, 'HA counts/native exit must be nonnegative integers')
    recovery = value.get('recovered_after_s')
    require(type(recovery) in {int, float} and math.isfinite(recovery) and recovery >= 0, 'HA recovery observation missing/invalid')
    require(value.get('mode') == 'ha' and value.get('native_exit') == 0
            and value.get('healthy_replicas_before') == 2 and value.get('acked_before_kill', 0) > 0
            and value.get('acked_after_kill', 0) > 0 and value.get('lost') == 0
            and value.get('recovered_after_s') is not None and value.get('login_after') is True
            and value.get('rejoined_as_replica') is True and value.get('auth_success_before', 0) > 0
            and value.get('auth_success_after', 0) > 0 and type(value.get('auth_failures_observed')) is int
            and value.get('killed') in {'pg1', 'pg2', 'pg3'} and value.get('new_primary') in {'pg1', 'pg2', 'pg3'}
            and value['killed'] != value['new_primary'], 'dedicated HA qualification invariant missing/failed')


def validate_evidence(component, record, evidence, channel):
    expected = policy(component, channel)
    require(set(evidence) == set(CLASSES), 'missing/unknown evidence class')
    for kind, rule in expected.items():
        value = evidence[kind]
        require(set(value) == {'requirement', 'reason', 'outcome', 'reports'}, 'invalid evidence class schema')
        require(value['requirement'] == rule['requirement'] and value['reason'] == rule['reason'], 'evidence requirement/reason drift')
        if rule['requirement'] == 'NOT_REQUIRED_WITH_REASON':
            require(value['outcome'] == 'NOT_REQUIRED_WITH_REASON' and value['reports'] == {}, 'false optional/HA claim')
            continue
        require(value['outcome'] == 'PASS' and set(value['reports']) == set(ARCHES), 'required evidence missing or not passed')
        for arch, entry in value['reports'].items():
            require(set(entry) == {'sha256', 'record'}, 'invalid evidence descriptor')
            raw = entry['record']
            require(entry['sha256'] == hash_digest(canonical(raw)), 'evidence content hash mismatch')
            require(set(raw) == {'schema_version', 'component', 'index_digest', 'runtime_digest', 'architecture',
                                'evidence_class', 'outcome', 'native_exit', 'invariants', 'timestamp', 'runner', 'details'},
                    'unexpected compact evidence fields')
            require(raw['schema_version'] == 1 and raw['component'] == component and raw['architecture'] == arch
                    and raw['runner'] == 'linux/' + arch and raw['index_digest'] == record['index_digest']
                    and raw['runtime_digest'] == record['platforms'][arch]['runtime_digest']
                    and raw['evidence_class'] == kind, 'evidence subject/architecture/class mismatch')
            require(type(raw['native_exit']) is int and raw['native_exit'] == 0 and raw['outcome'] == 'PASS', 'non-native or failed evidence')
            require(raw['invariants'] == sorted(rule['invariants']), 'required invariant missing/duplicate')
            timestamp(raw['timestamp'])
            require(isinstance(raw['details'], dict), 'invalid evidence details')
            if kind == 'HA_OR_FAILURE_QUALIFICATION':
                validate_ha_details(raw['details'])


def validate(value, source, channel, version=None):
    require(isinstance(value, dict) and value.get('schema') == FORMAT and value.get('schema_version') == 1, 'unsupported release-set schema')
    require(set(value) == {'schema', 'schema_version', 'channel', 'version', 'repository', 'source', 'workflow',
                          'image_producer', 'ci', 'timestamp', 'components', 'parent_release_set_digest'}, 'unexpected release-set fields')
    require(value['repository'] == {'name': REPOSITORY, 'id': REPOSITORY_ID}, 'wrong repository identity')
    require(SHA.fullmatch(source or '') and value['source'].get('sha') == source and SHA.fullmatch(value['source'].get('tree', '')), 'wrong source/tree')
    require(set(value['source']) == {'sha', 'tree'}, 'invalid source metadata')
    require(channel in {'edge', 'version'} and value['channel'] == channel, 'wrong channel')
    if channel == 'edge':
        require(version is None and value['version'] is None and value['parent_release_set_digest'] is None, 'edge version/parent forbidden')
    else:
        require(isinstance(version, str) and VERSION_TAG.fullmatch('v' + version) and value['version'] == version, 'wrong semantic version')
        require(DIGEST.fullmatch(value['parent_release_set_digest'] or ''), 'version requires immutable parent release-set')
    for field in ('workflow', 'image_producer'):
        producer = value[field]
        require(set(producer) == {'path', 'sha', 'blob_sha', 'ref', 'trigger', 'run_id', 'run_attempt'}, 'invalid workflow metadata')
        require(producer['path'] == WORKFLOW and producer['ref'] == 'refs/heads/main'
                and producer['trigger'] == 'workflow_dispatch' and SHA.fullmatch(producer['sha'] or '')
                and SHA.fullmatch(producer['blob_sha'] or ''), 'wrong workflow identity metadata')
        require(type(producer['run_id']) is int and producer['run_id'] > 0
                and type(producer['run_attempt']) is int and producer['run_attempt'] > 0, 'invalid workflow run')
    require(value['image_producer']['sha'] == source, 'image producer does not match source')
    if channel == 'edge':
        require(value['workflow'] == value['image_producer'], 'edge completion producer differs')
    else:
        require(value['workflow']['run_id'] != value['image_producer']['run_id'], 'version must be a separate promotion run')
    ci = value['ci']
    require(set(ci) == {'run_id', 'run_attempt', 'source_sha', 'event', 'workflow'}
            and type(ci['run_id']) is int and ci['run_id'] > 0 and type(ci['run_attempt']) is int and ci['run_attempt'] > 0
            and ci['source_sha'] == source and ci['event'] == 'push' and ci['workflow'] == '.github/workflows/ci.yml', 'unqualified CI identity')
    timestamp(value['timestamp'])
    expected = {c['image'] for c in components()}
    records = value['components']
    require(isinstance(records, list) and len(records) == 6 and {r.get('image') for r in records} == expected, 'missing/duplicate/wrong component')
    for r in records:
        require(set(r) == {'image', 'repository', 'index_digest', 'platforms', 'signature', 'evidence'}, 'invalid component schema')
        require(r['repository'] == 'ghcr.io/dodial582/' + r['image'] and DIGEST.fullmatch(r['index_digest'] or ''), 'wrong component repository/index')
        require(set(r['platforms']) == set(ARCHES), 'wrong runtime architectures')
        for platform in r['platforms'].values():
            require(set(platform) == {'runtime_digest', 'attestation_digest', 'sbom_digest', 'provenance_digest',
                                     'sbom_subject_digest', 'provenance_subject_digest', 'provenance_predicate_type'}, 'invalid platform schema')
            require(all(DIGEST.fullmatch(platform[k] or '') for k in platform if k.endswith('digest')), 'invalid platform digest')
            require(platform['sbom_subject_digest'] == platform['runtime_digest']
                    and platform['provenance_subject_digest'] == platform['runtime_digest'], 'SBOM/provenance subject mismatch')
            require(platform['provenance_predicate_type'] == 'https://slsa.dev/provenance/v1', 'wrong BuildKit predicate version')
        require(r['signature'] == {'policy': {**SIGNATURE_POLICY, 'workflow_sha': source}, 'result': 'PASS',
                                  'subject': r['repository'] + '@' + r['index_digest'],
                                  'evidence_class': 'ARTIFACT_INTEGRITY'}, 'missing/wrong signature policy/result/subject')
        validate_evidence(r['image'], r, r['evidence'], channel)
    return value


def crosscheck(value, api, publishing=False):
    """Independent GitHub metadata; not described as certificate claims."""
    repo = api.get(f'repos/{REPOSITORY}')
    require(repo.get('id') == REPOSITORY_ID and repo.get('full_name') == REPOSITORY, 'live repository identity mismatch')
    source = value['source']['sha']
    commit = api.get(f'repos/{REPOSITORY}/git/commits/{source}')
    require(commit.get('sha') == source and commit.get('tree', {}).get('sha') == value['source']['tree'], 'source Git tree mismatch')
    for field in ('workflow', 'image_producer'):
        w = value[field]
        blob = api.get(f'repos/{REPOSITORY}/contents/{WORKFLOW}?ref={w["sha"]}')
        require(blob.get('sha') == w['blob_sha'] and blob.get('path') == WORKFLOW, 'workflow Git blob mismatch')
        run = api.get(f'repos/{REPOSITORY}/actions/runs/{w["run_id"]}/attempts/{w["run_attempt"]}')
        require(run.get('id') == w['run_id'] and run.get('run_attempt') == w['run_attempt']
                and run.get('head_sha') == w['sha'] and run.get('head_branch') == 'main'
                and run.get('event') == 'workflow_dispatch' and run.get('path') == WORKFLOW
                and run.get('repository', {}).get('id') == REPOSITORY_ID
                and run.get('head_repository', {}).get('id') == REPOSITORY_ID, 'producer run correlation failed')
        # The signed native evidence is completion truth. A later convenience
        # upload/cancellation must not erase it; run status is only metadata.
        require(run.get('status') in {'in_progress', 'completed'}, 'producer run metadata unavailable')
    ci = value['ci']
    run = api.get(f'repos/{REPOSITORY}/actions/runs/{ci["run_id"]}/attempts/{ci["run_attempt"]}')
    require(run.get('id') == ci['run_id'] and run.get('run_attempt') == ci['run_attempt']
            and run.get('head_sha') == source and run.get('head_branch') == 'main'
            and run.get('event') == 'push' and run.get('path') == '.github/workflows/ci.yml'
            and run.get('status') == 'completed' and run.get('conclusion') == 'success'
            and run.get('repository', {}).get('id') == REPOSITORY_ID
            and run.get('head_repository', {}).get('id') == REPOSITORY_ID, 'CI qualification mismatch')
    jobs = api.pages(f'repos/{REPOSITORY}/actions/runs/{ci["run_id"]}/attempts/{ci["run_attempt"]}/jobs', 'jobs')
    require(jobs and all(j.get('status') == 'completed' and j.get('conclusion') == 'success' for j in jobs)
            and all(sum(j.get('name', '').startswith(prefix) for j in jobs) == 1 for prefix in REQUIRED_CI), 'CI required jobs absent/failed')
    if value['channel'] == 'version':
        require(tag_commit(api, 'v' + value['version']) == source, 'version Git tag target changed')


class ArtifactRegistry(Registry):
    """Dedicated GHCR object; no arbitrary registry/package selection in CLI."""
    def __init__(self, write=False):
        # Registry implements token exchange and bounded reads for this explicitly allowed name.
        super().__init__(RECORD_IMAGE, write=write)
        self.base = 'https://ghcr.io'
        self.path = '/v2/dodial582/' + RECORD_IMAGE

    def request(self, method, path, raw=b'', media=None):
        url = urljoin(self.base, path)
        location = urlsplit(url)
        require(location.scheme == 'https' and location.netloc == 'ghcr.io'
                and location.path.startswith(self.path + '/') and '%' not in location.path
                and '..' not in location.path.split('/') and not location.fragment,
                'registry upload location escaped dedicated namespace')
        headers = {'Authorization': 'Bearer ' + self.token}
        if media:
            headers['Content-Type'] = media
        try:
            with build_opener(NoRedirect()).open(Request(url, data=raw, headers=headers, method=method), timeout=60) as response:
                body = response.read(LIMIT + 1)
                require(len(body) <= LIMIT, 'registry upload response exceeds bound')
                return dict(response.headers), body
        except HTTPError as exc:
            raise PolicyError(f'artifact registry write failed: HTTP {exc.code}') from None
        except URLError:
            raise PolicyError('artifact registry transport unavailable') from None

    def put_blob(self, raw):
        digest = hash_digest(raw)
        headers, _ = self.request('POST', self.path + '/blobs/uploads/')
        location = headers.get('Location') or headers.get('location')
        require(location, 'registry omitted upload location')
        location += ('&' if '?' in location else '?') + urlencode({'digest': digest})
        self.request('PUT', location, raw, 'application/octet-stream')
        require(self.blob(digest) == raw, 'artifact blob upload readback mismatch')
        return digest

    def put_manifest(self, ref, raw):
        require(DIGEST.fullmatch(ref) or re.fullmatch(r'(?:edge-[0-9a-f]{40}|version-[0-9A-Za-z.-]+)', ref), 'invalid release-set locator')
        self.request('PUT', self.path + '/manifests/' + ref, raw, OCI_MEDIA)
        require(self.manifest(ref) == raw, 'artifact manifest upload readback mismatch')


def envelope(raw):
    require(len(raw) <= LIMIT, 'release-set payload exceeds bound')
    return canonical({'schemaVersion': 2, 'mediaType': OCI_MEDIA, 'artifactType': MEDIA,
                      'config': {'mediaType': 'application/vnd.oci.empty.v1+json', 'digest': hash_digest(b'{}'), 'size': 2},
                      'layers': [{'mediaType': MEDIA, 'digest': hash_digest(raw), 'size': len(raw),
                                  'annotations': {'org.opencontainers.image.title': 'release-set.json'}}]})


def pull(registry, digest):
    manifest = checked_json(registry.manifest(digest), digest)
    require(set(manifest) == {'schemaVersion', 'mediaType', 'artifactType', 'config', 'layers'}
            and manifest['schemaVersion'] == 2 and manifest['mediaType'] == OCI_MEDIA and manifest['artifactType'] == MEDIA, 'wrong OCI release-set artifact type')
    require(manifest['config'] == {'mediaType': 'application/vnd.oci.empty.v1+json', 'digest': hash_digest(b'{}'), 'size': 2}
            and registry.blob(hash_digest(b'{}')) == b'{}', 'unexpected artifact config')
    require(len(manifest['layers']) == 1, 'exactly one release-set layer required')
    layer = manifest['layers'][0]
    require(set(layer) == {'mediaType', 'digest', 'size', 'annotations'} and layer['mediaType'] == MEDIA
            and layer['annotations'] == {'org.opencontainers.image.title': 'release-set.json'}
            and type(layer['size']) is int and 0 < layer['size'] <= LIMIT, 'invalid release-set layer descriptor')
    raw = registry.blob(layer['digest'])
    require(len(raw) == layer['size'], 'release-set layer size mismatch')
    value = checked_json(raw, layer['digest'])
    require(canonical(value) == raw, 'release-set layer must be canonical JSON')
    return value, raw


def verify(reference, source, channel, version=None, api=None, registry=None, run=command, publishing=False, image_registry_factory=Registry):
    prefix = RECORD_REPOSITORY
    require(reference.startswith(prefix + '@') or reference.startswith(prefix + ':'), 'wrong release-set repository')
    ref = reference[len(prefix) + 1:]
    require(DIGEST.fullmatch(ref) or ref == locator(source, channel, version), 'unexpected release-set reference')
    registry = registry or ArtifactRegistry()
    digest = ref if DIGEST.fullmatch(ref) else registry.tag_digest(ref)
    require(digest is not None and DIGEST.fullmatch(digest), 'durable release-set missing')
    immutable = prefix + '@' + digest
    # Before parsing metadata, constrain the actual certificate identity/issuer/repository/ref/trigger.
    run(['cosign', 'verify', *signature_flags(None), immutable])
    value, raw = pull(registry, digest)
    validate(value, source, channel, version)
    run(['cosign', 'verify', *signature_flags(value['workflow']['sha']), immutable])
    crosscheck(value, api or GitHub(), publishing)
    observed = verify_records(value['components'], source, value['image_producer']['sha'], run=run, registry_factory=image_registry_factory)
    for record, actual in zip(sorted(value['components'], key=lambda r:r['image']), observed):
        require(record['index_digest'] == actual['index_digest'], 'index digest mismatch')
        expected = {a: {k: p[k] for k in ('runtime_digest', 'attestation_digest', 'sbom_digest', 'provenance_digest')}
                    for a, p in record['platforms'].items()}
        require(expected == actual['platforms'], 'runtime/SBOM/provenance digest mismatch')
    if channel == 'version':
        _, parent = verify(prefix + '@' + value['parent_release_set_digest'], source, 'edge', api=api,
                           registry=registry, run=run, image_registry_factory=image_registry_factory)
        require(parent['image_producer'] == value['image_producer'], 'version changed image producer')
        prior = {c['image']: c for c in parent['components']}
        for record in value['components']:
            for field in ('repository', 'index_digest', 'platforms', 'signature'):
                require(record[field] == prior[record['image']][field], 'version changed completed edge content')
            for kind in CLASSES[:3]:
                require(record['evidence'][kind] == prior[record['image']]['evidence'][kind], 'version replaced prior native component evidence')
    return {'repository': prefix, 'digest': digest, 'reference': immutable, 'payload_digest': hash_digest(raw)}, value


def locator(source, channel, version=None):
    require(SHA.fullmatch(source or '') and channel in {'edge', 'version'}, 'invalid release-set locator identity')
    if channel == 'edge':
        require(version is None, 'edge locator forbids version')
        return 'edge-' + source
    require(isinstance(version, str) and VERSION_TAG.fullmatch('v' + version), 'invalid version locator')
    return 'version-' + version


def publish(value, api=None, registry=None, run=command, image_registry_factory=Registry):
    mutations_allowed()
    validate(value, value['source']['sha'], value['channel'], value['version'])
    api = api or GitHub()
    crosscheck(value, api, publishing=True)
    registry = registry or ArtifactRegistry(write=True)
    name = locator(value['source']['sha'], value['channel'], value['version'])
    existing = registry.tag_digest(name)
    require(existing is None, 'release-set locator already exists; verify/reuse explicitly, never overwrite')
    raw = canonical(value); manifest = envelope(raw); digest = hash_digest(manifest)
    registry.put_blob(b'{}'); registry.put_blob(raw); registry.put_manifest(digest, manifest)
    run(['cosign', 'sign', '--yes', RECORD_REPOSITORY + '@' + digest])
    identity, checked = verify(RECORD_REPOSITORY + '@' + digest, value['source']['sha'], value['channel'], value['version'], api, registry, run, publishing=True, image_registry_factory=image_registry_factory)
    require(checked == value, 'signed release-set readback changed')
    # Discovery locator is written only after signature + digest readback + all content/evidence checks.
    require(registry.tag_digest(name) is None, 'release-set locator raced; refusing overwrite')
    registry.put_manifest(name, manifest)
    require(registry.tag_digest(name) == digest, 'release-set locator digest changed')
    return identity


def workflow_metadata(api, sha, run_id, attempt):
    blob = api.get(f'repos/{REPOSITORY}/contents/{WORKFLOW}?ref={sha}')
    return {'path': WORKFLOW, 'sha': sha, 'blob_sha': blob['sha'], 'ref': 'refs/heads/main',
            'trigger': 'workflow_dispatch', 'run_id': run_id, 'run_attempt': attempt}


def candidate_from_complete(value):
    validate(value, value['source']['sha'], value['channel'], value['version'])
    from release_verify import PRODUCER
    return {'schema': 1, 'producer': PRODUCER, 'source': value['source']['sha'],
            'workflow_sha': value['image_producer']['sha'], 'release_run_id': value['image_producer']['run_id'],
            'release_run_attempt': value['image_producer']['run_attempt'], 'image_producer': value['image_producer'],
            'ci_run_id': value['ci']['run_id'], 'state': 'verified-candidate', 'channel': 'edge',
            'components': [{'image':c['image'],'index_digest':c['index_digest'],
                            'platforms':{a:{k:p[k] for k in ('runtime_digest','attestation_digest','sbom_digest','provenance_digest')}
                                         for a,p in c['platforms'].items()}} for c in value['components']]}


def deployment_override(value, identity, ha=False):
    """Only call with the result of verify(); emits digests, never deploys."""
    from release_smoke import overlay
    if ha:
        patroni = next(c for c in value['components'] if c['image'] == 'broauth-patroni')
        require(value['channel'] == 'version' and patroni['evidence']['HA_OR_FAILURE_QUALIFICATION']['outcome'] == 'PASS',
                'HA deployment requires a qualified completed version set')
        text = overlay(value)
    else:
        from release_verify import compose_override
        text = compose_override(candidate_from_complete(value))
    require(DIGEST.fullmatch(identity.get('digest', '')), 'missing completed release-set OCI identity')
    return '# Verified release-set: ' + identity['reference'] + '\n' + text


def construct(candidate, evidence, api, channel='edge', version=None, parent=None, ha=None):
    source = candidate['source']
    commit = api.get(f'repos/{REPOSITORY}/git/commits/{source}')
    ci_id, ci_attempt = successful_ci(api, source, REPOSITORY_ID)
    run_id = int(os.environ['GITHUB_RUN_ID']); attempt = int(os.environ['GITHUB_RUN_ATTEMPT'])
    completion = workflow_metadata(api, os.environ['GITHUB_SHA'], run_id, attempt)
    producer = (workflow_metadata(api, source, candidate['release_run_id'], int(candidate.get('release_run_attempt', attempt)))
                if channel == 'edge' else candidate['image_producer'])
    result = {'schema': FORMAT, 'schema_version': 1, 'channel': channel, 'version': version,
              'repository': {'name': REPOSITORY, 'id': REPOSITORY_ID}, 'source': {'sha': source, 'tree': commit['tree']['sha']},
              'workflow': completion, 'image_producer': producer,
              'ci': {'run_id': ci_id, 'run_attempt': ci_attempt, 'source_sha': source, 'event': 'push', 'workflow': '.github/workflows/ci.yml'},
              'timestamp': utc(), 'parent_release_set_digest': parent, 'components': []}
    for old in candidate['components']:
        name = old['image']; record = copy.deepcopy(old)
        record['repository'] = 'ghcr.io/dodial582/' + name
        for platform in record['platforms'].values():
            platform.update(sbom_subject_digest=platform['runtime_digest'], provenance_subject_digest=platform['runtime_digest'], provenance_predicate_type='https://slsa.dev/provenance/v1')
        record['signature'] = {'policy': {**SIGNATURE_POLICY, 'workflow_sha': source}, 'result': 'PASS',
                               'subject': record['repository'] + '@' + record['index_digest'], 'evidence_class': 'ARTIFACT_INTEGRITY'}
        record['evidence'] = {}
        for kind, rule in policy(name, channel).items():
            entries = (ha if kind == 'HA_OR_FAILURE_QUALIFICATION' and name == 'broauth-patroni' else evidence) or {}
            reports = entries.get(name, {}).get(kind, {}) if rule['requirement'] == 'REQUIRED' else {}
            record['evidence'][kind] = {'requirement': rule['requirement'], 'reason': rule['reason'],
                                        'outcome': 'PASS' if reports else rule['requirement'], 'reports': reports}
        result['components'].append(record)
    return validate(result, source, channel, version)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    operations = p.add_subparsers(dest='operation', required=True)
    v = operations.add_parser('verify'); v.add_argument('--reference', required=True); v.add_argument('--source', required=True)
    v.add_argument('--channel', choices=['edge', 'version'], required=True); v.add_argument('--version'); v.add_argument('--output', type=Path, required=True)
    v.add_argument('--compose-output', type=Path); v.add_argument('--ha-deployment', action='store_true')
    c = operations.add_parser('complete'); c.add_argument('--candidate', type=Path, required=True); c.add_argument('--evidence', type=Path, required=True)
    c.add_argument('--channel', choices=['edge', 'version'], required=True); c.add_argument('--version'); c.add_argument('--parent'); c.add_argument('--ha', type=Path)
    c.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    try:
        if args.operation == 'verify':
            identity, value = verify(args.reference, args.source, args.channel, args.version)
            require(not args.ha_deployment or args.compose_output, 'HA deployment requires an explicit output path')
            if args.compose_output:
                args.compose_output.write_text(deployment_override(value, identity, args.ha_deployment))
        else:
            mutations_allowed()
            candidate = json.loads(args.candidate.read_text())
            value = construct(candidate, json.loads(args.evidence.read_text()), GitHub(), args.channel, args.version, args.parent,
                              json.loads(args.ha.read_text()) if args.ha else None)
            require(value['components'] == candidate.get('qualified_release_set', {}).get('components'),
                    'completion components/evidence differ from pre-promotion qualification')
            identity = publish(value)
        args.output.write_bytes(canonical({'identity': identity, 'release_set': value}))
        print('verified durable release-set: ' + identity['reference'])
        return 0
    except (PolicyError, OSError, ValueError, KeyError, TypeError) as exc:
        print('durable release-set refused: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""Deterministic release-set falsification. Fake transports, real OCI/policy code."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import release_set as rs
import release_verify as rv
from release_gate import PolicyError, REQUIRED_CI

spec = importlib.util.spec_from_file_location('old_release_fixtures', Path(__file__).with_name('test-release-control.py'))
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)
SOURCE = old.SOURCE
OTHER = old.OTHER


class API:
    def __init__(self, value):
        self.value = value

    def get(self, path):
        v = self.value
        if path == 'repos/' + rs.REPOSITORY:
            return {'id': rs.REPOSITORY_ID, 'full_name': rs.REPOSITORY}
        if '/git/commits/' in path:
            return {'sha': SOURCE, 'tree': {'sha': v['source']['tree']}}
        if '/contents/' in path:
            sha = path.split('ref=')[1]
            return {'path': rs.WORKFLOW, 'sha': next(w['blob_sha'] for w in (v['workflow'], v['image_producer']) if w['sha'] == sha)}
        if '/git/ref/tags/' in path:
            return {'object': {'sha': SOURCE, 'type': 'commit'}}
        if '/actions/runs/' in path:
            run_id, attempt = path.split('/runs/')[1].split('/attempts/')
            run_id = int(run_id); attempt = int(attempt)
            if run_id == v['ci']['run_id']:
                sha, event, workflow = SOURCE, 'push', '.github/workflows/ci.yml'
            else:
                w = next(w for w in (v['workflow'], v['image_producer']) if w['run_id'] == run_id)
                sha, event, workflow = w['sha'], 'workflow_dispatch', rs.WORKFLOW
            return {'id': run_id, 'run_attempt': attempt, 'head_sha': sha, 'event': event, 'path': workflow,
                    'head_branch': 'main', 'repository': {'id': rs.REPOSITORY_ID}, 'head_repository': {'id': rs.REPOSITORY_ID},
                    'status': 'completed', 'conclusion': 'success'}
        raise AssertionError('unexpected read ' + path)

    def pages(self, path, key):
        if key == 'workflow_runs':
            return [self.get('repos/' + rs.REPOSITORY + '/actions/runs/'
                             + str(self.value['ci']['run_id']) + '/attempts/1')]
        assert key == 'jobs' and '/artifacts' not in path
        return [{'name': n, 'status': 'completed', 'conclusion': 'success'} for n in REQUIRED_CI]


class Store:
    def __init__(self):
        self.data = {}; self.tags = {}; self.operations = []

    def put_blob(self, raw):
        digest = rv.hash_digest(raw); self.data[digest] = raw; self.operations.append(('blob', digest)); return digest

    def put_manifest(self, ref, raw):
        digest = rv.hash_digest(raw); self.data[digest] = raw
        if not rs.DIGEST.fullmatch(ref): self.tags[ref] = digest
        self.operations.append(('manifest', ref))

    def manifest(self, ref):
        return self.data[self.tags.get(ref, ref)]

    blob = manifest

    def tag_digest(self, tag):
        return self.tags.get(tag)


def fixture(channel='edge'):
    oci = old.OCI(); candidate = old.release_set(oci)
    w = {'path': rs.WORKFLOW, 'sha': SOURCE, 'blob_sha': 'c' * 40, 'ref': 'refs/heads/main', 'trigger': 'workflow_dispatch', 'run_id': 123, 'run_attempt': 1}
    value = {'schema': rs.FORMAT, 'schema_version': 1, 'channel': channel, 'version': '1.2.3' if channel == 'version' else None,
             'repository': {'name': rs.REPOSITORY, 'id': rs.REPOSITORY_ID}, 'source': {'sha': SOURCE, 'tree': 'd' * 40},
             'workflow': copy.deepcopy(w), 'image_producer': copy.deepcopy(w),
             'ci': {'run_id': 456, 'run_attempt': 1, 'source_sha': SOURCE, 'event': 'push', 'workflow': '.github/workflows/ci.yml'},
             'timestamp': '2026-09-27T00:00:00Z', 'components': [], 'parent_release_set_digest': 'sha256:' + 'e' * 64 if channel == 'version' else None}
    if channel == 'version':value['workflow']['run_id']=789
    for record in candidate['components']:
        record['repository'] = 'ghcr.io/dodial582/' + record['image']
        for p in record['platforms'].values():
            p.update(sbom_subject_digest=p['runtime_digest'], provenance_subject_digest=p['runtime_digest'], provenance_predicate_type='https://slsa.dev/provenance/v1')
        record['signature'] = {'policy': {**rs.SIGNATURE_POLICY, 'workflow_sha': SOURCE}, 'result': 'PASS',
                               'subject': record['repository'] + '@' + record['index_digest'], 'evidence_class': 'ARTIFACT_INTEGRITY'}
        record['evidence'] = {}
        for kind, rule in rs.policy(record['image'], channel).items():
            ha = {'mode':'ha','native_exit':0,'healthy_replicas_before':2,'acked_before_kill':5,'acked_after_kill':5,'lost':0,
                  'recovered_after_s':12,'login_after':True,'rejoined_as_replica':True,'auth_success_before':2,'auth_success_after':2,
                  'auth_failures_observed':3,'killed':'pg1','new_primary':'pg2'}
            with patch('release_set.utc',return_value='2026-09-27T00:00:00Z'):
                reports = {a: rs.report(record['image'], record, a, kind, rule['invariants'],ha if kind=='HA_OR_FAILURE_QUALIFICATION' else None) for a in rs.ARCHES} if rule['invariants'] else {}
            record['evidence'][kind] = {'requirement': rule['requirement'], 'reason': rule['reason'], 'outcome': 'PASS' if reports else rule['requirement'], 'reports': reports}
        value['components'].append(record)
    if channel=='version':
        parent,_=fixture('edge');value['parent_release_set_digest']=rs.hash_digest(rs.envelope(rv.canonical(parent)))
    return value, oci


def store(value):
    registry = Store()
    if value['channel']=='version':
        parent,_=fixture('edge');raw=rv.canonical(parent);manifest=rs.envelope(raw)
        registry.put_blob(b'{}');registry.put_blob(raw);registry.put_manifest(rv.hash_digest(manifest),manifest)
    raw = rv.canonical(value); manifest = rs.envelope(raw); digest = rv.hash_digest(manifest)
    registry.put_blob(b'{}'); registry.put_blob(raw); registry.put_manifest(digest, manifest)
    return registry, digest


def verifier(value, oci, registry=None, digest=None, run=lambda _: ''):
    if registry is None: registry, digest = store(value)
    return rs.verify(rs.RECORD_REPOSITORY + '@' + digest, SOURCE, value['channel'], value['version'], API(fixture(value['channel'])[0]), registry, run,
                     image_registry_factory=lambda _: oci)


class ReleaseSetTests(unittest.TestCase):
    def test_valid_complete_edge_and_version_green(self):
        for channel in ('edge', 'version'):
            value, oci = fixture(channel)
            with self.subTest(channel=channel):
                identity, observed = verifier(value, oci)
                self.assertEqual(value, observed); self.assertRegex(identity['digest'], r'^sha256:[0-9a-f]{64}$')
        print('valid complete edge/version fixtures: GREEN')

    def test_required_falsification_matrix(self):
        cases = {
            'wrong source SHA': lambda v: v['source'].update(sha=OTHER),
            'wrong repository': lambda v: v['repository'].update(name='attacker/broauth'),
            'wrong workflow identity metadata': lambda v: v['workflow'].update(path='evil.yml'),
            'missing component': lambda v: v['components'].pop(),
            'duplicate component': lambda v: v['components'].__setitem__(0, copy.deepcopy(v['components'][1])),
            'wrong index digest': lambda v: v['components'][0].update(index_digest='sha256:' + '0' * 64),
            'wrong architecture digest': lambda v: v['components'][0]['platforms']['amd64'].update(runtime_digest='sha256:' + '0' * 64),
            'missing signature requirement': lambda v: v['components'][0]['signature'].update(result='UNKNOWN'),
            'wrong SBOM subject': lambda v: v['components'][0]['platforms']['amd64'].update(sbom_subject_digest='sha256:' + '0' * 64),
            'wrong provenance subject': lambda v: v['components'][0]['platforms']['arm64'].update(provenance_subject_digest='sha256:' + '0' * 64),
            'missing required startup evidence': lambda v: v['components'][0]['evidence'].pop('STARTUP_SMOKE'),
            'missing behavioral evidence': lambda v: v['components'][0]['evidence']['BEHAVIORAL_SMOKE'].update(outcome='REQUIRED'),
            'false Patroni HA claim': lambda v: next(c for c in v['components'] if c['image'] == 'broauth-patroni')['evidence']['HA_OR_FAILURE_QUALIFICATION'].update(outcome='PASS'),
            'wrong channel/version': lambda v: v.update(version='1.2.3'),
            'unsupported schema version': lambda v: v.update(schema_version=99),
            'UNKNOWN is not PASS': lambda v: v['components'][0]['evidence']['STARTUP_SMOKE'].update(outcome='UNKNOWN'),
            'missing native exit': lambda v: v['components'][0]['evidence']['STARTUP_SMOKE']['reports']['amd64']['record'].pop('native_exit'),
            'tampered compact evidence': lambda v: v['components'][0]['evidence']['STARTUP_SMOKE']['reports']['amd64']['record'].update(timestamp='2026-09-28T00:00:00Z'),
            'wrong source tree': lambda v: v['source'].update(tree='e' * 40),
            'wrong workflow blob': lambda v: v['workflow'].update(blob_sha='e' * 40),
            'unqualified CI': lambda v: v['ci'].update(event='pull_request'),
        }
        for name, mutate in cases.items():
            value, oci = fixture(); mutate(value)
            with self.subTest(case=name), self.assertRaises(PolicyError): verifier(value, oci)
            print(name + ': expected RED, actual RED')

    def test_unsigned_release_set_red_before_payload(self):
        value, oci = fixture()
        def fail(_): raise PolicyError('unsigned artifact')
        with self.assertRaises(PolicyError): verifier(value, oci, run=fail)
        print('unsigned release-set: expected RED, actual RED')

    def test_tampered_layer_and_manifest_red(self):
        for shape in ('manifest', 'layer'):
            value, oci = fixture(); registry, digest = store(value)
            target = digest if shape == 'manifest' else rv.hash_digest(rv.canonical(value))
            registry.data[target] += b' '
            with self.subTest(shape=shape), self.assertRaises(PolicyError): verifier(value, oci, registry, digest)
        print('tampered release-set content: expected RED, actual RED')

    def test_real_component_bytes_rechecked_red(self):
        value, oci = fixture()
        # Keep schema/subjects/reports internally coherent; only live OCI content disagrees.
        r = value['components'][0]; p = r['platforms']['amd64']; p['sbom_digest'] = 'sha256:' + '0' * 64
        with self.assertRaises(PolicyError): verifier(value, oci)

    def test_all_component_signatures_and_identity_constraints_executed(self):
        value, oci = fixture(); calls = []
        verifier(value, oci, run=lambda args: calls.append(args) or '')
        self.assertEqual(len(calls), 8)
        self.assertTrue(all(c[:2] == ['cosign', 'verify'] for c in calls))
        self.assertTrue(all('--certificate-identity' in c and '--certificate-oidc-issuer' in c and '--certificate-github-workflow-trigger' in c for c in calls))
        self.assertNotIn('--certificate-github-workflow-sha', calls[0])
        self.assertTrue(all('--certificate-github-workflow-sha' in c for c in calls[1:]))

    def test_actions_artifact_expiration_not_a_dependency(self):
        value, oci = fixture(); api = API(value)
        registry, digest = store(value)
        # API exposes metadata/jobs only. Any artifact/download API would raise.
        identity, observed = rs.verify(rs.RECORD_REPOSITORY + '@' + digest, SOURCE, 'edge', api=api, registry=registry,
                                       run=lambda _: '', image_registry_factory=lambda _: oci)
        self.assertEqual(observed, value); self.assertEqual(identity['digest'], digest)

    def test_discovery_tag_resolves_to_immutable_signed_subject(self):
        value, oci = fixture(); registry, digest = store(value); registry.tags[rs.locator(SOURCE, 'edge')] = digest
        calls = []
        identity, _ = rs.verify(rs.RECORD_REPOSITORY + ':' + rs.locator(SOURCE, 'edge'), SOURCE, 'edge', api=API(value),
                                registry=registry, run=lambda c:calls.append(c) or '', image_registry_factory=lambda _:oci)
        self.assertEqual(identity['digest'], digest)
        self.assertTrue(all(c[-1].endswith('@' + digest) for c in calls[:2]))

    def test_publication_order_readback_and_no_overwrite(self):
        value, oci = fixture(); registry = Store(); calls = []
        env = {'GITHUB_ACTIONS':'true','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_REF':'refs/heads/main','GITHUB_REPOSITORY':rs.REPOSITORY}
        def run(args): calls.append(args); registry.operations.append((args[1], args[-1])); return ''
        with patch.dict(os.environ, env): identity = rs.publish(value, API(value), registry, run, lambda _:oci)
        operations = [op[0] for op in registry.operations]
        self.assertLess(operations.index('sign'), operations.index('verify'))
        self.assertEqual(registry.operations[-1], ('manifest', rs.locator(SOURCE, 'edge')))
        self.assertEqual(identity['digest'], registry.tags[rs.locator(SOURCE, 'edge')])
        previous = copy.deepcopy(registry.operations)
        with patch.dict(os.environ, env), self.assertRaises(PolicyError): rs.publish(value, API(value), registry, run, lambda _:oci)
        self.assertEqual(previous, registry.operations)

    def test_signing_readback_failure_never_writes_locator(self):
        value, oci = fixture(); registry = Store()
        def fail(args):
            if args[1] == 'verify': raise PolicyError('verification failed')
        env = {'GITHUB_ACTIONS':'true','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_REF':'refs/heads/main','GITHUB_REPOSITORY':rs.REPOSITORY}
        with patch.dict(os.environ, env), self.assertRaises(PolicyError): rs.publish(value, API(value), registry, fail, lambda _:oci)
        self.assertEqual(registry.tags, {})

    def test_version_requires_dedicated_ha_both_architectures(self):
        value, oci = fixture('version')
        r = next(c for c in value['components'] if c['image'] == 'broauth-patroni')
        del r['evidence']['HA_OR_FAILURE_QUALIFICATION']['reports']['arm64']
        with self.assertRaises(PolicyError): verifier(value, oci)

    def test_local_publication_disabled(self):
        value, _ = fixture()
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(PolicyError): rs.publish(value)

    def test_convenience_upload_failure_does_not_erase_valid_signed_evidence(self):
        value,oci=fixture();api=API(value);original=api.get
        def read(path):
            result=original(path)
            if '/actions/runs/123/' in path:result['conclusion']='failure'
            return result
        api.get=read;registry,digest=store(value)
        rs.verify(rs.RECORD_REPOSITORY+'@'+digest,SOURCE,'edge',api=api,registry=registry,run=lambda _: '',image_registry_factory=lambda _:oci)

    def test_completed_version_parent_and_ha_deployment_binding(self):
        value,oci=fixture('version');registry,digest=store(value)
        registry.data.pop(value['parent_release_set_digest'])
        with self.assertRaises((KeyError,PolicyError)):verifier(value,oci,registry,digest)
        edge,_=fixture();identity={'digest':'sha256:'+'f'*64,'reference':rs.RECORD_REPOSITORY+'@sha256:'+'f'*64}
        self.assertIn('@sha256:',rs.deployment_override(edge,identity))
        with self.assertRaises(PolicyError):rs.deployment_override(edge,identity,ha=True)
        self.assertIn('  pg1:',rs.deployment_override(value,identity,ha=True))

    def test_construct_publish_and_promote_preserve_native_evidence(self):
        edge, oci = fixture(); version, _ = fixture('version')
        evidence = {c['image']: {k: e['reports'] for k, e in c['evidence'].items()
                                if e['requirement'] == 'REQUIRED'} for c in edge['components']}
        candidate = rs.candidate_from_complete(edge)
        env = {'GITHUB_ACTIONS':'true', 'GITHUB_EVENT_NAME':'workflow_dispatch',
               'GITHUB_REF':'refs/heads/main', 'GITHUB_REPOSITORY':rs.REPOSITORY,
               'GITHUB_SHA':SOURCE, 'GITHUB_RUN_ID':'123', 'GITHUB_RUN_ATTEMPT':'1'}
        registry = Store()
        with patch.dict(os.environ, env), patch('release_set.utc', return_value=edge['timestamp']):
            constructed = rs.construct(candidate, evidence, API(edge))
            self.assertEqual(constructed, edge)
            parent = rs.publish(constructed, API(edge), registry, lambda _: '', lambda _:oci)
        ha_record = next(c for c in version['components'] if c['image']=='broauth-patroni')
        ha = {'broauth-patroni':{'HA_OR_FAILURE_QUALIFICATION':ha_record['evidence']['HA_OR_FAILURE_QUALIFICATION']['reports']}}
        env['GITHUB_RUN_ID'] = '789'
        with patch.dict(os.environ, env), patch('release_set.utc', return_value=version['timestamp']):
            constructed = rs.construct(candidate, evidence, API(version), 'version', '1.2.3', parent['digest'], ha)
            self.assertEqual(constructed, version)
            identity = rs.publish(constructed, API(version), registry, lambda _: '', lambda _:oci)
        self.assertEqual(identity['digest'], registry.tags['version-1.2.3'])
        for c in constructed['components']:
            prior = next(p for p in edge['components'] if p['image']==c['image'])
            self.assertEqual(c['index_digest'], prior['index_digest'])
            self.assertEqual(c['evidence']['BEHAVIORAL_SMOKE'], prior['evidence']['BEHAVIORAL_SMOKE'])

    def test_upload_location_and_redirect_fail_closed_without_network(self):
        registry = object.__new__(rs.ArtifactRegistry)
        registry.base='https://ghcr.io';registry.path='/v2/dodial582/broauth-release-set';registry.token='synthetic'
        for path in ('https://attacker.example/upload', '/v2/other/release-set/blobs/uploads/1',
                     '/v2/dodial582/broauth-release-set/../other',
                     '/v2/dodial582/broauth-release-set/%2e%2e/other'):
            with self.subTest(path=path), patch('release_set.build_opener') as network, self.assertRaises(PolicyError):
                registry.request('PUT', path)
            network.assert_not_called()
        with self.assertRaises(PolicyError):
            rs.NoRedirect().redirect_request(None,None,307,'',{},'https://attacker.example/upload')


if __name__ == '__main__':
    unittest.main(verbosity=2)

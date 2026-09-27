#!/usr/bin/env python3
"""Offline release falsification: no registry writes or Actions dispatches.

Fake transports exercise real policy functions; content-addressed OCI fixtures
exercise byte hashes and attestation binding. Cryptographic interoperability
with Fulcio/Rekor and real BuildKit output still needs intentional remote proof.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import release_gate as gate
import release_verify as verify

spec = importlib.util.spec_from_file_location('workflow_contract', Path(__file__).with_name('check-release-workflow.py'))
workflow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workflow)
SOURCE = 'a' * 40
OTHER = 'b' * 40
EXPECTED_COMPONENTS = {'broauth-server', 'broauth-signer', 'broauth-dkg-setup',
                       'broauth-admin-setup', 'broauth-admin-disable-user', 'broauth-patroni'}


class API:
    def __init__(self):
        self.tip = SOURCE
        self.tag = SOURCE
        self.lineage = 'identical'
        self.base = SOURCE
        self.repo = {'id': 7, 'full_name': gate.REPOSITORY, 'default_branch': 'main'}
        self.run = {'id': 123, 'run_attempt': 1, 'head_sha': SOURCE, 'event': 'push',
                    'head_branch': 'main', 'status': 'completed', 'conclusion': 'success',
                    'path': '.github/workflows/ci.yml', 'repository': {'id': 7}, 'head_repository': {'id': 7}}
        self.jobs = [{'name': n, 'status': 'completed', 'conclusion': 'success'} for n in gate.REQUIRED_CI]
        self.artifacts = [{'id': 10, 'name': 'complete-edge-release-set', 'expired': False}]

    def get(self, path):
        if path.endswith('/commits/main'):
            return {'sha': self.tip}
        if '/compare/' in path:
            return {'status': self.lineage, 'merge_base_commit': {'sha': self.base}}
        if '/git/ref/tags/' in path:
            return {'object': {'sha': self.tag, 'type': 'commit'}}
        if '/commits/' in path:
            return {'sha': path.rsplit('/', 1)[-1]}
        if path == 'repos/' + gate.REPOSITORY:
            return self.repo
        raise AssertionError('unexpected API path ' + path)

    def pages(self, path, key):
        if key == 'workflow_runs':
            return [self.run]
        if key == 'jobs':
            return self.jobs
        if key == 'artifacts':
            return self.artifacts
        raise AssertionError('unexpected paginated API path ' + path)


def admit(api, channel='edge', tag='', source=SOURCE, workflow_sha=SOURCE, ref='refs/heads/main', repo=gate.REPOSITORY):
    return gate.admit(api, source, channel, tag, workflow_sha, ref, repo)


class OCI:
    def __init__(self, mutation=None):
        self.data = {}
        descriptors = []
        for arch in ('amd64', 'arm64'):
            config = {'os': 'linux', 'architecture': arch, 'config': {'Labels': {'org.opencontainers.image.revision': SOURCE}}}
            runtime = self.add({'config': {'digest': self.add(config)}, 'layers': []})
            sbom = {'_type': 'https://in-toto.io/Statement/v0.1', 'predicateType': 'https://spdx.dev/Document',
                    'subject': [{'name': '_', 'digest': {'sha256': runtime[7:]}}],
                    'predicate': {'spdxVersion': 'SPDX-2.3', 'packages': []}}
            provenance = {'_type': 'https://in-toto.io/Statement/v0.1', 'predicateType': 'https://slsa.dev/provenance/v1',
                          'subject': [{'name': '_', 'digest': {'sha256': runtime[7:]}}],
                          'predicate': {'buildDefinition': {'externalParameters': {'configSource': {
                              'uri': f'https://github.com/{gate.REPOSITORY}.git#{SOURCE}', 'digest': {'sha1': SOURCE}}}}}}
            statements = [sbom, provenance]
            if mutation:
                mutation(arch, statements)
            attestation = self.add({'layers': [{'mediaType': 'application/vnd.in-toto+json', 'digest': self.add(s)} for s in statements]})
            descriptors.extend([{'digest': runtime, 'platform': {'os': 'linux', 'architecture': arch}},
                                {'digest': attestation, 'platform': {'os': 'unknown', 'architecture': 'unknown'},
                                 'annotations': {'vnd.docker.reference.type': 'attestation-manifest',
                                                 'vnd.docker.reference.digest': runtime}}])
        self.index = self.add({'manifests': descriptors})

    def add(self, value):
        raw = verify.canonical(value)
        digest = verify.hash_digest(raw)
        self.data[digest] = raw
        return digest

    def manifest(self, digest):
        return self.data[digest]

    blob = manifest


def release_set(oci):
    platforms = verify.verify_index(oci.manifest, oci.blob, oci.index, SOURCE)
    return {'schema': 1, 'producer': verify.PRODUCER, 'source': SOURCE, 'workflow_sha': SOURCE,
            'release_run_id': 123, 'ci_run_id': 456, 'state': 'verified-candidate', 'channel': 'edge',
            'components': [{'image': c['image'], 'index_digest': oci.index, 'platforms': copy.deepcopy(platforms)}
                           for c in sorted(gate.components(), key=lambda c: c['image'])]}


class GateTests(unittest.TestCase):
    def test_exact_source_green(self):
        value = admit(API())
        self.assertEqual((value['source'], value['ci_run_id'], value['main_tip']), (SOURCE, 123, SOURCE))

    def test_bad_source_forms_red(self):
        for source in ('main', SOURCE[:7], SOURCE.upper(), '', '${{ github.sha }}', OTHER):
            with self.subTest(source=source), self.assertRaises(gate.PolicyError):
                admit(API(), source=source)

    def test_wrong_identity_ref_and_moving_main_red(self):
        for changes in ({'repo': 'attacker/broauth'}, {'ref': 'refs/pull/1/head'}, {'ref': 'refs/tags/v1.0.0'}, {'workflow_sha': OTHER}):
            with self.subTest(changes=changes), self.assertRaises(gate.PolicyError):
                admit(API(), **changes)
        api = API(); api.tip = OTHER
        with self.assertRaises(gate.PolicyError):
            admit(api)

    def test_unreachable_or_divergent_source_red(self):
        for status, base in [('diverged', SOURCE), ('behind', SOURCE), ('ahead', OTHER)]:
            api = API(); api.lineage = status; api.base = base
            with self.subTest(status=status), self.assertRaises(gate.PolicyError):
                admit(api)

    def test_ci_wrong_event_repo_source_and_state_red(self):
        for key, value in [('event', 'pull_request'), ('head_branch', 'feature'), ('head_sha', OTHER),
                           ('status', 'in_progress'), ('conclusion', 'failure'), ('path', 'evil.yml'),
                           ('head_repository', {'id': 99}), ('repository', {'id': 99})]:
            api = API(); api.run[key] = value
            with self.subTest(key=key), self.assertRaises(gate.PolicyError):
                admit(api)

    def test_ci_missing_duplicate_skipped_failed_jobs_red(self):
        for shape in ('missing', 'duplicate', 'skipped', 'failure', 'running'):
            api = API()
            if shape == 'missing': api.jobs.pop()
            elif shape == 'duplicate': api.jobs.append(copy.deepcopy(api.jobs[0]))
            elif shape == 'running': api.jobs[0]['status'] = 'in_progress'
            else: api.jobs[0]['conclusion'] = shape
            with self.subTest(shape=shape), self.assertRaises(gate.PolicyError): admit(api)

    def test_exact_version_target_green_and_moved_target_red(self):
        api = API(); api.tip = OTHER; api.lineage = 'ahead'
        self.assertEqual(admit(api, 'version', 'v1.2.3', workflow_sha=OTHER)['version'], '1.2.3')
        api.tag = OTHER
        with self.assertRaises(gate.PolicyError): admit(api, 'version', 'v1.2.3', workflow_sha=OTHER)

    def test_version_syntax_and_edge_with_version_red(self):
        for tag in ('main', 'v1.2', 'v01.2.3', 'v1.2.3;bad'):
            with self.subTest(tag=tag), self.assertRaises(gate.PolicyError): admit(API(), 'version', tag)
        with self.assertRaises(gate.PolicyError): admit(API(), tag='v1.2.3')

    def test_annotated_tag_peeling(self):
        class Annotated(API):
            def get(self, path):
                if '/git/ref/tags/' in path: return {'object': {'type': 'tag', 'sha': OTHER}}
                if '/git/tags/' in path: return {'object': {'type': 'commit', 'sha': SOURCE}}
                return super().get(path)
        self.assertEqual(gate.tag_commit(Annotated(), 'v1.2.3'), SOURCE)

    def test_transport_errors_fail_closed(self):
        with patch.object(gate, 'urlopen', side_effect=URLError('unavailable')):
            with self.assertRaises(gate.PolicyError): gate.GitHub('fixture').get('repos/' + gate.REPOSITORY)


class VerificationTests(unittest.TestCase):
    def setUp(self): self.oci = OCI()

    def test_inventory_preserves_all_six(self):
        self.assertEqual({c['image'] for c in gate.components()}, EXPECTED_COMPONENTS)

    def test_all_six_signatures_and_bound_content_green(self):
        commands = []
        value = release_set(self.oci)
        records = verify.verify_records(value['components'], SOURCE, SOURCE,
                                        registry_factory=lambda _: self.oci, run=lambda args: commands.append(args))
        self.assertEqual(records, value['components'])
        self.assertEqual(len(commands), 6)
        self.assertEqual({cmd[-1].split('/')[-1].split('@')[0] for cmd in commands}, EXPECTED_COMPONENTS)
        for cmd in commands:
            self.assertEqual(cmd[:2], ['cosign', 'verify'])
            self.assertIn(gate.IDENTITY, cmd); self.assertIn(gate.ISSUER, cmd)
            self.assertIn(gate.REPOSITORY, cmd); self.assertIn(SOURCE, cmd); self.assertIn('workflow_dispatch', cmd)

    def test_remove_each_smoke_component_red_before_any_transport(self):
        records = release_set(self.oci)['components']
        for missing in EXPECTED_COMPONENTS:
            calls = []
            with self.subTest(missing=missing), self.assertRaises(gate.PolicyError):
                verify.verify_records([r for r in records if r['image'] != missing], SOURCE, SOURCE,
                                      registry_factory=lambda _: calls.append('registry'), run=lambda _: calls.append('cosign'))
            self.assertEqual(calls, [])

    def test_missing_component_cli_native_red(self):
        with tempfile.TemporaryDirectory() as tmp:
            for record in release_set(self.oci)['components'][:-1]:
                stage = {'schema': 1, 'image': record['image'], 'index_digest': record['index_digest'],
                         'source': SOURCE, 'workflow_sha': SOURCE, 'release_run_id': 123}
                (Path(tmp) / (record['image'] + '.json')).write_bytes(verify.canonical(stage))
            cmd = [sys.executable, str(Path(verify.__file__)), 'verify', '--indexes', tmp, '--source', SOURCE,
                   '--workflow-sha', SOURCE, '--run-id', '123', '--ci-run-id', '456', '--output', tmp + '/result.json']
            result = subprocess.run(cmd, capture_output=True, text=True)
            print('KNOWN BAD missing smoke component native exit:', result.returncode, result.stderr.strip())
            self.assertEqual(result.returncode, 1)
            self.assertFalse((Path(tmp) / 'result.json').exists())

    def test_signature_failure_red(self):
        def fail(_): raise gate.PolicyError('invalid signature')
        with self.assertRaises(gate.PolicyError):
            verify.verify_records(release_set(self.oci)['components'], SOURCE, SOURCE,
                                  registry_factory=lambda _: self.oci, run=fail)

    def test_subject_repository_revision_sbom_and_provenance_red(self):
        def mutate_subject(arch, statements): statements[0]['subject'][0]['digest']['sha256'] = '0' * 64
        def mutate_source(arch, statements): statements[1]['predicate']['buildDefinition']['externalParameters']['configSource']['digest']['sha1'] = OTHER
        def mutate_repo(arch, statements): statements[1]['predicate']['buildDefinition']['externalParameters']['configSource']['uri'] = 'https://github.com/attacker/broauth.git#' + SOURCE
        def local_hint(arch, statements): statements[1]['predicate']['buildDefinition']['externalParameters']['configSource'] = {'uri': '', 'digest': {}}; statements[1]['predicate']['vcs'] = {'revision': SOURCE}
        def no_sbom(arch, statements): statements.pop(0)
        def no_provenance(arch, statements): statements.pop()
        def duplicate(arch, statements): statements.append(copy.deepcopy(statements[0]))
        for mutation in (mutate_subject, mutate_source, mutate_repo, local_hint, no_sbom, no_provenance, duplicate):
            bad = OCI(mutation)
            with self.subTest(mutation=mutation.__name__), self.assertRaises(gate.PolicyError):
                verify.verify_index(bad.manifest, bad.blob, bad.index, SOURCE)

    def test_hash_platform_and_descriptor_binding_red(self):
        with self.assertRaises(gate.PolicyError): verify.checked_json(b'{}', self.oci.index)
        index = json.loads(self.oci.manifest(self.oci.index))
        for mode in ('missing-arch', 'duplicate-arch', 'wrong-subject', 'extra-platform'):
            bad = copy.deepcopy(index)
            if mode == 'missing-arch': bad['manifests'] = bad['manifests'][:2]
            elif mode == 'duplicate-arch': bad['manifests'].append(copy.deepcopy(bad['manifests'][0]))
            elif mode == 'wrong-subject': bad['manifests'][1]['annotations']['vnd.docker.reference.digest'] = 'sha256:' + '0' * 64
            else: bad['manifests'].append({'digest': 'sha256:' + '0' * 64, 'platform': {'os': 'linux', 'architecture': '386'}})
            digest = self.oci.add(bad)
            with self.subTest(mode=mode), self.assertRaises(gate.PolicyError):
                verify.verify_index(self.oci.manifest, self.oci.blob, digest, SOURCE)

    def test_duplicate_record_and_wrong_producer_red(self):
        good = release_set(self.oci)
        for mode in ('duplicate', 'producer', 'workflow', 'platform'):
            bad = copy.deepcopy(good)
            if mode == 'duplicate': bad['components'][0] = bad['components'][1]
            elif mode == 'producer': bad['producer'] = {**verify.PRODUCER, 'repository': 'attacker/broauth'}
            elif mode == 'workflow': bad['workflow_sha'] = OTHER
            else: del bad['components'][0]['platforms']['arm64']
            with self.subTest(mode=mode), self.assertRaises(gate.PolicyError): verify.validate_set(bad)

    def test_compose_uses_only_verified_digests(self):
        text = verify.compose_override(release_set(self.oci))
        self.assertEqual(text.count('@sha256:'), 6)  # server + three signers + two setup jobs
        self.assertNotIn(':edge', text); self.assertNotIn('sha-' + SOURCE, text)


class PromotionTests(unittest.TestCase):
    def setUp(self): self.value = release_set(OCI())

    def transport(self, existing=None, fail_at=None):
        existing = dict(existing or {})
        writes, reads = [], []
        class Registry:
            def __init__(self, image): self.image = image
            def tag_digest(self, tag): reads.append(self.image); return existing.get(self.image)
        def run(args):
            if len(writes) == fail_at: raise gate.PolicyError('simulated write failure')
            self.assertTrue(args[:4] == ['docker', 'buildx', 'imagetools', 'create'])
            self.assertEqual(len(reads) >= 6, True)
            image = args[-1].split('/')[-1].split('@')[0]
            existing[image] = args[-1].split('@')[1]
            writes.append(args)
        return Registry, run, writes

    def test_immutable_digest_promotion_and_version_no_rebuild(self):
        for tag in ('sha-' + SOURCE, '1.2.3'):
            value = copy.deepcopy(self.value); value['version'] = '1.2.3'
            factory, run, writes = self.transport()
            verify.promote(value, tag, factory, run)
            self.assertEqual(len(writes), 6)
            self.assertTrue(all(cmd[-1].endswith('@' + value['components'][0]['index_digest']) for cmd in writes))

    def test_conflicting_last_tag_red_before_any_write(self):
        factory, run, writes = self.transport({self.value['components'][-1]['image']: 'sha256:' + '0' * 64})
        with self.assertRaises(gate.PolicyError): verify.promote(self.value, 'sha-' + SOURCE, factory, run)
        self.assertEqual(writes, [])

    def test_identical_existing_tags_make_no_writes(self):
        factory, run, writes = self.transport({r['image']: r['index_digest'] for r in self.value['components']})
        verify.promote(self.value, 'sha-' + SOURCE, factory, run)
        self.assertEqual(writes, [])

    def test_halfway_failure_not_success(self):
        factory, run, writes = self.transport(fail_at=3)
        with self.assertRaises(gate.PolicyError): verify.promote(self.value, 'sha-' + SOURCE, factory, run)
        self.assertEqual(len(writes), 3)
        self.assertEqual(self.value['state'], 'verified-candidate')

    def test_cli_partial_promotion_cannot_write_completion_manifest(self):
        value = copy.deepcopy(self.value); value['smoke_architectures'] = ['amd64', 'arm64']
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / 'verified.json'; output = Path(tmp) / 'complete.json'
            manifest.write_bytes(verify.canonical(value))
            evidence = Path(tmp) / 'evidence.json'; evidence.write_text('{}')
            argv = ['release_verify.py', 'promote', '--manifest', str(manifest), '--tag', 'sha-' + SOURCE,
                    '--channel', 'edge', '--output', str(output), '--evidence', str(evidence)]
            env = {'GITHUB_ACTIONS': 'true', 'GITHUB_EVENT_NAME': 'workflow_dispatch',
                   'GITHUB_REF': 'refs/heads/main', 'GITHUB_REPOSITORY': gate.REPOSITORY,
                   'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT':'1', 'GITHUB_SHA': SOURCE, 'GH_TOKEN':'fixture'}
            with patch.dict(os.environ, env), patch.object(sys, 'argv', argv), \
                    patch.object(verify, 'promote', side_effect=gate.PolicyError('halfway failure')), \
                    patch('release_set.construct', return_value={}):
                self.assertEqual(verify.main(), 1)
            self.assertFalse(output.exists())

    def test_cli_version_requires_completed_smoke_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / 'candidate.json'; output = Path(tmp) / 'complete.json'
            value = copy.deepcopy(self.value); value['smoke_architectures'] = ['amd64', 'arm64']
            manifest.write_bytes(verify.canonical(value))
            evidence = Path(tmp) / 'evidence.json'; evidence.write_text('{}')
            argv = ['release_verify.py', 'promote', '--manifest', str(manifest), '--tag', '1.2.3',
                    '--channel', 'version', '--output', str(output), '--evidence', str(evidence)]
            env = {'GITHUB_ACTIONS': 'true', 'GITHUB_EVENT_NAME': 'workflow_dispatch',
                   'GITHUB_REF': 'refs/heads/main', 'GITHUB_REPOSITORY': gate.REPOSITORY}
            with patch.dict(os.environ, env), patch.object(sys, 'argv', argv), \
                    patch.object(verify, 'promote') as promote:
                self.assertEqual(verify.main(), 1)
                promote.assert_not_called()
            self.assertFalse(output.exists())

    def test_edge_and_unapproved_tags_red(self):
        for tag in ('edge', 'latest', 'sha-' + OTHER, '1.2.3'):
            factory, run, writes = self.transport()
            with self.subTest(tag=tag), self.assertRaises(gate.PolicyError): verify.promote(self.value, tag, factory, run)
            self.assertEqual(writes, [])

    def test_registry_unauthorized_is_not_absent(self):
        registry = object.__new__(verify.Registry); registry.image = 'broauth-server'; registry.token = 'fixture'
        for code in (401, 403, 500):
            with patch.object(verify, 'urlopen', side_effect=HTTPError('https://ghcr.io/', code, 'fixture', None, None)):
                with self.subTest(code=code), self.assertRaises(gate.PolicyError): registry.tag_digest('1.2.3')
        with patch.object(verify, 'urlopen', side_effect=HTTPError('https://ghcr.io/', 404, 'fixture', None, None)):
            self.assertIsNone(registry.tag_digest('1.2.3'))

    def test_stage_candidate_only_and_missing_digest_red(self):
        writes = []
        def run(args):
            writes.append(args)
            return json.dumps({'digest': self.value['components'][0]['index_digest']}) if 'inspect' in args else ''
        with tempfile.TemporaryDirectory() as tmp:
            for n in ('1' * 64, '2' * 64): (Path(tmp) / n).touch()
            value = verify.stage('broauth-server', tmp, SOURCE, SOURCE, 123, 1, run)
            self.assertEqual(value['source'], SOURCE)
            self.assertIn('ghcr.io/dodial582/broauth-server:candidate-123-1', writes[0])
            self.assertFalse(any(':edge' in a or ':sha-' in a for cmd in writes for a in cmd))
            (Path(tmp) / ('1' * 64)).unlink(); writes.clear()
            with self.assertRaises(gate.PolicyError): verify.stage('broauth-server', tmp, SOURCE, SOURCE, 123, 1, run)
            self.assertEqual(writes, [])

    def test_local_mutation_guard_and_cli_red(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(gate.PolicyError): verify.mutations_allowed()
            result = subprocess.run([sys.executable, verify.__file__, 'stage', '--image', 'broauth-server',
                                     '--directory', '.', '--source', SOURCE, '--output-dir', '.'], capture_output=True, text=True)
        print('KNOWN BAD local mutation native exit:', result.returncode, result.stderr.strip())
        self.assertEqual(result.returncode, 1)


class CompletionTests(unittest.TestCase):
    def setUp(self): self.oci = OCI(); self.value = release_set(self.oci)

    def test_both_smoke_records_green_missing_or_mismatched_red(self):
        for shape in ('green', 'missing', 'mismatch'):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / 'smoke-amd64.json').write_bytes(verify.canonical(self.value))
                if shape != 'missing':
                    second = copy.deepcopy(self.value)
                    if shape == 'mismatch': second['ci_run_id'] = 999
                    (Path(tmp) / 'smoke-arm64.json').write_bytes(verify.canonical(second))
                result = subprocess.run([sys.executable, verify.__file__, 'combine-smoke', '--directory', tmp,
                                         '--source', SOURCE, '--output', tmp + '/combined'], capture_output=True, text=True)
                print('smoke completion', shape, 'native exit:', result.returncode)
                self.assertEqual(result.returncode, 0 if shape == 'green' else 1)
                self.assertEqual((Path(tmp) / 'combined').exists(), shape == 'green')

    def test_durable_complete_find_uses_no_actions_artifact_api(self):
        import release_set
        fixture_spec = importlib.util.spec_from_file_location('durable_fixtures', Path(__file__).with_name('test-release-set.py'))
        fixtures = importlib.util.module_from_spec(fixture_spec); fixture_spec.loader.exec_module(fixtures)
        value, _ = fixtures.fixture()
        identity = {'reference': release_set.RECORD_REPOSITORY+'@sha256:'+'d'*64, 'digest':'sha256:'+'d'*64}
        for expired in (False, True):
            api=API();api.artifacts[0]['expired']=expired
            with tempfile.TemporaryDirectory() as tmp, patch.object(release_set,'verify',return_value=(identity,value)) as check:
                observed=verify.find_complete(api,SOURCE,tmp)
                self.assertEqual(observed,value)
                self.assertEqual(json.loads((Path(tmp)/'identity.json').read_text()),identity)
                self.assertTrue((Path(tmp)/'candidate.json').is_file())
                check.assert_called_once()
                self.assertEqual(check.call_args.args[0],release_set.RECORD_REPOSITORY+':edge-'+SOURCE)

    def test_missing_or_unsigned_durable_set_red(self):
        with tempfile.TemporaryDirectory() as tmp, patch('release_set.verify',side_effect=gate.PolicyError('unsigned/missing')):
            with self.assertRaises(gate.PolicyError):verify.find_complete(API(),SOURCE,tmp)
            self.assertFalse((Path(tmp)/'release-set.json').exists())


class WorkflowTests(unittest.TestCase):
    def setUp(self): self.text = (gate.ROOT / '.github/workflows/release.yml').read_text()

    def test_final_graph_green(self): self.assertEqual(len(workflow.check(self.text)), 7)

    def test_bad_trigger_permission_matrix_and_order_red(self):
        changes = [
            ('  workflow_dispatch:', '  workflow_run:'),
            ('permissions:\n  contents: read', 'permissions:\n  contents: write'),
            ('needs: [gate, publish, smoke]', 'needs: [gate, publish]'),
            ('      packages: read', '      packages: write'),
            ('target: ${{ fromJSON(needs.gate.outputs.targets) }}', 'target: [broauth-server]'),
            ('image: ${{ fromJSON(needs.gate.outputs.images) }}', 'image: [broauth-server]'),
            ('scripts/release_verify.py verify --indexes', 'scripts/removed.py --indexes'),
            ('scripts/release_verify.py find-complete', 'scripts/removed.py'),
            ('context: https://github.com/dodial582/broauth.git#${{ needs.gate.outputs.sha }}', 'context: .'),
            ('name: complete-edge-release-set', 'name: unverified-set'),
            ('      - name: recheck main before declaring this set complete', '      - name: removed'),
            ('  workflow_dispatch:', '  workflow_dispatch:\n  push:'),
            ('  cancel-in-progress: false', '  cancel-in-progress: true'),
        ]
        # The name-only edit is intentionally benign; use a command removal to
        # demonstrate that the gate after promotion is structurally required.
        changes.pop(10)
        for old, new in changes:
            self.assertIn(old, self.text)
            with self.subTest(old=old), self.assertRaises(gate.PolicyError): workflow.check(self.text.replace(old, new))
        marker = '      - name: recheck main before declaring this set complete'
        start = self.text.index(marker); end = self.text.index('      - name: publish sign and reverify the dedicated OCI release-set', start)
        with self.assertRaises(gate.PolicyError): workflow.check(self.text[:start] + self.text[end:])


if __name__ == '__main__':
    unittest.main(verbosity=2)

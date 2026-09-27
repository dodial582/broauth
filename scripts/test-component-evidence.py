#!/usr/bin/env python3
"""Falsify component omissions, candidate execution binding and admin/HA semantics."""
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

import release_set as rs
import release_smoke as smoke
import release_ha as ha
from release_gate import PolicyError

spec=importlib.util.spec_from_file_location('set_fixtures',Path(__file__).with_name('test-release-set.py'))
fixtures=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixtures)


class ComponentEvidenceTests(unittest.TestCase):
    def test_each_required_class_missing_or_failed_is_red(self):
        good,_=fixtures.fixture()
        count=0
        for component in good['components']:
            for kind,rule in rs.policy(component['image'],'edge').items():
                if rule['requirement']!='REQUIRED':continue
                for shape in ('missing','failed','wrong-arch','wrong-digest','missing-invariant'):
                    value=copy.deepcopy(good);r=next(c for c in value['components'] if c['image']==component['image']);e=r['evidence'][kind]
                    if shape=='missing':del r['evidence'][kind]
                    elif shape=='failed':e['outcome']='FAIL'
                    elif shape=='wrong-arch':e['reports']['x86_64']=e['reports'].pop('amd64')
                    else:
                        report=e['reports']['amd64']['record']
                        if shape=='wrong-digest':report['runtime_digest']='sha256:'+'0'*64
                        else:report['invariants'].pop()
                        e['reports']['amd64']['sha256']=rs.hash_digest(rs.canonical(report))
                    with self.subTest(component=component['image'],kind=kind,shape=shape),self.assertRaises(PolicyError):
                        rs.validate(value,fixtures.SOURCE,'edge')
                    count+=1
        self.assertEqual(count,85)
        print('85 required component/class mutation cases: RED as expected')

    def test_overlay_uses_all_six_exact_candidate_indexes_and_pinned_dependencies(self):
        value,_=fixtures.fixture();candidate=rs.candidate_from_complete(value);text=smoke.overlay(candidate)
        for record in value['components']:self.assertIn(record['repository']+'@'+record['index_digest'],text)
        self.assertEqual(text.count('image: ghcr.io/dodial582/'),10)
        self.assertIn('profiles: ["release-smoke"]',text)
        self.assertNotIn(':edge',text)
        self.assertTrue(all('@sha256:' in ref for ref in smoke.DEPENDENCIES.values()))

    def test_admin_repeat_creates_one_distinct_operator_without_overwrite(self):
        def files(uid):return {f'/secrets/admin-credential-{uid}.json':{'mode':'600','hash':'a'*64},
                              f'/secrets/admin-credential-{uid}.header':{'mode':'600','hash':'b'*64},
                              f'/secrets/admin-private-key-{uid}':{'mode':'600','hash':'c'*64}}
        first_id='00000000-0000-0000-0000-000000000001';second_id='00000000-0000-0000-0000-000000000002'
        first=files(first_id);second={**first,**files(second_id)}
        self.assertEqual(smoke.one_operator({},first),first_id)
        self.assertEqual(smoke.one_operator(first,second),second_id)
        for shape in ('none','overwrite','extra','missing-key','two-operators'):
            bad=copy.deepcopy(second)
            if shape=='none':bad=first
            elif shape=='overwrite':bad[next(iter(first))]['hash']='d'*64
            elif shape=='extra':bad['/secrets/admin-surprise']={'hash':'e'*64}
            elif shape=='missing-key':del bad[f'/secrets/admin-private-key-{second_id}']
            else:bad.update(files('00000000-0000-0000-0000-000000000003'))
            with self.subTest(shape=shape),self.assertRaises(PolicyError):smoke.one_operator(first,bad)

    def test_wrong_runtime_configuration_or_architecture_red(self):
        value,oci=fixtures.fixture();record=value['components'][0];reference=record['repository']+'@'+record['index_digest']
        runtime=json.loads(oci.manifest(record['platforms']['amd64']['runtime_digest']));expected=runtime['config']['digest']
        smoke.check_image(reference,record,'amd64',run=lambda _:expected+' amd64',registry_factory=lambda _:oci)
        for bad in (expected+' arm64','sha256:'+'0'*64+' amd64',''):
            with self.subTest(bad=bad),self.assertRaises(PolicyError):smoke.check_image(reference,record,'amd64',run=lambda _:bad,registry_factory=lambda _:oci)

    def test_developer_runtime_is_never_accepted(self):
        with patch.dict(os.environ,{},clear=True),self.assertRaises(PolicyError):smoke.runtime_allowed('amd64')

    def test_missing_architecture_or_component_in_combination_red(self):
        value,_=fixtures.fixture()
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            records={c['image']:{k:{'amd64':v['reports']['amd64']} for k,v in c['evidence'].items() if v['requirement']=='REQUIRED'} for c in value['components']}
            (directory/'evidence-amd64.json').write_bytes(rs.canonical(records))
            with self.assertRaises(PolicyError):smoke.combine(directory)
            second={c['image']:{k:{'arm64':v['reports']['arm64']} for k,v in c['evidence'].items() if v['requirement']=='REQUIRED'} for c in value['components']}
            (directory/'evidence-arm64.json').write_bytes(rs.canonical(second));self.assertEqual(len(smoke.combine(directory)),6)
            second.pop('broauth-admin-disable-user');(directory/'evidence-arm64.json').write_bytes(rs.canonical(second))
            with self.assertRaises(PolicyError):smoke.combine(directory)

    def test_ha_qualification_rejects_false_or_incomplete_operational_claim(self):
        value,_=fixtures.fixture('version');patroni=next(c for c in value['components'] if c['image']=='broauth-patroni')
        good=patroni['evidence']['HA_OR_FAILURE_QUALIFICATION']['reports']['amd64']['record']['details'];ha.qualification(good)
        for key,bad in [('healthy_replicas_before',1),('acked_before_kill',0),('acked_after_kill',0),('lost',1),
                        ('recovered_after_s',None),('login_after',False),('rejoined_as_replica',False),
                        ('auth_success_before',0),('auth_success_after',0),('new_primary','pg1'),('native_exit',1)]:
            modified={**good,key:bad}
            with self.subTest(key=key),self.assertRaises(PolicyError):ha.qualification(modified)
        self.assertEqual(rs.policy('broauth-patroni','edge')['HA_OR_FAILURE_QUALIFICATION']['requirement'],'NOT_REQUIRED_WITH_REASON')
        self.assertEqual(rs.policy('broauth-patroni','version')['HA_OR_FAILURE_QUALIFICATION']['requirement'],'REQUIRED')

    def test_ha_runner_uses_bash_preserves_native_failure_and_cleans_own_project(self):
        edge,_=fixtures.fixture();version,_=fixtures.fixture('version')
        patroni=next(c for c in version['components'] if c['image']=='broauth-patroni')
        summary=patroni['evidence']['HA_OR_FAILURE_QUALIFICATION']['reports']['amd64']['record']['details']
        env={'GITHUB_RUN_ID':'789','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':fixtures.SOURCE}
        for native_exit in (0,47):
            operations=[]
            with self.subTest(native_exit=native_exit),tempfile.TemporaryDirectory() as tmp:
                directory=Path(tmp);source=directory/'edge.json';source.write_bytes(rs.canonical(edge));output=directory/'ha.json'
                def launch(args,env,check):
                    self.assertEqual(args,['bash',str(rs.ROOT/'scripts/pg-ha-failover-drill.sh'),'ha'])
                    Path(env['BROAUTH_DRILL_RESULT']).write_bytes(rs.canonical(summary))
                    return subprocess.CompletedProcess(args,native_exit)
                def command(args):
                    operations.append(args)
                    return 'synthetic-container' if '--all' in args else ''
                with patch.dict(os.environ,env),patch.object(sys,'argv',['release_ha.py','--release-set',str(source),'--arch','amd64','--output',str(output)]),\
                     patch('release_ha.runtime_allowed'),patch('release_ha.command',side_effect=command),\
                     patch('release_ha.subprocess.run',side_effect=launch),patch('release_ha.check_image'),patch('release_ha.inspect_container'):
                    self.assertEqual(ha.main(),0 if native_exit==0 else 1)
                self.assertEqual(output.exists(),native_exit==0)
                cleanup=operations[-1]
                self.assertEqual(cleanup[-3:],['down','--volumes','--remove-orphans'])
                self.assertIn('broauth-release-ha-789-1-amd64',cleanup)


if __name__=='__main__':unittest.main(verbosity=2)

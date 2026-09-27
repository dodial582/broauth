#!/usr/bin/env python3
"""Native, isolated, digest-only six-component smoke; never uses a developer stack."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

from release_gate import ROOT, PolicyError, require
from release_verify import canonical, command, compose_override, mutations_allowed, validate_set, Registry, checked_json, verify_records
from release_set import ARCHES, policy, report

DEPENDENCIES = json.loads((ROOT/'release/smoke-dependencies.json').read_text())


def native_arch():
    return {'x86_64':'amd64','aarch64':'arm64'}.get(platform.machine())


def runtime_allowed(arch):
    mutations_allowed()
    require(os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted', 'runtime smoke requires an ephemeral GitHub-hosted runner')
    require(arch in ARCHES and native_arch() == arch, 'native runner architecture mismatch')
    require(not (ROOT/'.env').exists(), 'runtime smoke refuses an already initialized checkout')


def overlay(value):
    text = compose_override(value)
    patroni = next(r for r in value['components'] if r['image']=='broauth-patroni')
    disable = next(r for r in value['components'] if r['image']=='broauth-admin-disable-user')
    for name in ('pg1','pg2','pg3'):
        text += f'  {name}:\n    image: ghcr.io/dodial582/broauth-patroni@{patroni["index_digest"]}\n    pull_policy: always\n'
    for name in ('etcd1','etcd2','etcd3'):
        text += f'  {name}:\n    image: {DEPENDENCIES["etcd"]}\n'
    text += f'  postgres:\n    image: {DEPENDENCIES["router"]}\n'
    text += f'''  admin-disable-user:
    profiles: ["release-smoke"]
    image: ghcr.io/dodial582/broauth-admin-disable-user@{disable['index_digest']}
    pull_policy: always
    restart: "no"
    environment:
      SECRETS_DIR: /secrets
      SERVER_BASE_URL: http://broauth-server:8080
      ISSUER_URL: http://localhost:8080
    volumes:
      - coordinator-secrets:/secrets
'''
    return text


def check_image(reference, record, arch, run=command, registry_factory=Registry):
    runtime = record['platforms'][arch]['runtime_digest']
    registry = registry_factory(record['image'])
    manifest = checked_json(registry.manifest(runtime), runtime)
    actual = run(['docker','image','inspect',reference,'--format','{{.Id}} {{.Architecture}}']).strip().split()
    require(actual == [manifest['config']['digest'], arch], 'Docker did not execute the verified native runtime configuration')


def snapshot(dc):
    # Hashes remain process-local; secret bytes and hashes are not written into durable evidence.
    text = command(dc+['exec','-T','broauth-server','sh','-c',
                       'find /secrets -maxdepth 1 -type f -name "admin-*" -exec stat -c "%a %n" {} \\; -exec sha256sum {} \\;'])
    files = {}
    for line in text.splitlines():
        fields = line.split()
        require(len(fields)==2, 'unexpected admin file observation')
        a,name = fields; files.setdefault(name,{})['mode' if len(a)==3 and a.isdigit() else 'hash']=a
    require(all(f.get('mode')=='600' and re.fullmatch(r'[0-9a-f]{64}',f.get('hash','')) for f in files.values()), 'admin files are not owner-only/complete')
    return files


def one_operator(before, after):
    require(all(after.get(name)==value for name,value in before.items()), 'admin setup overwrote an existing operator file')
    new = set(after)-set(before)
    ids = {m.group(1) for name in new if (m:=re.fullmatch(r'/secrets/admin-credential-([0-9a-f-]{36})\.json',name))}
    require(len(ids)==1, 'admin setup must create exactly one new credential per invocation')
    admin_id = ids.pop()
    require(new == {f'/secrets/admin-credential-{admin_id}.json',f'/secrets/admin-credential-{admin_id}.header',f'/secrets/admin-private-key-{admin_id}'}, 'incomplete/unexpected admin state')
    return admin_id


def inspect_container(name, reference):
    actual = command(['docker','inspect','--format','{{.Config.Image}} {{.State.Status}} {{.State.ExitCode}}',name]).strip().split()
    require(len(actual)==3 and actual[0]==reference, 'candidate container used wrong image')
    return actual[1:]


def run_smoke(value, arch, directory):
    runtime_allowed(arch)
    validate_set(value, value['source'], 'verified-candidate')
    require(verify_records(value['components'],value['source'],value['workflow_sha']) == value['components'], 'candidate integrity metadata changed')
    project=f'broauth-release-{int(os.environ["GITHUB_RUN_ID"])}-{int(os.environ["GITHUB_RUN_ATTEMPT"])}-{arch}'
    require(not command(['docker','ps','-a','--filter','label=com.docker.compose.project='+project,'--quiet']).strip(), 'release smoke project already exists')
    override=directory/'compose.yml';override.write_text(overlay(value))
    dc=['docker','compose','--project-name',project,'-f',str(ROOT/'docker-compose.yml'),'-f',str(ROOT/'docker-compose.pg-ha.yml'),'-f',str(override)]
    started=False
    try:
        command([str(ROOT/'scripts/init-secrets.sh')])
        started=True
        command(dc+['up','-d','--wait','--no-build'])
        for record in value['components']:
            reference=f'ghcr.io/dodial582/{record["image"]}@{record["index_digest"]}'
            command(['docker','pull',reference])
            check_image(reference,record,arch)
        by_name={r['image']:r for r in value['components']}
        mapped={'broauth-server':['broauth-server'],'broauth-signer':['signer1','signer2','signer3'],
                'broauth-dkg-setup':['dkg-setup'],'broauth-patroni':['pg1','pg2','pg3']}
        for image, services in mapped.items():
            reference=f'ghcr.io/dodial582/{image}@{by_name[image]["index_digest"]}'
            for service in services:
                container=command(dc+['ps','--all','--quiet',service]).strip()
                require(container and '\n' not in container, 'missing/duplicate candidate container')
                status,exit_code=inspect_container(container,reference)
                require((status=='exited' and exit_code=='0') if image=='broauth-dkg-setup' else status=='running', 'candidate startup/job failed')
        # Real operational Patroni evidence, not a binary version invocation.
        roles={}
        for service in ('pg1','pg2','pg3'):
            node=json.loads(command(dc+['exec','-T',service,'python3','-c',
                      "import json,urllib.request; print(json.dumps(json.load(urllib.request.urlopen('http://127.0.0.1:8008/patroni', timeout=3))))"]))
            require(node.get('state')=='running','Patroni database not running')
            roles[service]=node.get('role')
        primaries=[s for s,role in roles.items() if role in {'master','primary'}]
        require(len(primaries)==1 and sum(role=='replica' for role in roles.values())==2,'one leader and two healthy replicas required')
        sql_node=primaries[0]
        require(command(dc+['exec','-T',sql_node,'psql','-U','postgres','-d','broauth','-tAc','SELECT 1']).strip()=='1','application SQL connection failed')
        first=snapshot(dc);require(not first,'fresh smoke has prior admin credentials')
        admin_names=[]
        for n in (1,2):
            name=project+'-admin'+str(n);admin_names.append(name)
            command(dc+['--profile','admin','run','--name',name,'--no-deps','admin-setup'])
            reference=f'ghcr.io/dodial582/broauth-admin-setup@{by_name["broauth-admin-setup"]["index_digest"]}'
            require(inspect_container(name,reference)==['exited','0'],'admin setup job failed')
            after=snapshot(dc);admin_id=one_operator(first,after);first=after
            if n==1:first_id=admin_id
            else:require(admin_id!=first_id,'repeat did not create a distinct operator')
        result=directory/'behavior.json'
        env=dict(os.environ,BROAUTH_SMOKE_COMPOSE_ARGS=json.dumps(dc[1:]),BROAUTH_SMOKE_ADMIN_ID=first_id,
                 BROAUTH_SMOKE_DISABLE_CONTAINER=project+'-disable',BROAUTH_SMOKE_SQL_NODE=sql_node)
        native=subprocess.run(['node',str(ROOT/'scripts/release-behavior.mjs'),str(result)],env=env,check=False)
        require(native.returncode==0,'candidate behavior failed with native exit '+str(native.returncode))
        behavior=json.loads(result.read_text());require(behavior['native_exit']==0,'missing behavior success')
        disable_ref=f'ghcr.io/dodial582/broauth-admin-disable-user@{by_name["broauth-admin-disable-user"]["index_digest"]}'
        require(inspect_container(project+'-disable',disable_ref)==['exited','0'],'disable command did not execute candidate image')
        require(set(behavior['server'])==set(policy('broauth-server','edge')['BEHAVIORAL_SMOKE']['invariants']), 'server behavioral run incomplete')
        require(set(behavior['disable'])==set(policy('broauth-admin-disable-user','edge')['BEHAVIORAL_SMOKE']['invariants']), 'disable behavior incomplete')
        require(behavior['signer']==['threshold_signed_token_verified'] and behavior['dkg']==['fresh_dkg_consumed']
                and behavior['adminSetup']==['credential_accepted_by_admin_api'],'missing signer/DKG/admin behavior result')
        evidence={}
        for record in value['components']:
            name=record['image'];evidence[name]={}
            for kind, rule in policy(name,'edge').items():
                if rule['requirement']=='REQUIRED':
                    details={'test':'scripts/release_smoke.py run','workflow_sha':os.environ['GITHUB_SHA']}
                    if name=='broauth-admin-setup':details.update(invocations=2,operators_created=2,prior_files_preserved=True)
                    evidence[name][kind]={arch:report(name,record,arch,kind,rule['invariants'],details)}
        return evidence
    finally:
        if started:
            # Only this newly proved empty project on an ephemeral hosted runner.
            command(dc+['down','--volumes','--remove-orphans'])


def combine(directory, ha=False):
    prefix='ha-' if ha else 'evidence-'
    files={p.name:p for p in directory.glob(prefix+'*.json')}
    require(set(files)=={prefix+'amd64.json',prefix+'arm64.json'},'both native evidence files required')
    result={}
    for arch in ARCHES:
        value=json.loads(files[prefix+arch+'.json'].read_text())
        expected={'broauth-patroni'} if ha else set(json.loads((ROOT/'release/evidence-policy.json').read_text())['components'])
        require(set(value)==expected, 'missing component evidence')
        for name, classes in value.items():
            result.setdefault(name,{})
            for kind, reports in classes.items():
                require(set(reports)=={arch},'wrong/duplicate native report architecture')
                result[name].setdefault(kind,{}).update(reports)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='operation',required=True)
    run=s.add_parser('run');run.add_argument('--candidate',type=Path,required=True);run.add_argument('--arch',choices=ARCHES,required=True);run.add_argument('--output',type=Path,required=True)
    merge=s.add_parser('combine');merge.add_argument('--directory',type=Path,required=True);merge.add_argument('--output',type=Path,required=True);merge.add_argument('--ha',action='store_true')
    args=p.parse_args()
    try:
        if args.operation=='run':
            with tempfile.TemporaryDirectory(prefix='broauth-release-smoke-') as tmp:
                value=run_smoke(json.loads(args.candidate.read_text()),args.arch,Path(tmp))
        else:value=combine(args.directory,args.ha)
        args.output.write_bytes(canonical(value));print('component evidence recorded without secrets/tokens')
        return 0
    except (PolicyError,OSError,ValueError,KeyError,TypeError) as exc:
        print('component smoke refused: '+str(exc),file=sys.stderr);return 1


if __name__=='__main__':sys.exit(main())

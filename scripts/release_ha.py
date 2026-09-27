#!/usr/bin/env python3
"""Dedicated exact-digest version qualification, outside lightweight release smoke."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from release_gate import ROOT, PolicyError, require
from release_verify import canonical, command
from release_set import ARCHES, policy, report, validate, validate_ha_details
from release_smoke import runtime_allowed, overlay, check_image, inspect_container


def qualification(result):
    validate_ha_details(result)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--release-set',type=Path,required=True)
    p.add_argument('--arch',choices=ARCHES,required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args()
    try:
        runtime_allowed(args.arch)
        value=json.loads(args.release_set.read_text());validate(value,value['source']['sha'],'edge')
        project=f'broauth-release-ha-{int(os.environ["GITHUB_RUN_ID"])}-{int(os.environ["GITHUB_RUN_ATTEMPT"])}-{args.arch}'
        require(not command(['docker','ps','-a','--filter','label=com.docker.compose.project='+project,'--quiet']).strip(),'HA project already exists')
        with tempfile.TemporaryDirectory(prefix='broauth-release-ha-') as tmp:
            directory=Path(tmp);override=directory/'compose.yml';override.write_text(overlay(value));result=directory/'result.json'
            dc=['docker','compose','--project-name',project,'-f',str(ROOT/'docker-compose.yml'),'-f',str(ROOT/'docker-compose.pg-ha.yml'),'-f',str(override)]
            command([str(ROOT/'scripts/init-secrets.sh')])
            env=dict(os.environ,BROAUTH_RELEASE_OVERRIDE=str(override),BROAUTH_DRILL_PROJECT=project,BROAUTH_DRILL_RESULT=str(result))
            try:
                native=subprocess.run(['bash',str(ROOT/'scripts/pg-ha-failover-drill.sh'),'ha'],env=env,check=False)
                require(native.returncode==0,'HA drill failed with native exit '+str(native.returncode))
                observed=json.loads(result.read_text());qualification(observed)
                mapped={'broauth-server':['broauth-server'],'broauth-signer':['signer1','signer2','signer3'],
                        'broauth-dkg-setup':['dkg-setup'],'broauth-patroni':['pg1','pg2','pg3']}
                for candidate in value['components']:
                    if candidate['image'] not in mapped:continue
                    reference=candidate['repository']+'@'+candidate['index_digest']
                    check_image(reference,candidate,args.arch)
                    for service in mapped[candidate['image']]:
                        container=command(dc+['ps','--all','--quiet',service]).strip()
                        require(container and '\n' not in container,'HA candidate container missing/duplicate')
                        inspect_container(container,reference)
                observed.update(test='scripts/pg-ha-failover-drill.sh ha',workflow_sha=os.environ['GITHUB_SHA'])
                record=next(r for r in value['components'] if r['image']=='broauth-patroni')
                evidence={'broauth-patroni':{'HA_OR_FAILURE_QUALIFICATION':{args.arch:report('broauth-patroni',record,args.arch,
                          'HA_OR_FAILURE_QUALIFICATION',policy('broauth-patroni','version')['HA_OR_FAILURE_QUALIFICATION']['invariants'],observed)}}}
            finally:
                command(dc+['down','--volumes','--remove-orphans'])
        args.output.write_bytes(canonical(evidence));print('dedicated HA evidence: PASS');return 0
    except (PolicyError,OSError,ValueError,KeyError,TypeError) as exc:
        print('HA qualification refused: '+str(exc),file=sys.stderr);return 1


if __name__=='__main__':sys.exit(main())

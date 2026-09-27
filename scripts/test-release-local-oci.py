#!/usr/bin/env python3
"""Real disposable local Distribution/Cosign proof; no GHCR or OIDC mutation.

Local test keys exercise actual OCI-digest signing. They do not prove a GitHub
Fulcio identity. Production has no test-key option; keyless constraints are
independently checked by deterministic fixtures and require later authorized
remote proof.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.parse import urljoin
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import uuid

import release_set as rs

spec=importlib.util.spec_from_file_location('local_set_fixtures',Path(__file__).with_name('test-release-set.py'))
fixtures=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixtures)
TOOLS=json.loads((rs.ROOT/'release/test-tools.json').read_text())


def run(args, env=None, allowed=(0,)):
    p=subprocess.run(args,env=env,capture_output=True,text=True)
    print('local tool:',Path(args[0]).name,args[1],'native exit:',p.returncode)
    if p.returncode not in allowed:
        print(p.stdout);print(p.stderr);raise AssertionError('required local OCI tool failed')
    return p.stdout,p.returncode


class LocalRegistry(rs.ArtifactRegistry):
    """Test-only transport adapter. Reuses production blob/manifest push code."""
    def __init__(self, base):
        assert base.startswith('http://127.0.0.1:')
        self.base=base;self.path='/v2/task020/release-set';self.image='release-set'

    def request(self, method, path, raw=b'', media=None):
        url=urljoin(self.base,path)
        assert url.startswith(self.base+'/v2/task020/release-set/')
        with urlopen(Request(url,data=raw,method=method,headers={'Content-Type':media or 'application/octet-stream'}),timeout=30) as response:
            return dict(response.headers),response.read(rs.LIMIT+1)

    def read(self, kind, ref, missing_ok=False):
        try:
            with urlopen(Request(self.base+self.path+'/'+kind+'/'+ref,headers={'Accept':rs.OCI_MEDIA}),timeout=30) as response:
                raw=response.read(rs.LIMIT+1);assert len(raw)<=rs.LIMIT;return raw
        except HTTPError as error:
            if error.code==404 and missing_ok:return None
            raise


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--cosign',default='cosign');args=parser.parse_args()
    name='broauth-task020-registry-'+uuid.uuid4().hex
    started=False
    try:
        version,_=run([args.cosign,'version','--json']);assert json.loads(version)['gitVersion']==TOOLS['cosign_version']
        run(['docker','pull',TOOLS['registry']])
        # The sole disposable resource is new, labeled, loopback-only, with no host bind or named volume.
        run(['docker','run','--detach','--name',name,'--label','broauth.audit.task=020-local-oci',
             '--publish','127.0.0.1::5000',TOOLS['registry']]);started=True
        binding,_=run(['docker','port',name,'5000/tcp']);base='http://'+binding.strip()
        for _ in range(100):
            try:
                with urlopen(base+'/v2/',timeout=1) as response:assert response.status==200
                break
            except (OSError,HTTPError):time.sleep(.1)
        else:raise AssertionError('local registry unavailable')
        registry=LocalRegistry(base)
        value,oci=fixtures.fixture();payload=rs.canonical(value);manifest=rs.envelope(payload);digest=rs.hash_digest(manifest)
        registry.put_blob(b'{}');registry.put_blob(payload);registry.put_manifest(digest,manifest)
        observed,raw=rs.pull(registry,digest);assert observed==value and raw==payload
        registry.put_manifest(rs.locator(fixtures.SOURCE,'edge'),manifest)
        assert registry.tag_digest(rs.locator(fixtures.SOURCE,'edge'))==digest
        subject=base.removeprefix('http://')+'/task020/release-set@'+digest
        with tempfile.TemporaryDirectory(prefix='broauth-local-oci-') as tmp:
            directory=Path(tmp);env=dict(os.environ,COSIGN_PASSWORD='')
            run([args.cosign,'generate-key-pair','--output-key-prefix',str(directory/'local')],env)
            pub=str(directory/'local.pub');key=str(directory/'local.key')
            # Native failure proves unsigned object existence is not verification success.
            _,code=run([args.cosign,'verify','--key',pub,'--insecure-ignore-tlog=true','--allow-insecure-registry',subject],env,allowed=(10,))
            assert code==10
            run([args.cosign,'sign','--yes','--key',key,'--tlog-upload=false','--allow-insecure-registry',subject],env)
            run([args.cosign,'verify','--key',pub,'--insecure-ignore-tlog=true','--allow-insecure-registry',subject],env)
            # Run the full real content/policy verifier; only certificate transport
            # and GitHub API are isolated fixtures. Component hashes remain real.
            def adapter(command):
                if command[-1].startswith(rs.RECORD_REPOSITORY+'@'):
                    out,_=run([args.cosign,'verify','--key',pub,'--insecure-ignore-tlog=true','--allow-insecure-registry',subject],env)
                    return out
                assert command[-1].startswith('ghcr.io/dodial582/broauth-')
                return ''  # Individual component keyless signatures are deterministic fixtures here.
            identity,result=rs.verify(rs.RECORD_REPOSITORY+'@'+digest,fixtures.SOURCE,'edge',api=fixtures.API(value),registry=registry,
                                      run=adapter,image_registry_factory=lambda _:oci)
            assert result==value and identity['digest']==digest
            # A different payload/envelope remains unsigned and cannot inherit the signature.
            tampered=payload+b' ';bad_manifest=rs.envelope(tampered);bad_digest=rs.hash_digest(bad_manifest)
            registry.put_blob(tampered);registry.put_manifest(bad_digest,bad_manifest)
            bad_subject=base.removeprefix('http://')+'/task020/release-set@'+bad_digest
            _,code=run([args.cosign,'verify','--key',pub,'--insecure-ignore-tlog=true','--allow-insecure-registry',bad_subject],env,allowed=(10,))
            assert code==10
            try:rs.pull(registry,bad_digest)
            except rs.PolicyError:pass
            else:raise AssertionError('tampered/noncanonical payload accepted')
        print(json.dumps({'local_registry_push_readback':'PASS','oci_digest':digest,'unsigned_native_exit':10,
                          'signed_registry_verification_native_exit':0,'changed_payload_native_exit':10,'full_fixture_schema_content_policy':'PASS',
                          'github_oidc_certificate_live_proof':'NOT_PERFORMED','ghcr_mutations':0,'resource':name},sort_keys=True))
        return 0
    finally:
        if started:
            label,_=run(['docker','inspect','--format','{{index .Config.Labels "broauth.audit.task"}}',name]);assert label.strip()=='020-local-oci'
            run(['docker','rm','--force','--volumes',name])


if __name__=='__main__':raise SystemExit(main())

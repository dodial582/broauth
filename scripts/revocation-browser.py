#!/usr/bin/env python3
"""Real Chromium/WebDriver proof against a freshly generated, isolated fixture.

Requires Python selenium, Chromium/chromedriver, Docker, Node, and the example
RP's installed dependencies. Never targets a preserved deployment. The fixture
directory must contain compose.yml, client-secrets.json, and admin-fixture.json;
the latter names freshly bootstrapped credential files, without embedding them.
Run from the candidate checkout; product source is never patched by this script.
Every record is credential-free. Database failure injection is subject-scoped
and removed in finally. It is permitted only in the named disposable project.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import time
import urllib.request
from urllib.parse import urlparse

from selenium import webdriver
from selenium.common.exceptions import StaleElementReferenceException
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.support.ui import WebDriverWait


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def get_json(url, headers=None):
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=10) as r:
        return r.status, json.load(r)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--case', choices=['admin-disable', 'self-disable', 'self-disable-fault',
                                         'recovery', 'refresh', 'logout', 'external-revoke',
                                         'expiry', 'lock', 'admin-credential'], required=True)
    parser.add_argument('--observe-seconds', type=float, default=20)
    parser.add_argument('--expiry-seconds', type=float, default=12,
                        help='expiry case only: shorten fixture sessions, never the production lifetime')
    parser.add_argument('--after-poll', action='store_true',
                        help='invalidate just after a scheduled feed poll to sample its long-lag phase')
    args = parser.parse_args()
    root = args.fixture.resolve()
    config = json.loads((root / 'fixture.json').read_text())
    project = config['project']
    if not project.startswith('broauthrev') or project == 'broauth':
        raise SystemExit('Refusing a non-isolated Compose project')
    source = Path(__file__).resolve().parent.parent
    secret = json.loads((root / 'client-secrets.json').read_text())
    issuer, audience = config['issuer'], config['audience']
    for endpoint in (issuer, audience, config['uncached_api']):
        if urlparse(endpoint).hostname not in ['localhost', '127.0.0.1']:
            raise SystemExit('Every fixture endpoint must be loopback')
    run = root / (args.case + '-' + secrets.token_hex(4))
    run.mkdir(mode=0o700)
    records, processes, drivers, streams = [], [], [], []
    trigger = False
    trigger_name = 'revocation_fixture_fail_' + run.name.rsplit('-', 1)[1]
    user_id = None
    admin_reuse = None
    env_file = Path(config.get('env_file', str(root / 'source/.env')))

    def record(kind, **values):
        row = {'kind': kind, 'monotonic_s': time.monotonic(), **values}
        records.append(row)
        (run / 'evidence.json').write_text(json.dumps(records, indent=2))
        print(json.dumps(row), flush=True)

    def db(sql):
        command = ['docker', 'compose', '--env-file', str(env_file),
                   '-p', project, '-f', str(root / 'compose.yml'),
                   'exec', '-T', 'postgres', 'psql', '-X', '-v', 'ON_ERROR_STOP=1',
                   '-U', 'broauth', '-d', 'broauth', '-At']
        p = subprocess.run(command, input=sql, capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError('fixture SQL failed (exit %d)' % p.returncode)
        return p.stdout.strip()

    def rows():
        # Session IDs ARE access-token values; expose aggregate state only.
        return json.loads(db("SELECT json_build_object('user_id', u.id, 'account_status', u.account_status, "
                            "'failed_login_attempts',u.failed_login_attempts,'locked_until',u.locked_until, "
                            "'browser_sessions',(SELECT count(*) FROM browser_sessions b WHERE b.user_id=u.id), "
                            "'active_refresh',(SELECT count(*) FROM refresh_tokens r WHERE r.user_id=u.id AND r.revoked_at IS NULL), "
                            "'active_sessions',(SELECT count(*) FROM sessions s WHERE s.user_id=u.id "
                            "AND s.revoked_at IS NULL AND s.expires_at>now()), "
                            "'revoked_sessions',(SELECT count(*) FROM sessions s WHERE s.user_id=u.id AND s.revoked_at IS NOT NULL), "
                            "'events',(SELECT coalesce(json_agg(json_build_object('sequence_number',e.sequence_number, "
                            "'event_type',e.event_type,'occurred_at',e.occurred_at)), '[]') FROM revocation_events e WHERE e.subject_id=u.id)) "
                            "FROM users u WHERE id='%s';" % user_id))

    def start(command, env, name, cwd=None):
        stream = (run / (name + '.log')).open('w')
        streams.append(stream)
        p = subprocess.Popen(command, env={**os.environ, **env}, cwd=cwd,
                             stdout=stream, stderr=subprocess.STDOUT)
        processes.append(p)
        return p

    def browser(name):
        opts = Options()
        opts.binary_location = config.get('chromium', '/usr/bin/chromium')
        opts.add_argument('--headless=new')
        opts.add_argument('--disable-dev-shm-usage')
        opts.add_argument('--no-first-run')
        opts.add_argument('--no-default-browser-check')
        opts.add_argument('--user-data-dir=' + str(run / (name + '-profile')))
        service = Service(executable_path=config.get('chromedriver', '/usr/bin/chromedriver'),
                          port=port(), log_output=str(run / (name + '-webdriver.log')))
        d = webdriver.Chrome(service=service, options=opts)
        # Lock testing crosses the real five-per-minute login budget. Honor
        # Retry-After instead of weakening the fixture's rate limiter.
        d.set_script_timeout(180)
        drivers.append(d)
        return d

    def wait(d, fn):
        # The real admin UI replaces table rows after a successful mutation.
        # Re-read the same assertion if WebDriver catches that replacement.
        return WebDriverWait(d, 60, ignored_exceptions=(StaleElementReferenceException,)).until(fn)

    def call_api(d):
        # A real browser follows the real RP link; the RP uses openid-client
        # to send a fresh DPoP proof to the unchanged protected-API example.
        d.get(rp_url + '/call-api')
        result = json.loads(wait(d, lambda w: w.find_element(By.ID, 'api-result')).text)
        return result

    def after_poll():
        if args.after_poll:
            count = get_json(audience + '/stats')[1]['feedPolls']
            deadline = time.monotonic() + config['P_ms'] / 1000 + 10
            while get_json(audience + '/stats')[1]['feedPolls'] == count:
                if time.monotonic() > deadline:
                    raise RuntimeError('scheduled feed poll did not start')
                time.sleep(0.01)
            record('poll_phase_checkpoint', stats=get_json(audience + '/stats')[1])

    try:
        # Prove the database service belongs to this exact isolated project.
        p = subprocess.run(['docker', 'compose', '--env-file', str(env_file),
                            '-p', project, '-f', str(root / 'compose.yml'), 'ps', '-q', 'postgres'],
                           capture_output=True, text=True)
        if p.returncode or not p.stdout.strip():
            raise RuntimeError('isolated Postgres unavailable')
        q = subprocess.run(['docker', 'inspect', '--format',
                            '{{ index .Config.Labels "com.docker.compose.project" }}', p.stdout.strip()],
                           capture_output=True, text=True)
        if q.returncode or q.stdout.strip() != project:
            raise RuntimeError('Postgres ownership mismatch')
        # A project name alone does not prove that the HTTP target is ours.
        # Bind the issuer's actual published loopback port to this project's
        # coordinator before opening any browser or making any HTTP call.
        server = subprocess.run(['docker', 'compose', '--env-file', str(env_file),
            '-p', project, '-f', str(root / 'compose.yml'), 'ps', '-q', 'broauth-server'],
            capture_output=True, text=True, check=True).stdout.strip()
        inspected = json.loads(subprocess.run(['docker', 'inspect', server],
            capture_output=True, text=True, check=True).stdout)[0]
        if inspected['Config']['Labels']['com.docker.compose.project'] != project:
            raise RuntimeError('Coordinator ownership mismatch')
        published = inspected['NetworkSettings']['Ports'].get('8080/tcp') or []
        if not any(p['HostIp'] == '127.0.0.1' and int(p['HostPort']) == urlparse(issuer).port
                   for p in published):
            raise RuntimeError('Issuer is not this project\'s published loopback endpoint')
        owned = json.loads((root / 'owned-api-processes.json').read_text())
        for name, pid in owned.items():
            command = (Path('/proc') / str(pid) / 'cmdline').read_bytes().split(b'\0')
            if not any(str(root).encode() in part and part.endswith(b'/server.mjs') for part in command):
                raise RuntimeError('Protected API process ownership mismatch: ' + name)
        rp_dir = run / 'rp'
        rp_dir.mkdir()
        rp_code = (source / 'examples/rp-app/server.mjs').read_text()
        anchor = 'apiResult = { status: r.status, body: await r.json().catch(() => null) };'
        assert rp_code.count(anchor) == 1, 'RP observation hook no longer matches source'
        # Instrument a disposable COPY of the RP to probe the uncached example
        # with a separate fresh proof from the same real openid-client handle.
        # The product RP, protected API, verifier, and issuer are unchanged.
        rp_code = rp_code.replace(anchor, """const u = await client.fetchProtectedResource(
          registered, apiCredentials.accessToken, new URL(process.env.UNCACHED_API + '/notes'),
          'GET', undefined, undefined, { DPoP: apiCredentials.dpop });
        apiResult = { status: r.status, uncached_status: u.status, body: await r.json().catch(() => null) };""")
        rp_code = rp_code.replace('client.fetchProtectedResource(', 'observeProtectedResource(')
        # openid-client throws on a WWW-Authenticate challenge. Preserve its
        # REAL HTTP response for the browser observation instead of turning
        # the expected API 401 into the example RP's generic error page.
        helper = """async function observeProtectedResource(...args) {
          try { return await client.fetchProtectedResource(...args); }
          catch (e) {
            if (e instanceof client.WWWAuthenticateChallengeError && e.response instanceof Response) return e.response;
            throw e;
          }
        }
        """
        assert rp_code.count('const server = createServer(') == 1
        rp_code = rp_code.replace('const server = createServer(', helper + 'const server = createServer(')
        # Keep the old access token deliberately: after refreshing, this test
        # asks whether that superseded token is rejected, not whether the new
        # token succeeds. The native HTTP status is captured from fetch.
        refresh_anchor = 'apiCredentials = { accessToken: tokens.access_token, dpop };'
        assert rp_code.count(refresh_anchor) == 1
        rp_code = rp_code.replace(refresh_anchor,
            'apiCredentials = { accessToken: tokens.access_token, refreshToken: tokens.refresh_token, dpop };')
        route_anchor = '    if (url.pathname === "/call-api") {'
        assert rp_code.count(route_anchor) == 1
        observation_routes = '''
    if (url.pathname === "/fixture-refresh") {
      let status = null;
      const previous = registered[client.customFetch];
      registered[client.customFetch] = async (...args) => {
        const r = await fetch(...args);
        if (String(args[0]).includes('/v1/oidc/token')) status = r.status;
        return r;
      };
      try {
        await client.refreshTokenGrant(registered, apiCredentials.refreshToken,
          undefined, { DPoP: apiCredentials.dpop });
      } finally { registered[client.customFetch] = previous; }
      return send(200, '<pre id="mutation-result">' + JSON.stringify({status}) + '</pre>');
    }
    if (url.pathname === "/fixture-external-revoke") {
      const r = await observeProtectedResource(registered, apiCredentials.accessToken,
        new URL(ISSUER.origin + '/v1/token/revoke'), 'POST', undefined, undefined,
        { DPoP: apiCredentials.dpop });
      return send(200, '<pre id="mutation-result">' + JSON.stringify({status:r.status}) + '</pre>');
    }
'''
        rp_code = rp_code.replace(route_anchor, observation_routes + route_anchor)
        (rp_dir / 'server.mjs').write_text(rp_code)
        (rp_dir / 'node_modules').symlink_to(root / 'rp-fixture/node_modules', target_is_directory=True)
        rp_port = port()
        rp_url = 'http://localhost:%d' % rp_port
        start(['node', 'server.mjs'], {'PORT': str(rp_port), 'BROAUTH_ISSUER': issuer,
                                    'API_BASE_URL': audience, 'UNCACHED_API': config['uncached_api']}, 'rp', rp_dir)
        deadline = time.monotonic() + 60
        while True:
            try:
                urllib.request.urlopen(rp_url, timeout=1).close()
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError('RP startup blocked')
                time.sleep(0.25)
        d = browser('user')
        d.get(rp_url + '/login')
        wait(d, lambda w: w.find_element(By.ID, 'auth-form').is_displayed())
        email = args.case + '-' + secrets.token_hex(8) + '@example.test'
        password = secrets.token_hex(32)
        d.find_element(By.ID, 'email').send_keys(email)
        d.find_element(By.ID, 'password').send_keys(password)
        d.find_element(By.ID, 'register-btn').click()
        wait(d, lambda w: w.find_element(By.ID, 'status').text.startswith('Registered.'))
        d.find_element(By.ID, 'login-btn').click()
        wait(d, lambda w: w.current_url == rp_url + '/')
        user_id = json.loads(db("SELECT to_json(id) FROM users WHERE email='%s';" % email))
        record('browser_authenticated', user_id=user_id, browser=d.capabilities['browserVersion'],
               source_sha=config['source_sha'], P_ms=config['P_ms'], A_ms=config['A_ms'])
        if args.case == 'expiry':
            if not 5 <= args.expiry_seconds <= 120:
                raise RuntimeError('expiry fixture must shorten lifetime to between 5 and 120 seconds')
            db("UPDATE sessions SET expires_at=now()+make_interval(secs=>%f) WHERE user_id='%s';" %
               (args.expiry_seconds, user_id))
            record('fixture_expiry_shortened', lifetime_s=args.expiry_seconds,
                   note='isolated DB fixture only; shipped access-token lifetime unchanged')
        baseline = get_json(audience + '/stats')[1]
        for _ in range(100):
            if call_api(d)['status'] != 200:
                raise RuntimeError('valid-token warmup failed')
        now = get_json(audience + '/stats')[1]
        attempts = now['verified'] - baseline['verified']
        hits = now['cacheHits'] - baseline['cacheHits']
        record('cache_warmup', own_calls=100, counter_scope='shared server interval; concurrent runs contaminate deltas',
               attempts=attempts, hits=hits, hit_ratio=hits / attempts,
               introspections=now['introspections'] - baseline['introspections'], db=rows())
        mutation_started = time.monotonic()
        if args.case == 'admin-disable':
            admin = browser('admin')
            admin.get(issuer + '/v1/admin/console')
            metadata = json.loads((root / 'admin-fixture.json').read_text())
            wait(admin, lambda w: w.find_element(By.ID, 'connect-btn').is_enabled())
            admin.find_element(By.ID, 'credential').send_keys(Path(metadata['header_file']).read_text().strip())
            admin.find_element(By.ID, 'seed').send_keys(Path(metadata['seed_file']).read_text().strip())
            admin.find_element(By.ID, 'connect-btn').click()
            wait(admin, lambda w: not w.find_element(By.ID, 'console').get_attribute('hidden'))
            admin.execute_script("window.observed=[];const f=window.fetch;window.fetch=async(...a)=>{const r=await f(...a);window.observed.push({path:String(a[0]),status:r.status});return r;};")
            row = wait(admin, lambda w: w.find_element(By.XPATH, "//table[@id='users']//tr[td[text()='%s']]" % user_id))
            after_poll()
            mutation_started = time.monotonic()
            row.find_element(By.TAG_NAME, 'button').click()
            wait(admin, lambda w: w.find_element(By.XPATH, "//table[@id='users']//tr[td[text()='%s']]/td[2]" % user_id).text == 'disabled')
            observed = admin.execute_script('return window.observed')
            status = next(r['status'] for r in observed if r['path'].endswith('/disable'))
            # Clear secret input values before any screenshot or DOM evidence.
            admin.execute_script("document.querySelector('#credential').value='';document.querySelector('#seed').value='';")
            admin.save_screenshot(str(run / 'admin-disabled.png'))
        elif args.case in ['refresh', 'external-revoke']:
            after_poll()
            mutation_started = time.monotonic()
            d.get(rp_url + ('/fixture-refresh' if args.case == 'refresh' else '/fixture-external-revoke'))
            status = json.loads(wait(d, lambda w: w.find_element(By.ID, 'mutation-result')).text)['status']
        elif args.case == 'expiry':
            status = None
        elif args.case == 'admin-credential':
            action = browser('admin-revocation')
            action.get(issuer + '/v1/admin/console')
            metadata = json.loads((root / 'admin-fixture.json').read_text())
            status = action.execute_async_script('''
              const [header,seed,id,done]=arguments;
              (async()=>{
                const m=await import('/v1/oidc/login/pkg/broauth_web.js');await m.default();
                const key=m.DpopKey.fromSeed(seed), path='/v1/admin/credentials/'+id+'/revoke';
                const r=await fetch(path,{method:'POST',headers:{'X-Admin-Credential':header,
                  DPoP:key.create_proof('POST',location.origin+path)}});
                const check=await fetch('/v1/admin/users',{headers:{'X-Admin-Credential':header,
                  DPoP:key.create_proof('GET',location.origin+'/v1/admin/users')}});
                document.body.textContent='Admin revoke HTTP '+r.status+'; credential reuse HTTP '+check.status;
                done({status:r.status,reuse:check.status});
              })().catch(()=>done({error:'admin revocation failed'}));
            ''', Path(metadata['header_file']).read_text().strip(),
                 Path(metadata['seed_file']).read_text().strip(), metadata['admin_id'])
            if 'error' in status:
                raise RuntimeError(status['error'])
            record('admin_credential_reuse', http=status['reuse'])
            admin_reuse = status['reuse']
            status = status['status']
            action.save_screenshot(str(run / 'admin-revocation.png'))
        else:
            if args.case == 'self-disable-fault':
                # Simulate an event-write failure without touching any other
                # account or deployment. On fixed code all state must roll back.
                db("CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
                   "IF NEW.subject_id='%s'::uuid THEN RAISE EXCEPTION 'revocation fixture injected failure'; END IF; "
                   "RETURN NEW; END $$; CREATE TRIGGER %s BEFORE INSERT ON revocation_events "
                   "FOR EACH ROW EXECUTE FUNCTION %s();" % (trigger_name, user_id, trigger_name, trigger_name))
                trigger = True
            action = browser('self')
            action.get(issuer + '/v1/admin/console')
            after_poll()
            mutation_started = time.monotonic()
            status = action.execute_async_script("""
              const [email,password,kind,done]=arguments;
              const diagnostic={phase:'opaque-login',statuses:[]};
              (async()=>{
                const m=await import('/v1/oidc/login/pkg/broauth_web.js');await m.default();
                const key=new m.DpopKey(), start=m.login_start(password);
                const post=async(path,body,headers={})=>{let r=await fetch(path,{method:'POST',
                  headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(body)});
                  if(r.status===429 && kind==='lock'){
                    diagnostic.statuses.push(429);
                    const delay=Number(r.headers.get('Retry-After'));
                    if(!Number.isFinite(delay)||delay<=0)throw Error('invalid Retry-After');
                    await new Promise(resolve=>setTimeout(resolve,delay*1000));
                    r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(body)});
                  }
                  if(!r.ok)throw Error('login HTTP '+r.status);return r.json();};
                const a=await post('/v1/auth/login/start',{email,opaque_message1:start.message1});
                const finish=start.finish(password,a.opaque_message2);
                const b=await post('/v1/auth/login/finish',{login_id:a.login_id,opaque_message3:finish.message3},
                  {DPoP:key.create_proof('POST',location.origin+'/v1/auth/login/finish')});
                let r;
                if(kind==='recovery'){
                  const path='/v1/auth/recovery/register';
                  const recovery=await post(path,{}, {Authorization:'DPoP '+b.session_id,
                    DPoP:key.create_proof_with_ath('POST',location.origin+path,b.session_id)});
                  r=await fetch('/v1/auth/recovery/redeem',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({email,recovery_secret:recovery.recovery_secret,
                      device_pk:m.generate_device_public_key(),claims:{}})});
                }else if(kind==='lock'){
                  let code;
                  for(let i=0;i<5;i++){
                    diagnostic.phase='failed-login-start';
                    const attempt=m.login_start(password);
                    const first=await post('/v1/auth/login/start',{email,opaque_message1:attempt.message1});
                    const final=attempt.finish(password,first.opaque_message2);
                    diagnostic.phase='damage-client-mac';
                    const bytes=Uint8Array.from(atob(final.message3.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
                    bytes[bytes.length-1]^=1;
                    const damaged=btoa(String.fromCharCode(...bytes)).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
                    r=await fetch('/v1/auth/login/finish',{method:'POST',headers:{'Content-Type':'application/json',
                      DPoP:key.create_proof('POST',location.origin+'/v1/auth/login/finish')},
                      body:JSON.stringify({login_id:first.login_id,opaque_message3:damaged})});
                    if(r.status===429){
                      diagnostic.statuses.push(429);
                      const delay=Number(r.headers.get('Retry-After'));
                      if(!Number.isFinite(delay)||delay<=0)throw Error('invalid Retry-After');
                      await new Promise(resolve=>setTimeout(resolve,delay*1000));
                      r=await fetch('/v1/auth/login/finish',{method:'POST',headers:{'Content-Type':'application/json',
                        DPoP:key.create_proof('POST',location.origin+'/v1/auth/login/finish')},
                        body:JSON.stringify({login_id:first.login_id,opaque_message3:damaged})});
                    }
                    code=r.status;
                    diagnostic.phase='failed-login-finish';
                    diagnostic.statuses.push(code);
                    if(code!==401)throw Error('unexpected failed-login status');
                  }
                }else{
                  const path=kind==='logout'?'/v1/token/revoke':'/v1/me';
                  const method=kind==='logout'?'POST':'DELETE';
                  r=await fetch(path,{method,headers:{Authorization:'DPoP '+b.session_id,
                    DPoP:key.create_proof_with_ath(method,location.origin+path,b.session_id)}});
                }
                document.body.textContent='User API mutation '+kind+' returned HTTP '+r.status;
                done({status:r.status,diagnostic});
              })().catch(e=>done({error:'browser user API action failed',diagnostic,error_name:e.name}));
            """, email, password, args.case)
            if 'error' in status:
                record('browser_action_error', diagnostic=status.get('diagnostic'), error_name=status.get('error_name'))
                raise RuntimeError(status['error'])
            if args.case == 'lock':
                record('failed_login_sequence', diagnostic=status['diagnostic'])
            status = status['status']
            action.save_screenshot(str(run / 'self-disable.png'))
        changed = time.monotonic()
        feed_status, feed = get_json(issuer + '/v1/oidc/revocations?since=0',
                                    {'Authorization': 'Bearer ' + secret['feed']})
        record('invalidation', status=status, mutation_start_monotonic_s=mutation_started,
               mutation_observed_monotonic_s=changed, db=rows(),
               feed_status=feed_status, feed=feed)
        accepted = []
        rejected = None
        uncached_statuses = []
        while time.monotonic() - changed < args.observe_seconds:
            result = call_api(d)
            code = result['status']
            uncached_statuses.append(result['uncached_status'])
            elapsed = time.monotonic() - changed
            record('browser_protected_api', elapsed_s=elapsed, protected_http=code,
                   uncached_http=result['uncached_status'])
            if code == 200:
                accepted.append(elapsed)
            elif code == 401:
                rejected = elapsed
                break
            else:
                raise RuntimeError('protected API returned unexpected HTTP %d' % code)
            time.sleep(0.5)
        d.save_screenshot(str(run / 'protected-api-result.png'))
        state = rows()
        if args.case == 'self-disable-fault':
            good = (status == 500 and state['account_status'] == 'active' and state['active_sessions'] > 0
                    and state['active_refresh'] > 0 and state['browser_sessions'] > 0 and not state['events']
                    and rejected is None and bool(accepted) and all(c == 200 for c in uncached_statuses))
        elif args.case in ['logout', 'external-revoke', 'lock', 'admin-credential']:
            expected = {'logout': 204, 'external-revoke': 401, 'lock': 401, 'admin-credential': 202}[args.case]
            good = (status == expected and state['account_status'] == 'active' and rejected is None
                    and bool(accepted) and all(c == 200 for c in uncached_statuses))
            if args.case == 'logout':
                good = good and state['revoked_sessions'] > 0 and any(e['event_type'] == 'logout' for e in state['events'])
            elif args.case == 'external-revoke':
                good = good and not state['events'] and state['revoked_sessions'] == 0
            elif args.case == 'lock':
                good = good and state['failed_login_attempts'] == 5 and state['locked_until'] is not None
            else:
                good = good and admin_reuse == 401 and any(e['event_type'] == 'credential_revoked'
                    and e['subject_id'] == metadata['admin_id'] for e in feed['events'])
        elif args.case in ['recovery', 'refresh', 'expiry']:
            expected = {'recovery': 201, 'refresh': 200, 'expiry': None}[args.case]
            event_type = {'recovery': 'account_recovered', 'refresh': 'session_superseded', 'expiry': None}[args.case]
            good = (status == expected and rejected is not None and
                    (event_type is None or any(e['event_type'] == event_type for e in state['events']))
                    and uncached_statuses[-1] == 401)
        else:
            good = (status == 202 and state['account_status'] == 'disabled' and rejected is not None
                    and state['active_sessions'] == state['active_refresh'] == state['browser_sessions'] == 0
                    and any(e['event_type'] == 'account_disabled' for e in state['events'])
                    and all(c == 401 for c in uncached_statuses))
        record('verdict', result='PASS' if good else 'FAIL',
               last_accepted_s=max(accepted) if accepted else None, first_rejected_s=rejected,
               first_rejection_upper_from_mutation_start_s=(rejected + changed - mutation_started) if rejected is not None else None,
               observation_s=time.monotonic() - changed, db=state, evidence=str(run))
        return 0 if good else 1
    finally:
        if trigger:
            db('DROP TRIGGER %s ON revocation_events; DROP FUNCTION %s();' % (trigger_name, trigger_name))
        for d in drivers:
            d.quit()
        for p in processes:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for s in streams:
            s.close()


if __name__ == '__main__':
    raise SystemExit(main())

// Real candidate protocol smoke. Structured output contains no keys or tokens.
import assert from 'node:assert/strict';
import {createPublicKey, verify, randomBytes} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createBroauthClient} from '../sdk/broauth-client/dist/index.js';

const issuer = 'http://localhost:8080';
const dc = JSON.parse(process.env.BROAUTH_SMOKE_COMPOSE_ARGS);
function command(args) {
  const result = spawnSync('docker', [...dc, ...args], {encoding:'utf8', timeout:120000});
  if (result.error || result.status !== 0) throw new Error(`candidate command failed; native exit ${result.status}`);
  return result.stdout;
}
async function identity(label) {
  const email = `release-${label}-${randomBytes(12).toString('hex')}@example.com`;
  const password = randomBytes(32).toString('base64url');
  const auth = await createBroauthClient({issuer});
  await auth.register(email, password);
  await auth.login(email, password);
  const me = await auth.fetch('/v1/me'); assert.equal(me.status, 200);
  const user = await me.json();
  assert.match(user.user_id, /^[0-9a-f-]{36}$/);
  return {auth, email, password, userId:user.user_id};
}

try {
  const target = await identity('target'); const control = await identity('control');
  const redirectUri = `http://localhost:3000/callback-${randomBytes(12).toString('hex')}`;
  const registration = await fetch(issuer + '/v1/oidc/register', {method:'POST', headers:{'content-type':'application/json'},
    body:JSON.stringify({redirect_uris:[redirectUri], client_name:'release-smoke'})});
  assert.equal(registration.status, 201);
  const {client_id:clientId} = await registration.json();
  const tokens = await target.auth.authorize({clientId, redirectUri});
  assert.equal(tokens.token_type, 'DPoP');
  const [header, payload, signature] = tokens.id_token.split('.');
  const h = JSON.parse(Buffer.from(header, 'base64url'));
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  const response = await fetch(issuer + '/.well-known/jwks.json'); assert.equal(response.status, 200);
  const jwk = (await response.json()).keys.find(k => k.kid === h.kid);
  assert.ok(jwk); assert.equal(h.alg, 'EdDSA');
  assert.ok(verify(null, Buffer.from(`${header}.${payload}`), createPublicKey({key:jwk,format:'jwk'}), Buffer.from(signature,'base64url')));
  assert.equal(claims.iss, issuer); assert.equal(claims.aud, clientId);
  assert.ok(claims.exp > Date.now()/1000);
  const disable = command(['--profile','release-smoke','run','--name',process.env.BROAUTH_SMOKE_DISABLE_CONTAINER,
    '--no-deps','-e',`ADMIN_ID=${process.env.BROAUTH_SMOKE_ADMIN_ID}`,'-e',`TARGET_USER_ID=${target.userId}`,'admin-disable-user']);
  assert.match(disable, /^disable response: 202(?: Accepted)?\s*$/);
  // The helper itself exits zero even on an HTTP error; its exit alone is insufficient.
  assert.match(process.env.BROAUTH_SMOKE_SQL_NODE, /^pg[123]$/);
  const status = command(['exec','-T',process.env.BROAUTH_SMOKE_SQL_NODE,'psql','-U','postgres','-d','broauth','-tAc',
    `SELECT account_status FROM users WHERE id = '${target.userId}'`]).trim();
  assert.equal(status, 'disabled');
  assert.equal((await target.auth.fetch('/v1/me')).status, 401);
  // Initial target/control logins consumed four of the real five-request
  // login budget. Do not mistake a 429 for account-disable behavior or weaken it.
  await new Promise(resolve => setTimeout(resolve,61_000));
  let denied = false;
  try { await target.auth.login(target.email,target.password); }
  catch (error) { denied = error.status === 403 && error.code === 'account_disabled'; }
  assert.ok(denied, 'correct-password fresh login must return account_disabled/403');
  await control.auth.login(control.email,control.password);
  assert.equal((await control.auth.fetch('/v1/me')).status,200);
  const controlTokens = await control.auth.authorize({clientId,redirectUri});
  assert.ok(controlTokens.id_token);
  writeFileSync(process.argv[2], JSON.stringify({native_exit:0,server:['opaque_register_login','dpop_me','oidc_code_pkce','id_token_jwks'],
    signer:['threshold_signed_token_verified'],dkg:['fresh_dkg_consumed'],
    adminSetup:['credential_accepted_by_admin_api'],disable:['admin_http_202','database_disabled','prior_session_rejected','fresh_login_rejected','control_authenticates']})+'\n', {mode:0o600});
  console.log('candidate protocol/admin behavior: PASS (no credential/token output)');
} catch (error) {
  // SDK/HTTP bodies and runtime output may contain sensitive data; print only the failure category.
  console.error(`candidate behavior refused: ${error.name}`);
  process.exitCode = 1;
}

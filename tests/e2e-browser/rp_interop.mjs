// External-RP interoperability test for BroAuth.
//
// Uses `openid-client` v6 — an independently maintained, widely used OAuth/OIDC
// client — driven ONLY by BroAuth's public discovery document. No repository
// internals, no test-only shortcuts. The library performs its own ID-token
// validation (signature against JWKS, iss, aud, exp, nonce), so a PASS here is
// a third party's verdict on BroAuth's tokens, not BroAuth's own.
//
// The human leg runs in a real browser via browser_complete.py, so the library
// only ever sees an authorization URL out and a redirect URL back.
import * as client from 'openid-client';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // local self-signed cert only

const ISSUER = new URL('https://localhost:8443');
const results = {};
const rid = randomBytes(4).toString('hex');
const redirectUri = `http://localhost:9999/rp-${rid}`;

function record(k, v) { results[k] = v; }

try {
  // 1. DISCOVERY — the library reads BroAuth's published metadata itself.
  const config = await client.discovery(ISSUER, 'placeholder', undefined, undefined, {
    execute: [client.allowInsecureRequests],
  });
  const meta = config.serverMetadata();
  record('discovery_ok', true);
  record('issuer', meta.issuer);
  record('advertises_pkce_S256', (meta.code_challenge_methods_supported || []).includes('S256'));
  record('advertises_dpop_algs', meta.dpop_signing_alg_values_supported);
  record('jwks_uri', meta.jwks_uri);

  // 2. DYNAMIC CLIENT REGISTRATION, via the library's own DCR support.
  const registered = await client.dynamicClientRegistration(
    ISSUER,
    { redirect_uris: [redirectUri], client_name: `openid-client-interop-${rid}` },
    undefined,
    { execute: [client.allowInsecureRequests] },
  );
  const clientId = registered.clientMetadata().client_id;
  record('dcr_ok', true);
  record('client_id_issued', Boolean(clientId));

  // 3. AUTHORIZATION URL with PKCE + state + nonce, all library-generated.
  const codeVerifier = client.randomPKCECodeVerifier();
  const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
  const state = client.randomState();
  const nonce = client.randomNonce();
  const authUrl = client.buildAuthorizationUrl(registered, {
    redirect_uri: redirectUri,
    scope: 'openid',
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    state,
    nonce,
  });

  // 4. Human leg in a REAL browser.
  const email = `rp-interop-${rid}@broauth.local`;
  const password = 'an-external-rp-password-9!';
  const finalUrl = execFileSync(
    'python3',
    [new URL('browser_complete.py', import.meta.url).pathname, authUrl.href, email, password, redirectUri],
    { encoding: 'utf8', timeout: 240000 },
  ).trim();
  record('browser_returned_redirect', finalUrl.startsWith(redirectUri));

  // 5. TOKEN EXCHANGE + ID-TOKEN VALIDATION, done by the library.
  //    BroAuth requires DPoP on the token endpoint; the library binds it.
  const dpopKeys = await client.randomDPoPKeyPair('EdDSA');
  const dpop = client.getDPoPHandle(registered, dpopKeys);
  const tokens = await client.authorizationCodeGrant(
    registered,
    new URL(finalUrl),
    { pkceCodeVerifier: codeVerifier, expectedState: state, expectedNonce: nonce },
    undefined,
    { DPoP: dpop },
  );
  record('token_exchange_ok', true);
  record('token_type', tokens.token_type);
  record('has_id_token', Boolean(tokens.id_token));
  record('has_refresh_token', Boolean(tokens.refresh_token));

  // The library validated the ID token during the grant above; read the claims
  // it accepted so the evidence is explicit rather than implied.
  const claims = tokens.claims();
  record('id_token_validated_by_library', true);
  record('id_token_iss', claims.iss);
  record('id_token_aud_matches_client', claims.aud === clientId);
  record('id_token_has_sub', Boolean(claims.sub));

  // 6. PROTECTED RESOURCE — userinfo with the DPoP-bound access token.
  try {
    const ui = await client.fetchUserInfo(registered, tokens.access_token, claims.sub, { DPoP: dpop });
    record('userinfo_ok', true);
    record('userinfo_sub_matches', ui.sub === claims.sub);
  } catch (e) {
    record('userinfo_ok', `FAILED: ${e.message}`);
  }

  // 7. REFRESH.
  try {
    const refreshed = await client.refreshTokenGrant(
      registered, tokens.refresh_token, undefined, { DPoP: dpop });
    record('refresh_ok', true);
    record('refresh_returned_id_token', Boolean(refreshed.id_token));
  } catch (e) {
    record('refresh_ok', `FAILED: ${e.message}`);
  }
} catch (e) {
  record('fatal', `${e.name}: ${e.message}`);
  if (e.cause) record('cause', String(e.cause.message || e.cause));
}

console.log(JSON.stringify(results, null, 2));

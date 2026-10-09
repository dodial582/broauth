# Quickstart — zero to a verified ID token

Prerequisites: **Docker Compose** and **Node 22+**. The SDK declares Node
`>=22`; the current CI and release smoke jobs run Node 24.

Measured end to end on a clean clone: **~5 minutes**, almost all of it the
one-time Rust build. See [Measured timings](#measured-timings) for the split.

> `init-secrets.sh` generates this installation's development secrets before
> the stack starts — nothing
> secret is committed (`docs/DESIGN_DELTA.md` #185). They are still
> development secrets: read `docs/DEPLOYMENT.md` before exposing this to
> actual users.

## 1. Start the stack

```bash
git clone https://github.com/dodial582/broauth.git && cd broauth
./scripts/init-secrets.sh
docker compose up --wait --build
```

`init-secrets.sh` writes `.env` (mode 600, gitignored) with this
installation's own age identities, signer bearer tokens and database password.
It also creates a self-signed TLS certificate and key under
`docker/nginx/certs/` for the TLS deployment in step 3b (local use only).
It prints nothing secret, and it is safe to run once. Without it the stack
refuses to start and tells you to run it.

That builds and starts Postgres, three independent FROST signer processes, and
the coordinator, then runs a real distributed key-generation ceremony between
the signers. Wait for it to report healthy.

```bash
curl -sf http://localhost:8080/health && echo OK
```

**Port 8080 must be free.** If something else holds it, the coordinator fails
to start with `Bind for 0.0.0.0:8080 failed: port is already allocated`.

## 2. Build the client SDK

```bash
cd sdk/broauth-client && npm ci && npm run build && cd ../..
```

## 3. Run the quickstart

```bash
node examples/quickstart.mjs
```

That script does the whole thing, and prints each step:

1. registers an OAuth client (dynamic client registration)
2. creates a user and logs in with **real OPAQUE** — the password never leaves
   your process, and the server never stores anything password-equivalent
3. calls a protected endpoint, DPoP-signed automatically
4. completes the OIDC Authorization Code + PKCE flow
5. **verifies the ID token's Ed25519 signature against the live JWKS**

Expected tail:

```
[5] Verifying the ID token signature against the live JWKS
    signature  = VALID (alg EdDSA, kid 1)
    iss        = http://localhost:8080
```

If step 5 prints `VALID`, the whole chain worked: OPAQUE login, DPoP binding,
the FROST quorum signature, and JWKS publication.

## 3b. The same, over TLS

Plain `http://localhost:8080` is a development shortcut. A browser meets
BroAuth over HTTPS, where `Secure` cookies, HSTS and the DPoP `htu` all depend
on the TLS origin. `docker-compose.proxy.yml` puts nginx in front, terminating
TLS on `https://localhost:8443`:

```bash
docker compose down        # if the plain stack from step 1 is running (never -v)
docker compose -f docker-compose.yml -f docker-compose.proxy.yml up --wait --build
curl -sf --cacert docker/nginx/certs/cert.pem https://localhost:8443/health && echo OK
BROAUTH_ISSUER=https://localhost:8443 NODE_EXTRA_CA_CERTS=docker/nginx/certs/cert.pem \
  node examples/quickstart.mjs
```

Expect the same tail as step 3, with `iss = https://localhost:8443`. The
browser login page is at `https://localhost:8443/v1/oidc/login`.

- **The certificate is self-signed and for local use only.**
  `scripts/init-secrets.sh` created it (step 1). Your browser will warn about
  it, and nothing should trust it outside this machine. A real deployment
  supplies its own CA-issued `cert.pem`/`key.pem`; see `docs/DEPLOYMENT.md`
  §3d.
- **`Pool overlaps with other one on this address space`** means another
  Docker network on your host already uses this stack's default subnet
  `10.218.18.0/24`. Set a free one in `.env` (`BROAUTH_PROXY_SUBNET`,
  `BROAUTH_PROXY_NGINX_IP`, `BROAUTH_PROXY_SERVER_IP`; `docs/DEPLOYMENT.md`
  §3d has an example), then run `up` again.
- Ports `8443`, `8081` and `8080` must be free.

## 4. Protect your own API — do this before you commit to BroAuth

Signing in is the easy half, and stopping here is the single most common way
to be surprised later. BroAuth issues `token_type: "DPoP"`, not `Bearer`:
**every** call to your own services needs a fresh proof signed by the key the
token is bound to. That is a change to every service that validates a token
and every client that sends one, and it is worth meeting now rather than after
you have written the integration.

First register the resource server, because the issuer only answers
introspection from registered, authenticated APIs (RFC 7662 §4). One command
creates its secret, stores only the secret's SHA-256 in
`dev-resource-servers/resource-servers.json` (mounted into the coordinator by
`docker-compose.yml`), and prints the secret once:

```bash
node scripts/add-resource-server.mjs http://localhost:4000
docker compose restart broauth-server            # the registry is read at startup
```

Then start the resource server with the printed secret, and the demo RP:

```bash
BROAUTH_INTROSPECTION_SECRET=<the printed secret> node examples/protected-api/server.mjs   # :4000
cd examples/rp-app && npm install && RP_CALLBACK_PATH=/cb-api node server.mjs
```

Skip the registration and the resource server refuses to start
(`createVerifier requires an introspectionSecret`); register it but forget the
restart and every protected call gets `500 server_error`, with
`introspection refused this resource server's credentials` in the resource
server's log.

Sign in at <http://localhost:3000>, then click **Call the protected API**. You
should see a `200` carrying your `sub` and the `jkt` your token is bound to.

What just happened, and what it costs you:

* The RP kept the DPoP key it minted for the token exchange, because the
  access token alone is not usable downstream.
* The resource server verified the proof itself — signature, `htm`, `htu`,
  `iat`, `jti` replay, `ath` — then called `POST /v1/oidc/introspect` to learn
  which key the token is bound to, and compared it against the proof's key.
* No standard library does that for you in any language.
  `examples/protected-api/` therefore ships a working verifier in Node and in
  Python (~150 lines each) for you to copy, plus the recipe for a third
  language. Rust services can lean on the `broauth-token` crate instead.

### Sizing it, before you commit

The per-request introspection above is what makes this work and also what
limits it. The one-line version, measured rather than modelled:

* **Uncached** (the default, immediate revocation): one introspection per
  protected request. The deployment ceiling is **160 req/s** — measured clean
  at 160, failing at 200.
* **Cached** (opt in with `BROAUTH_REVOCATION_FEED_TOKEN`): load on BroAuth
  stops depending on your request rate entirely. Measured at the shipped
  defaults, **1,658 req/s of protected traffic served against 0.381 req/s of
  load on BroAuth**, p99 7.1 ms. What it costs you is revocation lag: **≤ the
  poll interval**, for every routine revocation including token refresh.

The formula is `X ≈ T/A + R/P` (live tokens ÷ cache cap, plus resource servers
÷ poll interval). At 100,000 live tokens the shipped 3,600 s cap costs 27.8
introspections/s, leaving room for ~660 resource servers. The full derivation,
the measured constants, and how to size the cap are in
[examples/protected-api/README.md](examples/protected-api/README.md#sizing-the-cached-mode-the-formula-and-where-it-breaks).

Read [examples/protected-api/README.md](examples/protected-api/README.md)
before deciding. If the DPoP client model is not something you want to adopt,
you want to know that at minute five, not at hour two.

## Using it in your own app

```ts
import { createBroauthClient } from "@broauth/client";

const auth = await createBroauthClient({ issuer: "http://localhost:8080" });
await auth.register("a@example.com", "correct horse battery staple");
await auth.login("a@example.com", "correct horse battery staple");

const me = await auth.fetch("/v1/me");            // DPoP-signed for you
const { id_token } = await auth.authorize({       // full OIDC flow
  clientId, redirectUri: "http://localhost:3000/callback",
});
```

You never touch OPAQUE, DPoP, PKCE, `state`/`nonce` or proof replay. The DPoP
private key is generated inside WebAssembly and is never extractable, so it
cannot be logged or leaked by your application code.

There is also a browser login page at `http://localhost:8080/v1/oidc/login` —
the same flow, running the identical OPAQUE client compiled to WebAssembly.

## Measured timings

Measured on a clean `git clone` into an empty directory, Docker build cache
pruned first. **LIVE EVIDENCE**, not an estimate:

| Step | Time |
|---|---|
| `docker compose up --wait --build` (cold Rust build + DKG ceremony) | **244s** (earlier measurement); **299s** re-measured 2026-09-22 on a fresh clone of `9f88fca`, base images already present |
| Subsequent `docker compose up --wait` (build cached) | **7s** |
| `npm ci && npm run build` (SDK, historical measurement used `npm install`) | ~5s |
| `node examples/quickstart.mjs` | ~1s |

Caveat, stated rather than hidden: base images (`rust`, `postgres`, `debian`)
were already present locally. A machine that must also pull those will be
slower on the first run by however long that pull takes.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `Bind for 0.0.0.0:8080 failed` | Something else holds port 8080. |
| `cannot load certificate key "/etc/nginx/certs/key.pem"` (nginx, step 3b) | `scripts/init-secrets.sh` has not run in this checkout since it learned to create the TLS files. Run it again: it keeps your `.env` and only adds what is missing. |
| `Pool overlaps with other one on this address space` (step 3b) | Another Docker network uses `10.218.18.0/24`. Set `BROAUTH_PROXY_SUBNET`/`_NGINX_IP`/`_SERVER_IP` in `.env` (`docs/DEPLOYMENT.md` §3d). |
| `failed to lookup address information` | Stale Compose network. `docker compose down` then up again. |
| `Cannot find module '../sdk/broauth-client/dist/index.js'` | Step 2 was skipped — the SDK needs building. |
| `createVerifier requires an introspectionSecret` | Step 4's registration was skipped: run `node scripts/add-resource-server.mjs http://localhost:4000`. |
| The API answers `500 server_error`, and its log says `introspection refused this resource server's credentials` | The secret does not match the registry, or the coordinator was not restarted after registering. |
| Signers unhealthy / DKG never completes | `docker compose logs signer1`. Never `docker compose down -v`: the volumes hold the completed DKG ceremony and the signer key shares, and they cannot be regenerated without invalidating every credential already issued. |

## Running the test suite

**Clones accumulate.** Verifying from a fresh clone is a standing rule here,
and each clone that runs the suite grows a ~20GB `target/`. Five of them once
filled a development machine's root filesystem and took Postgres down with it.
`./scripts/clean-workspaces.sh` reports every stale build directory across
clones and worktrees; add `--force` to remove them. It touches build output
only - never Docker volumes, `.pgdata/`, or secrets.


```bash
# REQUIRED FIRST: the policy sandbox tests load a guest module that
# `cargo test` does not build for you, because it targets a different
# architecture and lives outside the workspace.
cargo build --release --target wasm32-unknown-unknown \
  --manifest-path crates/policies/default-policy/Cargo.toml

cargo test --workspace     # ~276 tests; the #[sqlx::test] ones need DATABASE_URL pointing at a Postgres that can create databases
```

Skip that first command and four `sandbox_tests` fail with
`default policy not built`. This is a known rough edge, not a broken checkout.

## What to read next

- `README.md` — what BroAuth is and what it deliberately does not do
- `docs/DEPLOYMENT.md` — before any real deployment; the compose secrets must be rotated.
  This quickstart trusts no proxy. As soon as a reverse proxy or load balancer sits in front,
  set `TRUSTED_PROXY_IPS` **and** `TRUSTED_PROXY_HOPS` together - the coordinator refuses to
  start with one and not the other (`docs/OPERATIONS.md`, "Deploying behind a reverse proxy")
- `docs/OPERATIONS.md` — key rotation, backup, signer management
- `sdk/broauth-client/README.md` — the SDK surface in full

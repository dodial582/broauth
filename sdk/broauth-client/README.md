# `@broauth/client`

A drop-in BroAuth client. You call `login()` and `fetch()`. You never write
OPAQUE, DPoP, JWK thumbprints or replay handling.

```ts
import { createBroauthClient } from "@broauth/client";

const auth = await createBroauthClient({ issuer: "https://id.example.com" });
await auth.register("a@example.com", "correct horse battery staple");
await auth.login("a@example.com", "correct horse battery staple");

const me = await auth.fetch("/v1/me");   // DPoP-signed automatically
await auth.logout();                     // revoked server-side, not just locally
```

TOTP accounts throw `TotpRequiredError`; call `login(email, password, code)`.
The SDK redoes the whole handshake on that retry because `login_id` is
single-use server-side — that is correct, not a workaround.

## What the SDK makes unreachable

The design goal is that the insecure version is not expressible:

- **The DPoP private key is never extractable.** It is generated inside the
  vendored WebAssembly module and never serialised, so "we logged the key" and
  "we forgot to sign that one endpoint" are not states you can reach.
- **`fetch()` cannot send an unsigned request.** Without a session it throws
  rather than falling back.
- **Every call mints a fresh proof.** Proofs are single-use server-side; the
  SDK never caches one.
- **The password never leaves the client** — a property of OPAQUE. The SDK's
  contribution is that you cannot bypass it.

`options.storage` defaults to in-memory. `localStorage` is deliberately not the
default. Note a stored session id is useless on its own: without the bound key
it does not authenticate, which is the whole point of DPoP.

## Verified against a live deployment

`test/live.test.mjs` runs against a real coordinator, Postgres and FROST
quorum — no mocks. Six tests, including the two that matter:

| | |
|---|---|
| register → login → `/v1/me` | 200, identity round-trips |
| 5 sequential calls | all 200 — proves fresh proofs, not a cached one |
| wrong password | refused, no session |
| `fetch()` before login | throws, sends nothing |
| **logout** | a new client replaying the old session id is **refused** — revocation is server-side |
| **stolen session id** | useless from a client holding a different key |

```sh
npm install && npm run build
BROAUTH_ISSUER=http://localhost:8090 npm test
```

The test injects a per-actor `X-Forwarded-For` through the public
`options.fetch` hook, because BroAuth's per-IP login limiter (5/60s, a
deliberate compile-time constant) would otherwise be what the test measures.
**The SDK never sends that header itself** — spoofing a source address is not
something a client library should be able to do.

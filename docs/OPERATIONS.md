# Operations

What an operator running this system in real deployment must actually do — not aspirational, not "eventually." Two things live here because two architectural gaps (`docs/AUDIT_NOTES.md`) were closed by moving real secret material off a single process and onto disk in encrypted form: the FROST signer topology, and the age-encryption-at-rest key.

## 1. Standing up the signer topology

`broauth-server` (the coordinator) never holds a FROST key share. Real signing happens in `broauth-signer`, run as `max_signers` genuinely separate OS processes — separate machines in a real deployment, separate localhost ports in development.

### Per-signer setup

Each `broauth-signer` process needs, at minimum:

```
SIGNER_IDENTIFIER=<1..max_signers, distinct per process>
SIGNER_MAX_SIGNERS=<total signer count>
SIGNER_MIN_SIGNERS=<signing threshold>
SIGNER_BEARER_TOKEN=<a real, random, per-signer secret>
SIGNER_SECRETS_DIR=<a directory this process owns exclusively>
SIGNER_BIND_ADDR=<host:port, default 127.0.0.1:9100>
BROAUTH_AGE_IDENTITY=<an age identity string>          # or BROAUTH_AGE_IDENTITY_FILE
```

`SIGNER_BEARER_TOKEN` authenticates the coordinator to *this* signer's HTTP API. Different signers may use different tokens; the coordinator's `secrets/signers.json` records which token belongs to which signer.

### One-time DKG ceremony

Once all `max_signers` processes are running and reachable:

1. Write `secrets/signers.json` next to the coordinator:
   ```json
   {
     "min_signers": 2,
     "signers": [
       {"identifier": 1, "base_url": "http://signer1.internal:9100", "bearer_token": "..."},
       {"identifier": 2, "base_url": "http://signer2.internal:9100", "bearer_token": "..."},
       {"identifier": 3, "base_url": "http://signer3.internal:9100", "bearer_token": "..."}
     ]
   }
   ```
2. Run the `dkg-setup` binary with `SECRETS_DIR` pointing at that directory. It drives the real 3-round DKG ceremony over HTTP against the running signers and writes `secrets/issuer-frost.json` (the resulting group public key — public data, safe to commit to a secrets store without special confidentiality handling, though it still shouldn't go in version control alongside application code).
3. `dkg-setup` **refuses to run again** if `issuer-frost.json` already exists, specifically to prevent an operator from accidentally re-running it and orphaning every credential already issued under the current key. A deliberate key rotation means moving that file aside first, understanding that every previously-issued credential becomes unverifiable against the new key — see "Rotating the FROST issuer key" below for the **complete** procedure; moving that one file aside is necessary but **not sufficient**.

Each signer persists its own `KeyPackage` share to `SIGNER_SECRETS_DIR/key-package.age` after round 3 and will reload it (skipping DKG) on every subsequent restart, as long as `BROAUTH_AGE_IDENTITY`/`BROAUTH_AGE_IDENTITY_FILE` for that restart is the *same* identity used when it was written. **This is exactly why a rotation needs more than moving `issuer-frost.json` aside** — see below.

### Rotating the FROST issuer key

**Corrected 2026-08-31.** The three sentences above describe every individual piece correctly, but were never assembled into a complete procedure, and following only item 3 above **does not work** — live-reproduced this session: `dkg-setup` re-run after only moving `issuer-frost.json` aside fails immediately, `Error: reqwest::Error { kind: Status(409, None), url: ".../dkg/round1" }`, and writes nothing. Root cause: each signer's own `POST /dkg/round1` handler refuses (`409 dkg_already_complete`) once that signer has ever completed DKG, and — per the paragraph above, restated because it's the missing half of the procedure — a signer reloads that completed state from its persisted `key-package.age` on *every* restart, indefinitely. This refusal is correct, deliberate signer behavior (a signer must never silently discard real key material just because its round1 endpoint was hit again) and was **not** changed by this fix; the documented procedure was simply incomplete.

The complete procedure. Each step matches the code: the signer's `409 dkg_already_complete` (`crates/broauth-signer/src/error.rs:56`) and `dkg-setup` reading `ISSUER_KEY_VERSION` (`crates/broauth-server/src/bin/dkg-setup.rs:61`). Running the whole procedure end to end is **not** verified; see the banner.

> **UNVERIFIED (reconciliation 2026-09-21; re-checked 2026-10-09):** "live-verified" names no run, commit, or drill. Would be verified by the command and commit of the rotation drill that exercised this procedure.
> - The drill exists: `crates/broauth-server/tests/key_rotation_live_docker.rs`, tests `capture_before_rotation` then `verify_after_rotation`. Both are `#[ignore]`, need a live stack and a manual rotation in between, and are not run by CI (`.github/workflows/` never references them).
> - No recorded run of them was found.

1. Move the coordinator's `issuer-frost.json` aside (as item 3 above already said).
2. **Move aside (or delete, after backing up) every signer's own `SIGNER_SECRETS_DIR/key-package.age`.** This step was previously undocumented and is not optional — without it, step 4 below fails every time, on every signer topology, no exceptions.
3. **Restart every signer process.** Deleting the file alone does not reset an already-running signer's in-memory DKG state; only a fresh process start (which reloads `key-package.age`, now absent, and initializes to "not started") does.
4. Re-run `dkg-setup` against the now genuinely-fresh signers, **setting `ISSUER_KEY_VERSION` to a value that has never been used before** on this deployment (e.g. if the previous ceremony used `1`, the default when unset, use `2`). See "Why `ISSUER_KEY_VERSION` matters" below — omitting this does not fail, but silently reintroduces a `kid` collision.
5. Restart `broauth-server` — `config::load` runs once at process startup only; it will not notice a changed `issuer-frost.json` while already running.

**Why `ISSUER_KEY_VERSION` matters.** `dkg-setup` writes `issuer_key_version` into `issuer-frost.json`; this becomes the `kid` in both the JWT header of every credential/ID token signed under that key and the corresponding `GET /.well-known/jwks.json` entry. Before this fix, `dkg-setup` hardcoded `1` unconditionally — live-reproduced: a real rotation produced a genuinely different Ed25519 public key (confirmed by comparing JWKS's `x` before/after) but the *same* `kid`. This never allowed forgery (Ed25519 signature verification is the actual security gate — an old token correctly failed to verify against the new key regardless of `kid`, also live-confirmed), but it is a real `kid` collision: two cryptographically different keys sharing one identifier over the deployment's lifetime, which breaks any relying party that reasonably caches a JWKS entry by `kid`. `ISSUER_KEY_VERSION=<n>` (env var to `dkg-setup`, unset defaults to `1`, matching every existing fresh install exactly) is how an operator performing a deliberate rotation says so explicitly. `dkg-setup` has no way to detect the previously-used version on its own once the old `issuer-frost.json` has been moved aside under an operator-chosen filename — tracking "the next version number to use" is the operator's responsibility, the same way tracking "which age identity is current" already is for the at-rest identity below.

**Reported live-verified on 2026-08-31 (`docs/DESIGN_DELTA.md` item 116), with no run ID or commit recorded. UNVERIFIED in the sense of the banner above:** the complete procedure above, executed exactly as written with no manual state repair — clean deploy → real users/tokens issued → rotation → JWKS key material genuinely changed, `kid` correctly changed (`1` → `2`, no collision) → old tokens confirmed unverifiable against the new JWKS (hard cutover, no overlap, matching the policy already stated above) → freshly issued tokens verify against the new key → full register→login→token→verify E2E passes → rotated state survives a full stack restart, repeatedly. Failure/recovery also verified live: a signer unavailable when `dkg-setup` is invoked is structurally prevented from reaching round1 at all (`dkg-setup`'s own `depends_on: condition: service_healthy` on every signer), not merely handled after the fact; a corrupted `issuer-frost.json` or a corrupted signer `key-package.age` each cause a loud, immediate startup failure with a clear error (`Error: Json(...)` / `Error: "failed to load existing key package: ..."`) and zero silent fallback — restoring the valid file and restarting recovers cleanly, with no manual security-state editing beyond restoring the file itself. No private key material was found in any container's logs or the `/metrics` endpoint at any point during this testing. Full detail and exact commands: `docs/DESIGN_DELTA.md` item 116.

### Steady-state signing

The coordinator calls `min_signers` of the configured signers for every credential and OIDC ID token it issues. Signers beyond the threshold provide availability margin — losing `max_signers - min_signers` signers (temporarily or permanently) does not stop issuance; losing more than that does.

## 2. The at-rest encryption identity

Both the coordinator and every signer process require exactly one of:

- `BROAUTH_AGE_IDENTITY` — the identity string directly (`AGE-SECRET-KEY-1...`), or
- `BROAUTH_AGE_IDENTITY_FILE` — a path to a file whose first non-comment, non-empty line is that string.

There is **no default and no fallback**. A process started without either of these refuses to start. This is intentional: a fallback (a hardcoded key, a derived-from-nothing key, silent plaintext) would defeat the entire point of encrypting these secrets.

### What this key protects

| Process | File | Contents |
|---|---|---|
| `broauth-server` (coordinator) | `secrets/opaque-server-config.age` | The OPAQUE server's long-term OPRF/AKE setup (`ServerConfig`) |
| `broauth-signer` (each) | `SIGNER_SECRETS_DIR/key-package.age` | That signer's one FROST `KeyPackage` share |

Both are real age ciphertext (`age-encryption.org/v1` format), encrypted to the process's own identity's public key on first write and decrypted with the same identity on every subsequent load — "encrypt to yourself," the standard pattern for a single-operator local secret that only ever needs to be read back by the same process that wrote it.

**Each process must have its own, distinct identity.** Do not reuse one age identity across the coordinator and every signer, or across multiple signers. The property this buys: compromising one process's on-disk ciphertext, without also compromising that specific process's key/env var, reveals nothing — not even which other process's secrets it might otherwise correlate with.

### Where this key must live

- **Not** in the repository, in any form, ever.
- **Not** in the database.
- **Not** logged, printed, or included in error messages (nothing in this codebase does this, but it is a property future changes must preserve).
- A real secrets manager (your cloud provider's, Vault, sealed Kubernetes secrets, etc.) injecting it as an environment variable, or a keyfile delivered by the same mechanism and referenced via `BROAUTH_AGE_IDENTITY_FILE`, restricted to the OS user the process runs as.

### Generating an identity

This project does not ship a key-generation CLI (`age`'s own `default-features = false` build here deliberately excludes `cli-common`). Use the standard `age-keygen` tool (from the `age` project itself) to produce one:

```
age-keygen -o signer1-identity.txt
```

This produces a file whose content is exactly what `BROAUTH_AGE_IDENTITY_FILE` expects — a comment line with the derived public key, followed by the `AGE-SECRET-KEY-1...` identity line.

### What happens on key loss

**The encrypted data is genuinely unrecoverable without it.** This is real encryption, not obfuscation — there is no recovery path, no master key, no backdoor. Losing a signer's identity without a backup means that signer's `KeyPackage` share is permanently lost; if enough other signers remain to meet `min_signers`, the group can still sign, and the lost signer can be **removed and replaced** by provisioning a fresh signer identity and running a **new DKG ceremony** (which produces a new group public key — every previously-issued credential becomes unverifiable against it, exactly as in a deliberate rotation). Losing the coordinator's identity without a backup means the OPAQUE server config is lost; since that config is deterministic to regenerate but *not* reproducible from the lost one, every existing user's password-authenticated login breaks and must be treated as a full credential reset event for the user base.

The real, non-automated backup story: back up the age identity itself (not the ciphertext it protects — that's already backed up by backing up `secrets/`) through the same secrets-manager mechanism used to provision it, with the same access controls as the mechanism protects the identity for normal operation. For the Docker Compose deployment specifically, the ciphertext lives in the named volumes `coordinator-secrets`/`signer1-data`/`signer2-data`/`signer3-data` (`docker run --rm -v <volume>:/data:ro -v <backup-dir>:/backup alpine tar czf /backup/<volume>.tar.gz -C /data .` backs up each one) — a host-path `secrets/` directory is a separate thing entirely (the native/CLI dev-state path) and backing it up backs up nothing this deployment actually uses.

**Fixed 2026-08-31 — was a real, verified gap in the restore path.** Restoring those four volumes' content into fresh, empty named volumes and then running `docker compose up --wait` previously did **not** bring `broauth-server` up: `dkg-setup` correctly detects a restored `issuer-frost.json` and refuses to overwrite it (exactly the intended, protective behavior — see `dkg-setup-entrypoint.sh`), but `crates/broauth-server/src/bin/dkg-setup.rs` used to signal that refusal by returning `Err` — exit 1, the identical exit code a genuine ceremony failure produces — and `docker-compose.yml`'s `depends_on: dkg-setup: condition: service_completed_successfully` cannot distinguish "correctly declined to destroy good data" from "actually failed" from exit code alone. This was the exact same root cause as the ordinary-restart gap documented in `docs/DEPLOYMENT_VERIFICATION.md` and `docs/SECURITY_RELEASE_MATRIX.md` (blocker 2) — the restore path is just one more way to hit an already-initialized `issuer-frost.json`. Fixed by the same change: the already-initialized branch now exits 0, regardless of whether `issuer-frost.json` got there via a normal prior run or a volume restore — it's the identical `issuer_path.exists()` check either way, not a separate code path. INFERENCE, not independently re-run against a real restore this session (the ordinary-restart path was the one live-reproduced before and after the fix; see `docs/DEPLOYMENT_VERIFICATION.md`): `docker compose up -d --no-deps broauth-server` (documented below as the historical workaround) should no longer be necessary here either — a plain `docker compose up --wait` after restoring the volumes should now bring `broauth-server` up directly. Flagged for confirmation the next time this restore drill is actually run, rather than asserted as independently re-verified. Full detail: `docs/DESIGN_DELTA.md` item 115. The prior verified restore proof still stands as evidence of key-material continuity, just without needing the workaround step: after a real `docker compose down -v` + volume restore + `docker compose up --wait`, `GET /.well-known/jwks.json` returns the byte-identical public key from before the simulated disaster (proving genuine key-material continuity, not a fresh DKG silently substituting a new group), and a real account registration succeeds against the restored topology.

### Rotating an at-rest identity

There is no automated rotation tool. The real procedure, for either the coordinator's OPAQUE config or a signer's key package:

1. Decrypt the existing file with the current identity (`age::decrypt`, or the equivalent standalone `age` CLI invocation against the raw ciphertext file).
2. Generate a new identity (`age-keygen`).
3. Re-encrypt the same plaintext to the new identity's public key.
4. Replace the on-disk file, and update `BROAUTH_AGE_IDENTITY`/`BROAUTH_AGE_IDENTITY_FILE` for that process to the new identity before its next restart.
5. Securely destroy the old identity once the rotation is confirmed working.

This is a maintenance-window operation for the process being rotated — it involves a manual decrypt/re-encrypt step, not a live no-downtime rotation, and should be treated accordingly.

> **UNVERIFIED (2026-10-09):** the account below names no run ID or commit.
> - Its drill exists: `crates/broauth-server/tests/key_rotation_live_docker.rs`, tests `register_user_before_identity_rotation` then `login_same_user_after_identity_rotation`. Both are `#[ignore]`, manual, and not run by CI.
> - No recorded run was found.

**Reported live-verified 2026-08-31, real Docker deployment.** Unlike the FROST-key rotation procedure above, this one worked exactly as documented on the first attempt — no code or documentation defect found. Executed against the coordinator's real `opaque-server-config.age` in its live volume: a real user registered before the rotation, the file decrypted with the original identity (128 real plaintext bytes), re-encrypted to a freshly generated identity, the on-disk file replaced, `BROAUTH_AGE_IDENTITY` updated and the coordinator recreated to pick it up — and the same user's same password still authenticated successfully afterward, confirming the OPAQUE server config's actual cryptographic content was preserved byte-for-byte and only its at-rest encryption changed. Full detail: `docs/DESIGN_DELTA.md` item 116.

## 3. Deploying behind a reverse proxy

> **Verification status, 2026-10-09.**
> - **Reproduced** from a fresh clone of `main` with exactly the two commands below: the stack starts; `GET https://localhost:8443/health` returns `200 {"status":"healthy"}` with the certificate verified against `docker/nginx/certs/cert.pem`; plain `:8081` answers `301` to HTTPS. This was a local run, so its logs are not committed; `docs/DESIGN_DELTA.md` item 186 records the same falsification.
> - **UNVERIFIED** (no run ID, commit or test is recorded, and CI's live job brings up the base file only):
>   - the `X-Forwarded-For` behaviour in item 3 below;
>   - every "Other properties live-verified" claim further down (the real-browser flow, cookies, header and body limits, timeouts, key rotation through the proxy).

**Reported live-verified 2026-08-31** (release blocker 4, `docs/SECURITY_RELEASE_MATRIX.md`; full detail `docs/DESIGN_DELTA.md` item 117). `docker-compose.proxy.yml` is a real, working reference: nginx doing genuine TLS termination in front of `broauth-server`, composed on top of the base file —

```
./scripts/init-secrets.sh
docker compose -f docker-compose.yml -f docker-compose.proxy.yml up --wait --build
```

`scripts/init-secrets.sh` creates the TLS files nginx needs,
`docker/nginx/certs/cert.pem` and `key.pem`, when they are missing. It makes a
**self-signed** certificate for `localhost`, **for local use only**. A real
deployment puts its own CA-issued pair there, and the script never overwrites
a certificate it did not create. If `up` reports `Pool overlaps`, override the
network addresses in `.env`. Both points are covered in `docs/DEPLOYMENT.md`
§3d.

Four things must be configured together, or the deployment is either broken or unsafe:

1. **`ISSUER_URL`** on `broauth-server` must be exactly the external, client-visible origin (scheme + host + port) — `https://your-real-domain:443`, not the internal `http://broauth-server:8080` the proxy actually talks to. Discovery, every advertised endpoint URL, the `iss`/`kid` claims, and JWKS all derive from this one static value; there is no dynamic Host-header-based derivation anywhere in `broauth-server` to get this wrong via a mismatched request. Get this value wrong and every issued token's `iss` and every discovery URL is wrong too, in a way no amount of correct proxy configuration can fix from the other side.
2. **`TRUSTED_PROXY_IPS`** on `broauth-server` names the proxies allowed to supply `X-Forwarded-For`: comma-separated addresses or CIDR networks (this compose example pins nginx to `BROAUTH_PROXY_NGINX_IP`, default `10.218.18.100`, and sets `TRUSTED_PROXY_IPS` from the same variable) — see `docs/SECURITY_INVARIANTS.md` #11. Empty/unset (the default) is the safe failure mode: `X-Forwarded-For` is never read, and the real, direct TCP peer address is used instead. Use the narrowest range that holds only proxies: anything inside it that can reach `broauth-server` directly can choose its own rate-limit bucket. The server **refuses to start** on a malformed or empty entry, a `/0`, or a network with host bits set (`10.0.0.1/8` — write `10.0.0.0/8` for the network or `10.0.0.1` for the host). IPv4-mapped forms (`::ffff:10.0.0.1`) are accepted and mean the IPv4 address.
3. **`TRUSTED_PROXY_HOPS`** is **required whenever `TRUSTED_PROXY_IPS` is set**: the number of proxies in front of `broauth-server` that each append the address they observed. The client is that many entries from the right of `X-Forwarded-For`; everything further left was written by the client and never chooses a bucket. One proxy (nginx, an ALB, Cloudflare connecting to this origin) is `1`; a cloud load balancer in front of nginx/ingress is `2`. The entries between the client and `broauth-server` must themselves be trusted addresses, or the request is treated as not having come through the configured chain and is keyed on the direct peer. The server refuses to start if the count is missing while proxies are trusted, set while none are, or not an integer from 1 to 8. At startup it logs one `trusted proxy configuration` line with the resolved networks, hop count and bind address.
   - **Upgrading a two-proxy deployment:** an intermediate build of this branch defaulted the count to 1, which keyed every client behind two proxies on the inner proxy's address (one shared bucket). The count is now mandatory — set `TRUSTED_PROXY_HOPS=2` (or your real count) together with `TRUSTED_PROXY_IPS`.
   - Entries may carry a port, as AWS ALB writes them with `routing.http.xff_client_port.enabled`: `203.0.113.7:51234` and `[2001:db8::7]:443`. The port is discarded. A bare IPv6 address is always read as an address, never as address-plus-port.
4. **The proxy must write the address it observed** — overwrite `X-Forwarded-For` or append to it, never pass a client-supplied header through unchanged. `docker/nginx/nginx.conf` overwrites (`proxy_set_header X-Forwarded-For $remote_addr;`), so only one entry ever reaches `broauth-server` and `TRUSTED_PROXY_HOPS=1`. nginx's `$proxy_add_x_forwarded_for` (append) is also correct with the right count: the client-supplied prefix is ignored because selection is counted from the right. Live-confirmed for the overwrite configuration in both directions: 6 requests sent directly to `broauth-server`'s own port, each claiming a different fake `X-Forwarded-For`, were all bucketed as one client (rate-limited together) — the untrusted peer's header was ignored entirely. The same 6 requests sent *through* the proxy, each also claiming a different fake `X-Forwarded-For`, were *also* all bucketed as one client — the proxy's own `$remote_addr` overwrite meant the spoofed values never reached `broauth-server` at all. The append configuration has not been exercised against a live proxy yet.

**Other properties live-verified against this same real deployment**: a real browser (not just HTTP-client tooling) completed the full OPAQUE register → login → OIDC authorize → token flow through real TLS and the proxy, receiving a real authorization code at the relying party's redirect URI; the session cookie carries `Secure`/`HttpOnly`/`SameSite=Lax` and a real browser genuinely cannot read it via `document.cookie` (confirmed empty); HTTP requests to the plain port redirect to HTTPS; requests with an unrecognized `Host` header get no response at all (nginx's catch-all `default_server` returns a bare connection close, matching this reference config — see the file itself, not a paraphrase, before deviating); oversized headers (>8KB) and oversized bodies (>1MB) are rejected (`400`/`413`) rather than crashing or hanging a worker; a client that stalls mid-request for longer than the configured timeout gets `408`, not an indefinitely-held connection; signer/Postgres ports remain unreachable from outside the compose network exactly as in the base topology, and no admin/internal-shaped path is exposed through the proxy (`broauth-server` simply has no such routes); no credential, token, or session identifier appears in nginx's or `broauth-server`'s logs (nginx's default access-log format never includes headers or bodies); a real FROST-issuer-key rotation performed against this same proxied deployment updated JWKS immediately, with no caching layer in the way to go stale (no `proxy_cache` is configured — every JWKS/discovery request passes through fresh).

**Real, live-discovered defect, not caused by this proxy work but only found because of it**: driving the actual login page (`crates/broauth-web/static/index.html`) through a real browser — not this project's own `reqwest`-based test files, which had already been individually patched — found that `/v1/oidc/authorize/complete`'s `fetch()` call had never been updated for the `Authorization`/`ath` requirement release blocker 1/item 114 added to `AuthenticatedSession`, and never checked the response status before navigating onward. Every real login attempt was silently bounced back to the login page with no visible error. Fixed: `DpopKey::create_proof_with_ath` (new WASM export, `crates/broauth-web/src/lib.rs`) and the page's own fetch call updated to send `Authorization: DPoP <session_id>` and check for a real redirect before proceeding. Regression-tested in real headless-browser `wasm-pack test` coverage (`crates/broauth-web/tests/web.rs`), and re-verified with an actual browser completing the full flow after the fix.

**Not tested, out of scope for this reference config**: path-prefix deployment (serving BroAuth under e.g. `/broauth/` behind a shared proxy) — no documented requirement for it exists anywhere in this project, and `docker/nginx/nginx.conf` proxies at the root. A real CA-issued certificate is assumed for production use. The pair `scripts/init-secrets.sh` writes to `docker/nginx/certs/` is a self-signed certificate for local use only.

## 4. Revoking a token during an incident: which endpoint

Two endpoints revoke, and they are not interchangeable. Calling the wrong one
returns **401**, which during an incident looks exactly like an outage. It is
not one.

| You hold | Call | Result |
|---|---|---|
| The interactive login session (no audience) | `POST /v1/token/revoke`, DPoP-bound to that session | 204, that session only |
| An OAuth access or refresh token **with** an audience (the client asked for an RFC 8707 `resource`) | `POST /v1/oidc/revoke` (RFC 7009), advertised as `revocation_endpoint` | 200, the whole grant: access token **and** refresh token |
| An OAuth access token **without** an audience | either works | 204 / 200 |
| Everything for one user, now | `POST /v1/logout-all` | 204, every access token, refresh token and browser session, one feed event |

**Why the 401 is deliberate.** `AuthenticatedSession` refuses any session
carrying an audience: a token minted for someone else's API must not act as a
BroAuth session on a first-party endpoint. Measured on one build, two grants
differing only in whether they requested a `resource`:

* with `resource` → `POST /v1/token/revoke` = **401**
* without `resource` → `POST /v1/token/revoke` = **204**

So the capability is not missing. If `POST /v1/token/revoke` answers 401 while
you are holding a token for a resource server, that is the expected answer -
use the RFC 7009 endpoint, which revokes the entire grant.

**RFC 7009 responses you should expect, and not escalate on:** an unknown
token is **200** and an already-revoked token is **200** (RFC 7009 §2.2 - the
server must not confirm whether a token existed). A token belonging to a
*different* client is **400 `invalid_grant`** (§2.1 ownership check). Only a
5xx means the revocation did not happen.

## 5. Upgrading past migration 0029: a forced global logout

**Migration `0029_revocation_closure.sql` signs every user out when it runs.**
This is intended, and it is a breaking operational change, so plan it like one.

What happens the moment it runs:

* every live session is revoked — every signed-in user is signed out;
* every refresh token is revoked — every mobile and API client must
  re-authenticate, including ones that would not otherwise have prompted;
* every browser session, authorization code and in-flight login row is
  deleted — anyone mid-login or mid-consent gets an error and must start over;
* one `logout` event per affected user is written to the revocation feed, so
  cache-holding resource servers converge on their own.

**Why it cannot be avoided.** Before 0029 an access token had no recorded
owner: `sessions` had no `refresh_token_id`, so nothing can say which OAuth
grant a pre-existing token belongs to. Revocation that cannot name the grant
it revokes is not revocation. The upgrade forces reauthentication once instead
of guessing ownership.

**It cannot be rolled back by re-running anything.** The `revoked_at` stamps
and deleted rows are gone. Re-running the migration, or deploying the previous
application version, restores nothing. The only way back is a database restore
from a backup taken *before* the migration — which discards every revocation
recorded since, and which itself requires the generation rotation in §6.

**Tell users, before you run it:** *"You will be signed out and need to sign
in again. If you are in the middle of signing in or approving an app, start
that over."*

**Checklist**

1. Announce the window; this is a visible event, not a silent one.
2. Take a backup, and note that rolling back to it loses later revocations.
3. Run the migration (the coordinator runs it on boot).
4. Confirm the feed shows one `logout` per previously-active user.
5. Expect a login spike immediately afterwards; the login rate limiter is
   5/minute per client IP, which matters for NAT'd corporate egress.

**Never edit an applied migration, including its comments.** sqlx checksums
the whole file. Editing `0029_revocation_closure.sql` after a deployment has
applied it makes that deployment refuse to start with `migration 29 was
previously applied but has been modified` — observed, not theorised: adding
the warning header to that file is what broke a stack here which had applied
the previous version. If you hit this, either recreate the database or
reconcile the stored checksum in `_sqlx_migrations` by hand after confirming
the SQL statements themselves are unchanged. Document clarifications in this
file instead.

## 6. Restoring the database: what is caught, and what you must do

A restore rolls the revocation feed BACKWARDS: revocations recorded after the
backup are gone, and tokens revoked then are live again in the restored rows.
Three mechanisms catch that; exactly one of them depends on you remembering.

| Situation | Caught by | Consumer sees |
|---|---|---|
| You rotate the generation file and restart | `ensure_feed_generation` revokes every grant and sets the new generation | `409 feed_generation_mismatch` |
| You do NOT rotate, and a consumer's cursor is **above** the restored maximum | the cursor check | `409 cursor_ahead_of_feed` |
| You do NOT rotate, and a consumer's cursor is **at or below** the restored maximum | the feed's high-water mark | `409 feed_moved_backwards` |
| You do NOT rotate, and the coordinator restarts after the restore | the startup guard against `SECRETS_DIR/revocation-feed-watermark` | the coordinator **refuses to start** |

**Detection is not repair, and this is the part to be clear-eyed about.** A
restore rolls back `revoked_at` too, so a token revoked after the backup is
genuinely live again *in the restored data*. A consumer that receives any of
these 409s does the right thing - the bundled verifier drops its entire cache
and rebuilds from `since=0` - but re-introspecting a resurrected token gets
`active: true`, because the issuer now believes it. The 409 stops a consumer
trusting a stale cache; it cannot un-restore the database. The startup refusal
is the stronger protection precisely because it takes the deployment DOWN
rather than letting it serve resurrected grants. Only rotating the generation
actually revokes them.

**What you must do after any restore:** put a fresh UUID in the generation
file (`.secrets/revocation/generation` in Compose, the `generation` key of the
`broauth-revocation` Secret in Kubernetes) and restart the coordinator. That
revokes every grant and forces every consumer to rebuild — the only outcome
that is correct no matter how far back the backup reaches.

**If the coordinator refuses to start** with "the revocation feed has moved
BACKWARDS", that is this guard working. Rotate the generation and restart:
rotating resets the mark on the way through, because a rotation has just
revoked every grant and is the sanctioned way to say "the feed starts again
here". You do **not** need to touch the watermark file to recover from a
restore.

Delete `SECRETS_DIR/revocation-feed-watermark` only for a deliberate rebuild
that you do **not** want to accompany with a rotation — deliberately, and
knowing it discards the only record that the feed rewound.

**Limits, stated plainly.** The high-water mark is per coordinator replica and
per volume: a replica starting on a fresh volume has nothing to compare
against. The in-memory half only sees a restore that happens while that
process is running. The durable half is written — and `fsync`ed — *before*
each feed response that advances it, so there is no window in which a
consumer has acted on a sequence number this deployment cannot prove it
served; an earlier design flushed every 5 seconds and did have one. The cost
is one small synchronous write per advance. Measured two ways on the
coordinator's own secrets volume: the write itself is ~300 µs with `fsync`
and ~2 µs without (2000 8-byte writes via `dd`), and end to end it adds
**+0.5 ms** to a feed response that advances the mark (200 samples per
population, fixed page size: p50 2.1 → 2.6 ms, p95 2.9 → 3.3 ms;
`scripts/revocation-writethrough-cost.sh`). The `fsync` is paid because
without it the mark survives `kill -9` but not a host power loss — and a host
power loss is a common reason to be restoring in the first place. A poll that
advances nothing writes nothing, so idle feeds, and many consumers polling the
same maximum, cost nothing. Neither half replaces rotating the generation.

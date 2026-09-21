# External Cryptographic Audit Matrix

For the independent cryptographers engaged to break BroAuth. This is the
attack surface stated as falsifiable targets: each row is a boundary or
assumption, what breaking it would look like, and where in the code to aim.
It complements — does not replace — `docs/AUDIT_HANDOVER.md` (scope + trust
model), `docs/AUDIT_NOTES.md` (per-crate contracts), and `docs/THREAT_MODEL.md`.

**Exact target.** Source `main @ 341ef842171b4dca0c974f56a432ada0e1acf6ab`;
GHCR digests `broauth-server @ sha256:c81a2b06…`, `broauth-signer @
sha256:bffb15b4…` (full digests in `deploy/kubernetes/base/kustomization.yaml`).
Verify signatures with `cosign verify … --certificate-identity-regexp
'^https://github.com/dodialfayed583-source/broauth/.github/workflows/release.yml@'
--certificate-oidc-issuer https://token.actions.githubusercontent.com` before
auditing the bytes.

**Nothing here is self-certified as unbreakable.** Every row is a claim the
project believes holds and is asking to be disproven. UNKNOWN/UNTESTED items
are marked as such, not hidden.

## Ground rules for the assessment

- Treat a valid FROST signature as proof only that a quorum signed *some*
  bytes — never that those bytes were authorized. The authorization decision
  is the top target (§1).
- WASM linear memory is readable by same-origin script; the browser key
  "boundary" is a CSP, not physical isolation (§5). Do not accept "keys are in
  WASM" as a containment claim.
- Historical PASS ≠ current proof. Re-derive against the exact artifact above.

## §1 — Coordinator authorization of signed content  (HIGHEST PRIORITY)

| # | Assumption to break | What a break looks like | Aim at |
|---|---|---|---|
|1.1| Only authorized fields are ever handed to the signer quorum | Any input path that gets a valid credential/ID-token signed over attacker-chosen `claims`/`sub`/`device_pk` | `credential::issue_credential`, `id_token::build_id_token`, `broauth-signing-input`; every caller of `frost_sign` |
|1.2| Registration/recovery cannot inject privileged claims | An anonymous flow yields a credential with `role`/`admin_id`/`jkt` set | `routes::register::claims_as_map` (the closed admin-bypass; prove no sibling path reopens it) |
|1.3| The signed byte-encoding cannot alias two distinct authorized identities | Two different (user_id, claims) tuples serialize to identical signed bytes | `broauth-signing-input` (Kani attempt was inconclusive — CBMC OOM; this is open to manual proof) *(as of DESIGN_DELTA #59; re-checked 2026-09-22 against DESIGN_DELTA through #172)* |

## §2 — FROST / DKG / key custody  (RFC 9591)

| # | Assumption | Break | Aim at |
|---|---|---|---|
|2.1| A round-2 restart never reuses a nonce | Same signing nonce appears in two signing packages → private-share recovery | `credential::frost_sign_ceremony` (fresh `ceremony_id` per attempt); `broauth-signer` nonce store TTL/cap |
|2.2| < `min_signers` honest signers cannot forge | A signature verifies under the group key with fewer than threshold real shares | `broauth-frost::aggregate`; signer share handling |
|2.3| A Byzantine signer is caught, not silently trusted | A wrong/malicious share is aggregated into a valid-looking signature | `aggregate()` verification; `byzantine_signer_tests` |
|2.4| DKG round-2 transport is confidential and authenticated | A relayed round-2 package is readable or forgeable in transit | age encryption in `broauth-signer::routes::dkg`; coordinator relay |
|2.5| Signers authorize no message content | A signer can be made to sign something the coordinator did not construct | signer `sign/round1`,`round2`; bearer auth only, by design |
|2.6| Key shares never leave their process unencrypted | Share recoverable from disk, logs, or the transport identity mix-up | `broauth-signer::storage` (age-at-rest); the two same-typed `age::x25519::Identity` values in `SignerState` |

## §3 — DPoP  (RFC 9449)

| # | Assumption | Break | Aim at |
|---|---|---|---|
|3.1| `alg` is validated jointly with key type | An `alg`/`kty`/`crv` mismatch is accepted or reinterpreted (alg confusion) | `broauth-token::dpop` (EdDSA/Ed25519+OKP, ES256+EC/P-256 only) |
|3.2| `htu` is matched exactly (scheme+host+path) | A proof for one URL is accepted at another; trailing-slash/normalization gaps | `dpop.rs` htu check (issuer-prefix + exact path) |
|3.3| `jti` cannot be replayed | The same proof succeeds twice | Postgres `dpop_jti_replay`; the prune task's window |
|3.4| `ath` binds the proof to the presented token | A proof made for token A authorizes a request bearing token B | `ath` check; `AuthenticatedSession` |
|3.5| A proof from a different key than the session's `jkt` is refused | Key-substitution across a refresh or session | session `dpop_jkt` binding across `revoke_and_create` |
|3.6| `iat` window bounds staleness/pre-dating | A far-past or future-dated proof is accepted | `iat` freshness check |

## §4 — OAuth / OIDC  (RFC 9700, OIDC Core/Discovery, RFC 8707)

| # | Assumption | Break | Aim at |
|---|---|---|---|
|4.1| Authorization codes are single-use, bound, expiring | A code redeems twice, or with a wrong `redirect_uri`/`code_verifier`/client | `routes::oidc::token`; `AuthorizationCodeRepository::consume` (atomic UPDATE…RETURNING) |
|4.2| PKCE S256 is mandatory | A flow completes with no/`plain` challenge, or a verifier mismatch admits | `authorize`/`authorize_complete`; token PKCE check (`ct_eq`) |
|4.3| `redirect_uri` is matched exactly and globally unique | A look-alike or second-client registration intercepts codes | DCR uniqueness (migration 0010); authorize match |
|4.4| Audience binding (RFC 8707) cannot be crossed | A token for API A is accepted at API B, or first-party endpoints accept a resource-bound token | `resource` on code/session/refresh; introspection `aud`; `AuthenticatedSession` vs `OidcAccessToken` (#153) |
|4.5| `state`/`nonce` round-trip and are checked | CSRF on the callback; nonce not bound into the id_token | authorize params; id_token `nonce` |
|4.6| id_token signature + `iss`/`aud`/`exp` are verifiable against JWKS | A token verifies that should not; `alg`/`kid` confusion at JWKS | `id_token`, `jwks`, `discovery` (`EdDSA`; opt-in RS256 is a separate, weaker trust mode — §7) |

## §5 — Browser / WASM / SDK

| # | Assumption | Break | Aim at |
|---|---|---|---|
|5.1| CSP bounds an XSS payload's reach | An inline/injected script runs despite the policy; a missing directive | login page + admin console CSP (`crates/broauth-server/src/security.rs`, #164) — **the key boundary depends on there being no XSS sink** |
|5.2| The SDK never sends the session token off-issuer | `auth.fetch(url)` leaks the token/proof to a non-issuer origin | `sdk/broauth-client` `authedFetch` origin check (#161) |
|5.3| WASM memory readability is NOT a containment claim | Auditor confirms the honest boundary: same-origin script *can* read DPoP/OPAQUE keys in linear memory | `AUDIT_NOTES.md`; verify the docs do not overclaim |
|5.4| The password never leaves the client (OPAQUE) | Any path that transmits a password-equivalent | `broauth-opaque` flows; `broauth-web` |

## §6 — OPAQUE  (RFC 9807)

| # | Assumption | Break | Aim at |
|---|---|---|---|
|6.1| Cipher suite is standard, not hand-rolled | A deviation from Ristretto255 / TripleDH-SHA512 / Argon2 | `broauth-opaque::cipher_suite` (delegates to `opaque-ke` 4.0.1) |
|6.2| Flow correlation is single-use and expiring | A `login_id`/`registration_id` reused, or state confusion across start/finish | `repository::flow_correlation` (300s TTL) |
|6.3| No user enumeration via timing/error shape | Register/login distinguishes existing vs absent accounts | login/register error paths; introspection `{"active":false}` uniformity |
|6.4| Argon2 parameters are adequate | The un-tuned `opaque-ke` defaults are too weak for the threat budget | `broauth-opaque` (params never independently benchmarked — **UNKNOWN**, flagged for the auditor; the only later data point is a timing, not an adequacy benchmark: ~430 ms of client-side Argon2 per login on the test host, #143) *(as of DESIGN_DELTA #143; re-checked 2026-09-22 against DESIGN_DELTA through #172)* |

## §7 — Boundaries, deployment, and known-weaker modes

*Each status below carries an "as of" marker: the latest DESIGN_DELTA entry that bears on it. A reader can see staleness directly — any later entry on the same topic means the cell must be re-checked.*

| # | Item | Status |
|---|---|---|
|7.1| RS256 id-token mode (`BROAUTH_SIGNING_ALG=RS256`) signs with one coordinator RSA key, **bypassing the FROST quorum** | Off by default; assess as a separate, weaker trust model (`rsa_signing.rs`) *(as of DESIGN_DELTA #109; re-checked 2026-09-22 against DESIGN_DELTA through #172)* |
|7.2| Rate-limit / service-protection valves | Correctness of the token-bucket refill SQL and the shed-load thresholds (`repository::service_protection`, `rate_limit`). Valves added or redesigned after this row was written, all in scope: the per-client limiter redesign (#113), a concurrent-connection ceiling and a separate `/health`/`/metrics` limit (#151), and per-client limits at the nginx edge (#152) *(as of DESIGN_DELTA #152; re-checked 2026-09-22 against DESIGN_DELTA through #172)* |
|7.3| Wasm authorization policy sandbox | Escape / resource-exhaustion of the guest (`broauth-policy-host`, wasmtime) *(as of `c00954a`, 2026-09-05 — this gate has **no** DESIGN_DELTA entry; its evidence is [`POLICY_SANDBOX.md`](POLICY_SANDBOX.md), and its CI guard's runs are traced in #170; re-checked 2026-09-22)* |
|7.4| Kubernetes NetworkPolicy isolation of signers | ~~**UNTESTED on a live cluster**~~ → **Exercised once, on a disposable two-node kind cluster with Calico** (`DESIGN_DELTA.md` #165): an unauthorized pod could not reach `signer:9100`, `postgres:5432` or `coordinator:8080`. **Not tested:** a real ingress-nginx path (the kind run used port-forward, which bypasses the ingress policy) or any production CNI. Verify signers are unreachable from ingress under the target CNI (`scripts/k8s-validate.sh --netpol`). *(Corrected 2026-09-21: the row predated #165.)* *(as of DESIGN_DELTA #165; re-checked 2026-09-22 against DESIGN_DELTA through #172)* |
|7.5| DKG bootstrap orchestration on K8s | ~~**UNTESTED**~~ → **The happy path ran once, on the same kind cluster** (`DESIGN_DELTA.md` #165): the ceremony completed and persisted shares to the per-signer PVCs and `issuer-frost.json` to the shared PVC; that run is also what exposed the `/bin/sh` init defect now guarded by `scripts/check-k8s-manifests.sh`. **Still UNTESTED:** the key-material-loss risk on PVC loss or a DKG re-run over signers already holding shares — no drill has exercised either. *(Corrected 2026-09-21: the row predated #165.)* *(as of DESIGN_DELTA #165; re-checked 2026-09-22 against DESIGN_DELTA through #172)* |
|7.6| Argon2 tuning, formal proof of §1.3, external audit itself | **UNKNOWN / PENDING** — the reasons the readiness gate is `NO-GO — audit`; a request to flip the gate was declined in #152, and no audit has happened since (#170) *(as of DESIGN_DELTA #152; re-checked 2026-09-22 against DESIGN_DELTA through #172)* |

## Mathematical assumptions inherited (verify the versions, not just the names)

- Ristretto255 / Ed25519 discrete-log hardness (`ed25519-dalek` 3.0.0,
  `frost-ed25519` 3.0.0).
- ECDSA P-256 (`p256` 0.13.2) for ES256 DPoP verification only.
- OPAQUE aPAKE security under `opaque-ke` 4.0.1 (NCC-audited 2021) with Argon2
  KSF (defaults un-tuned here).
- age / X25519 for at-rest and DKG-transport confidentiality (`age` 0.12.1,
  **pre-1.0 upstream** — a disclosed caveat).
- Randomness from the platform CSPRNG (`getrandom`), and in-browser from
  `crypto.getRandomValues` — an explicit trust boundary onto the browser.

The engagement clears the gate only when these are independently assessed
against the exact artifact above and the P0/§1 authorization property is
either proven or a break is delivered.

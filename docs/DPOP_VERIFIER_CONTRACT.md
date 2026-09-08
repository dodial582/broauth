# The DPoP verification contract the three implementations share

This project verifies DPoP proofs in three independent places:

| Implementation | Used by |
|---|---|
| `crates/broauth-token` (`verify_dpop_proof`) | BroAuth's own server, and Rust resource servers |
| `examples/protected-api/dpop-verifier.mjs` | Node resource servers |
| `examples/protected-api/verify_dpop.py` | Python resource servers |

Three independent implementations of the same security-critical check will
drift. Two divergences have already been found — one by accident while writing
unrelated tests, one by deriving this document — and only the second was a
normative violation. This file is the contract they must agree on, and
`tests/fixtures/dpop-contract.json` is that contract as executable cases,
consumed by all three.

**This document is the source and the corpus is derived from it, not the other
way round.** A case exists because a requirement below says so.

---

## Where the requirements come from

Everything in Layer A is either an RFC 9449 §4.3 numbered check or an
explicitly-labelled hardening measure beyond it. Nothing here is "what one
implementation happens to do".

RFC 9449 §4.3's list, verbatim in substance:

> 1. There is not more than one DPoP HTTP request header field.
> 2. The DPoP HTTP request header field value is a single and well-formed JWT.
> 3. All required claims per Section 4.2 are contained in the JWT.
> 4. The `typ` JOSE Header Parameter has the value `dpop+jwt`.
> 5. The `alg` JOSE Header Parameter indicates a registered asymmetric digital
>    signature algorithm, is not `none`, is supported by the application, and
>    is acceptable per local policy.
> 6. The JWT signature verifies with the public key contained in the `jwk`
>    JOSE Header Parameter.
> 7. The `jwk` JOSE Header Parameter does not contain a private key.
> 8. The `htm` claim matches the HTTP method of the current request.
> 9. The `htu` claim matches the HTTP URI value for the HTTP request in which
>    the JWT was received, ignoring any query and fragment parts.
> 10. If the server provided a nonce value to the client, the `nonce` claim
>     matches it.
> 11. The creation time of the JWT … is within an acceptable window.
> 12. If presented to a protected resource in conjunction with an access
>     token: `ath` equals the hash of that access token, and the public key
>     the access token is bound to matches the public key from the DPoP proof.

---

## Layer A — stateless proof validation. All three MUST agree, exactly.

Everything decidable from the proof string alone. A case here applies to every
runner; a disagreement is drift, never a boundary.

| # | Requirement | Source |
|---|---|---|
| A1 | The proof is a compact JWS of exactly three segments, each base64url, header and payload valid JSON. | §4.3 (2) |
| A2 | `typ` is exactly `dpop+jwt`. | §4.3 (4) |
| A3 | `alg` is asymmetric and supported. Ed25519 is accepted under **both** `EdDSA` (RFC 8037) and `Ed25519` (RFC 9864, which deprecates the polymorphic spelling); ES256 is accepted. `none`, and any MAC algorithm, is rejected. | §4.3 (5) |
| A4 | `alg` is checked **together with** `kty` and `crv`, never alone. An `alg` that disagrees with its own key type or curve is rejected outright, not reinterpreted as whichever branch parses. | §4.3 (5), and alg-confusion hardening |
| A5 | The signature verifies against the key embedded in `jwk`. | §4.3 (6) |
| A6 | `jwk` does not contain a private key (`d`). | §4.3 (7) — **normative MUST** |
| A7 | The required claims `htm`, `htu`, `iat`, `jti` are present. | §4.3 (3) |
| A8 | The header carries none of `jku`, `x5u`, `x5c`, `crit`. | **Hardening beyond the RFC.** §4.3 does not require this. These are the parameters that point a verifier at externally-fetched or attacker-supplied key material; none has any legitimate place in a DPoP proof, and refusing them keeps a future change from turning an ignored field into a key-selection channel. |
| A9 | The returned `jkt` is the RFC 7638 thumbprint of the embedded key: SHA-256 over canonical JSON with members in lexicographic order and no whitespace, base64url unpadded. | RFC 7638, required by §6.1 for `cnf.jkt` comparison |

## Layer B — request-context and issuer state. Verifiers only.

Not decidable from the proof alone: each needs something the proof cannot
carry — the request being served, a replay store, or the issuer's opinion.

| # | Requirement | Source |
|---|---|---|
| B1 | `htm` matches the request's method. | §4.3 (8) |
| B2 | `htu` matches the URL this server was reached at, query and fragment stripped. | §4.3 (9) |
| B3 | `iat` is within an acceptable window and not in the future. | §4.3 (11) |
| B4 | `jti` has not been seen before. | §4.3 (11), replay |
| B5 | `ath` equals `base64url(SHA-256(access token))`. | §4.3 (12) |
| B6 | The token introspects as `active` and its `cnf.jkt` equals the proof's `jkt`. | §4.3 (12), §6.2 |

### Why `broauth-token` is exempt from Layer B, and what that costs

Structurally, not by omission. `verify_dpop_proof(token: &str)` receives one
string. It is not given the request being served, so it cannot check B1 or B2;
it holds no storage, so it cannot check B4; it performs no I/O, so it cannot
check B6. B3 and B5 it *could* check but deliberately does not — freshness
policy and whether `ath` is even required differ per call site, and the
server's own login-establishing proof legitimately predates any access token.

The crate returns `htm`, `htu`, `iat`, `jti`, `ath` and `jkt` so the caller can
apply all six. **A caller that does not apply them has authenticated nobody**:
it has confirmed the caller holds *a* key, which a stolen token plus a freshly
generated key satisfies. This is the cost of the Rust path and why
`examples/protected-api/README.md` names the Node and Python verifiers as the
reference implementations to port from.

Layer B cases in the corpus are therefore marked `verifiers` and are **not
skipped** by the Rust runner — it asserts the opposite: that the crate
*accepts* these proofs, proving the check is genuinely the caller's. A future
change making the crate reject one of them fails the Rust runner, which is the
correct alarm: the boundary moved and this document is now wrong.

---

## Running it

```bash
cargo test -p broauth-token --test dpop_contract_tests    # Layer A + B-exemption
./scripts/check-verifier-tests.sh                          # Node + Python, guarded
```

The corpus is `tests/fixtures/dpop-contract.json` at the repository root, read
by all three. Adding a case there without teaching every runner about it fails
the run-shape guards, which assert each runner consumed the whole corpus rather
than silently skipping what it did not recognise.

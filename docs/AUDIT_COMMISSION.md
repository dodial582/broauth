# Audit Commission Brief

One page, written to be sent directly to a security firm being asked to quote or scope an engagement. For an incoming auditor's actual first hour of work once engaged, see `docs/AUDIT_BRIEF.md` instead — this document is for commissioning the work, not doing it.

## What BroAuth is

BroAuth is a self-hosted authentication service and OpenID Connect identity provider built from three independently-assessed cryptographic primitives — OPAQUE (RFC 9807, password-authenticated key exchange), FROST-Ed25519 (RFC 9591, threshold Schnorr signing), and DPoP (RFC 9449, sender-constrained tokens) — plus a structurally alg-confusion-proof JWT/JWS verifier of the project's own design. The deployable unit is a coordinator process that never holds a complete signing key, plus one signer process per FROST participant; credential issuance requires a quorum of signers to cooperate, so no single compromised process (including the coordinator) can forge a credential alone. Full detail in `docs/AUDIT_SUMMARY.md`.

## What needs auditing

The coordinator-authorization invariant, named precisely in `docs/AUDIT_NOTES.md`'s "what an auditor should look at first" section: FROST proves that a quorum of genuine signers produced a valid signature over one exact byte string — it proves nothing about whether those bytes *should* have been signed. Every signed payload is constructed by the coordinator from caller-supplied input before any FROST call happens, so a coordinator that is compromised or simply buggy in *how it builds that message* still produces a perfectly valid signature over whatever it constructed. This cannot be checked by inspecting a signature; it requires tracing every real call site that feeds `frost_sign`/`credential::issue_credential`/`id_token::build_id_token` and confirming each one's inputs are legitimately authorized, not merely well-typed. `docs/AUDIT_BRIEF.md` lists every such call site today, with grep-verified `file:line` references — that document is the concrete entry point for this exact question.

Beyond that specific invariant, the natural scope is anything touching the OPAQUE registration/login flow, FROST DKG and threshold signing (including the real distributed key generation and `age`-encryption-at-rest path), DPoP proof verification, and the OIDC authorize/token/userinfo surface.

## What was already attempted

A prior internal attempt to mechanize part of the coordinator-authorization check with formal verification (Kani/CBMC, against the pure message-construction step, deliberately extracted into its own dependency-free crate specifically to make this tractable) made four independent attempts across two different functions and hit CBMC resource exhaustion every time — not a tooling misconfiguration, a genuine scale limit of symbolically executing `serde_json`'s serializer machinery (one run reached 11.6GB RSS in under 2.5 minutes; another ran 31 minutes of real CBMC compute before an out-of-memory failure). No counterexample was ever found in any run; the harnesses are left in the codebase exactly as written, each with its own measured history documented inline. Full account in `docs/DESIGN_DELTA.md` items 55–59. This is disclosed as a genuine, good-faith attempt that did not close the gap — not a claim that formal methods solved this.

## What was already found internally

A manual, targeted review of this exact invariant (prompted by the Kani attempt's inconclusive result, not a routine pass) found one real, confirmed, exploitable vulnerability: an unauthenticated caller of the public registration or account-recovery endpoints could include `claims: {"role": "admin", ...}` in their own request body and receive a genuinely, correctly FROST-signed admin credential in return — a complete bypass of the entire admin surface, requiring no privileged access of any kind. Verified live against the real HTTP router before the fix existed. Fixed with a reserved-claims allowlist at the single function both vulnerable endpoints funneled through, plus a dedicated regression suite. Full account in `docs/DESIGN_DELTA.md` items 96–98 and `docs/COORDINATOR_AUTHORIZATION_REVIEW.md`. This is named here deliberately: it is the concrete, real-world instance of exactly the class of risk the "what needs auditing" section above describes in the abstract, and the strongest evidence that class of risk is worth an external reviewer's time rather than a hypothetical concern.

## Evidence of engineering quality

100+ automated tests passing (`cargo test --workspace`), plus 6 further tests requiring real bound network ports or a live Docker deployment, run explicitly rather than in the routine suite — real separate-OS-process FROST ceremonies, two Byzantine-signer scenarios (a compromised signer's malformed and well-formed-but-wrong-key shares, both correctly rejected), a mid-ceremony signer-failure scenario, a full live-Docker DPoP negative-test matrix, and a full live-Docker OIDC authorize→token→userinfo flow with independent JWKS signature verification. 11 `cargo-fuzz` targets across 4 crates, 60+ real seconds each, zero crashes, wired into CI. `cargo clippy`, `cargo fmt --check`, and `cargo deny check` (license + RustSec advisory scan) all pass clean — `cargo deny` has already caught one real, currently-unpatched timing-side-channel advisory (RUSTSEC-2023-0071) against a candidate dependency before it shipped. No cryptographic primitive is hand-rolled; `unsafe_code = "forbid"` is set workspace-wide.

## Suggested scope and entry points

1. The coordinator-authorization invariant (above) — start at `docs/AUDIT_BRIEF.md`.
2. OPAQUE registration/login implementation and its integration (`crates/broauth-opaque`, `routes/register.rs`, `routes/login.rs`).
3. FROST DKG, threshold signing, and the `age` encryption-at-rest path (`crates/broauth-frost`, `crates/broauth-signer`, `credential.rs`).
4. DPoP proof verification and replay protection (`crates/broauth-token/src/dpop.rs`, `broauth-server/src/dpop.rs`).
5. The OIDC authorize/token/userinfo surface and PKCE enforcement (`routes/oidc/`).

`docs/THREAT_MODEL.md` gives attack-by-attack coverage and named residual risks; `docs/AUDIT_NOTES.md` gives a function-by-function cryptographic contract table for every crate. Both are sourced directly from the current code, not aspirational.

## Contact and timeline expectations

Vulnerability reports and engagement inquiries: via this repository's GitHub Security Advisories (Security tab → Report a vulnerability). [Add your organization's preferred timeline expectations — e.g. target engagement start date and expected report turnaround — before sending this document to a firm.]

## Release gate

```
RELEASE GATE: NOT READY — pending external audit
```

This is the correct, final state for this line until an external audit has actually happened — no internal work, however thorough, closes it. See `docs/AUDIT_SUMMARY.md` for the full, current blocker-by-blocker status.

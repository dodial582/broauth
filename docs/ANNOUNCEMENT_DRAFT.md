<!-- DRAFT for review — NOT for publication. ~400 words. No superlatives. -->
# BroAuth v1.0.0-RC1 — release candidate for review

BroAuth is an OpenID Connect provider that composes three protocols so that
compromising the server — or any single signing party — does not yield user
passwords ~~or the ability to mint tokens~~ or the issuer's complete signing key.
*(Corrected 2026-09-22, DESIGN_DELTA #175: signers sign whatever the
authenticated coordinator sends, so a compromised coordinator CAN mint
tokens; what FROST prevents is theft of the whole key.)* This is a release candidate,
`v1.0.0-RC1` (commit `db4d342`), published as signed multi-architecture
container images. It is not production-ready; see the gate below.

**Three guarantees, and the mechanism behind each:**

- **The server never sees the password.** Authentication uses OPAQUE (RFC 9807),
  an asymmetric PAKE: the client proves knowledge of the password without
  transmitting it, and the password stretching (Argon2) runs in the browser via
  WebAssembly. A database dump contains no password-equivalent material.

- **No single party can mint a token.** The issuer's Ed25519 signing key is
  produced by distributed key generation and never exists in one place; issuing
  an ID token requires a FROST threshold quorum (2-of-3 in the default
  topology). The coordinator that runs the OIDC flow cannot sign on its own
  *(but it decides what the quorum signs - signers do not inspect the message -
  so a compromised coordinator can mint tokens; DESIGN_DELTA #175)*.

- **Tokens are bound to their holder.** Tokens are sender-constrained with DPoP
  (RFC 9449): each is tied to a client-held key, so a token captured in transit
  or at rest cannot be replayed by another party.

**Measured, on our own infrastructure (not third-party):**

- Postgres failover under live writes: the primary was killed; writes resumed in
  ~22.7 s with 0 of 34 acknowledged writes lost (DESIGN_DELTA #163).
- The published, signed images were pulled and exercised end to end (register →
  OPAQUE login → DPoP-bound token → FROST-signed ID token verified against the
  live JWKS; DESIGN_DELTA #163, #167); a single client's connection flood was
  shed 20/20 (#163).
- Deployed to a live Kubernetes cluster (kind + Calico): DKG ran, NetworkPolicy
  signer isolation and read-only root filesystems held (#165); `cargo test
  --workspace` passes 264, fails 0, ignores 35 at the RC1 commit (CI run
  `34915004022`).

**The honest gate: `NO-GO — audit`.** No independent third-party cryptographic
review of the OPAQUE, FROST, or DPoP implementation has been performed. Every
number above is self-generated — on a single host, a disposable cluster, or
this project's own CI — and none has been independently reproduced. Do not deploy this to production.

**Feedback wanted:** cryptographic review of the three protocol implementations
and how they compose; scrutiny of the threat model and the shared DPoP verifier
contract; and any failure mode the self-testing missed. The exact artifact,
digests, and the full honest gap list are in the repository's audit package
(`docs/AUDIT_PACKAGE.md`).

# Security Policy

## Status: not production-ready

BroAuth's readiness gate is **`NO-GO — audit`**. No independent third-party
cryptographic review of the OPAQUE, FROST threshold-Ed25519, or DPoP
implementations has been performed. Do not deploy this to production. The full,
honest gap list is in [`docs/AUDIT_PACKAGE.md`](docs/AUDIT_PACKAGE.md).

## Supported versions

| Version | Supported |
|---|---|
| `v1.0.0-RC1` | Release candidate — for review only, not production use |
| anything earlier | No |

## Reporting a vulnerability

Please report privately — do not open a public issue for a security bug.

1. **Preferred:** GitHub private vulnerability reporting, via the **Security**
   tab of this repository ("Report a vulnerability"). This creates a private
   advisory visible only to the maintainer.
   *(Maintainer note: this must be enabled once under Settings → Code security →
   Private vulnerability reporting. If the Security tab shows no reporting
   option, it is not yet enabled — use the fallback below.)*
2. **Fallback:** if private reporting is unavailable, open a public issue
   containing **only** a request for a private channel — no details, no
   proof-of-concept — and a private channel will be arranged.

<!-- Maintainer: add a dedicated disclosure email here if you want one, e.g.
     "security@<your-domain>". A personal address is deliberately not published
     in this file. -->

### What to include

The affected component (coordinator, signer, DPoP verifier, SDK, deployment
manifests), the version or image digest, and what an attacker gains. A
reproduction is welcome but not required.

### What to expect

This is a pre-audit project maintained by a single owner. **No response-time
commitment is offered.** Reports are read and acted on as capacity allows;
anything affecting the three core guarantees below is prioritised.

## In scope

The security properties this project actually claims:

- the password never reaches the server (OPAQUE, RFC 9807);
- no single party — including the coordinator — can mint a token (FROST
  threshold Ed25519, 2-of-3 by default);
- tokens are sender-constrained (DPoP, RFC 9449).

Also in scope: the coordinator and signer services, the shared DPoP verifier
contract ([`docs/DPOP_VERIFIER_CONTRACT.md`](docs/DPOP_VERIFIER_CONTRACT.md)),
the published container images, and the Kubernetes manifests.

## Known and already documented — please do not report these

- **No third-party audit** has been done; that is the standing gate, not a bug.
- **Six LOCAL-DEV-ONLY age identities and dev credentials are committed** in
  `docker-compose.yml` and `docker-compose.quorum-3of5.yml`. They are labeled as
  such, gate only throwaway local stacks, and were verified absent from the
  published images (`docs/DESIGN_DELTA.md` #168). Never reuse them anywhere.
- The gaps listed under "Never externally reviewed" in
  [`docs/AUDIT_PACKAGE.md`](docs/AUDIT_PACKAGE.md), including unmeasured
  saturation, unproven disaster recovery, and the release `promote` path that
  has not yet been observed running in CI.

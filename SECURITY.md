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

Please report privately. Do not put details of a security bug anywhere public.

### While this repository is private (the current state)

Only people with access to `dodial582/broauth` can see this file.
If you are one of them:

1. Open an issue **in this repository** titled only "Security report - private
   channel requested", with no details. Issues in a private repository are
   visible only to people with access to it. Or contact the owner,
   `@dodial582`, directly on GitHub.
2. The details are then exchanged over a channel agreed with the owner.

**GitHub private vulnerability reporting is not available while the
repository is private.** GitHub offers it only for public repositories:
"Owners and administrators of public repositories can enable private
vulnerability reporting on their repositories"
([GitHub Docs, "Privately reporting a security vulnerability"](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability);
[GitHub Docs, "Configuring private vulnerability reporting for a repository"](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository)).
The repository API reports it as unavailable here (HTTP 404, checked
2026-09-22). *(Corrected 2026-09-22: this section previously named private
vulnerability reporting as the preferred channel, which cannot work while the
repository is private.)*

### At publication (owner action, before the repository is made public)

1. Enable **Settings → Code security → Private vulnerability reporting**, then
   confirm the **Security** tab shows "Report a vulnerability". That becomes the
   preferred channel: it creates a private advisory visible only to the
   maintainers.
2. Decide whether to publish a dedicated disclosure address (for example
   `security@<your-domain>`). A personal address is deliberately not published
   in this file.
3. Replace the "while private" section above with the public procedure: private
   vulnerability reporting first; as a fallback, a public issue containing
   **only** a request for a private channel - no details, no proof-of-concept.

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
- ~~no single party — including the coordinator — can mint a token~~ no single
  party holds the complete issuer signing key (FROST threshold Ed25519, 2-of-3
  by default). *(Corrected 2026-09-22, DESIGN_DELTA #175: signers sign whatever
  the authenticated coordinator sends, so a compromised coordinator CAN have
  tokens signed; what FROST prevents is theft of the whole key. Whether signers
  should independently authorize what they sign is open -
  `docs/SIGNER_AUTHORIZATION_OPTIONS.md`.)*
- tokens are sender-constrained (DPoP, RFC 9449).

Also in scope: the coordinator and signer services, the shared DPoP verifier
contract ([`docs/DPOP_VERIFIER_CONTRACT.md`](docs/DPOP_VERIFIER_CONTRACT.md)),
the published container images, and the Kubernetes manifests.

## Known and already documented — please do not report these

- **No third-party audit** has been done; that is the standing gate, not a bug.
- **Six age identities and five signer bearer tokens used to be committed** in
  `docker-compose.yml` and `docker-compose.quorum-3of5.yml`. Since
  `docs/DESIGN_DELTA.md` #185 they are generated per installation by
  `scripts/init-secrets.sh` into a gitignored `.env`, and no tracked file may
  contain key material at all. The old values remain in git history, where they
  are dead fixtures: they were only ever used by throwaway local stacks, were
  verified absent from the published images (#168), and no deployment may use
  them. History is deliberately not rewritten - see #185 for why, and for
  GitHub's own guidance on removing sensitive data.
- The gaps listed under "Never externally reviewed" in
  [`docs/AUDIT_PACKAGE.md`](docs/AUDIT_PACKAGE.md), including unmeasured
  saturation, unproven disaster recovery, and the release `promote` path that
  has not yet been observed running in CI.

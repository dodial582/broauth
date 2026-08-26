# System Architecture

This describes the full system across all phases, not just v0.1. Each component is labeled with which phase actually delivers it. v0.1 (per `ARCHITECTURE_DECISION.md`) is the `broauth-token`/`broauth-opaque`/`broauth-frost`/`broauth-cli` library set only — no network service exists yet at that milestone. Everything below describing a running server is `broauth-server`, a later phase, designed here on paper as requested but not built until the core is proven.

## 2A — Component diagram

```
                                   ┌─────────────────┐
                                   │   Client SDK     │  (v0.1: CLI harness only.
                                   │  (user's device)  │   v0.2+: real SDK)
                                   └─────────┬─────────┘
                                             │  HTTPS (TLS 1.3)
                                             │  OPAQUE messages (registration/login)
                                             │  DPoP-signed requests (post-login)
                    ┌────────────────────────┼────────────────────────┐
                    │                        ▼                        │
                    │              ┌──────────────────┐               │
                    │              │   Auth Server     │               │
                    │              │  (OPAQUE verify,  │               │
                    │              │   orchestration)  │               │
                    │              └──┬────────────┬───┘               │
                    │      requests    │            │  requests         │
                    │   t-of-n sigs    │            │  token issuance    │
                    │                  ▼            ▼                    │
                    │     ┌────────────────┐  ┌─────────────────┐       │
                    │     │  KMS: FROST     │  │  Token Service   │       │
                    │     │  signer group   │  │  (DPoP-bound     │       │
                    │     │  (n processes,  │  │   access tokens) │       │
                    │     │  t required)    │  └────────┬─────────┘       │
                    │     └────────────────┘            │                 │
                    │                                    │ SSF/CAEP        │
                    │                                    │ events           │
                    │                          ┌─────────▼──────────┐      │
                    │                          │  Revocation Service │      │
                    │                          │  (SSF transmitter)  │      │
                    │                          └─────────┬───────────┘      │
                    │                                    │                  │
        Postgres    │                                    ▼                  │
     ┌──────────────┴──────────┐              ┌────────────────────┐       │
     │   users, device_keys,   │◄─────────────►│  Credential         │       │
     │   credentials,          │   read/verify  │  Verifier           │       │
     │   revocation_events,    │                │  (stateless,        │◄──────┘
     │   audit_log             │                │   embeddable in     │  verification requests
     └──────────────────────────┘                │   any relying party)│  from any relying party,
                                                   └──────────┬──────────┘  not just this system's own
                                                              │
                                                   ┌──────────▼──────────┐
                                                   │  Adapter Layer       │
                                                   │  (OIDC bridge,       │
                                                   │   v0.2+)             │
                                                   └──────────┬──────────┘
                                                              │
                                                   ┌──────────▼──────────┐
                                                   │  Existing OIDC RPs   │
                                                   │  (unmodified)        │
                                                   └─────────────────────┘

     ┌─────────────────┐
     │   Admin CLI       │──── admin-credential-authenticated ────► Auth Server / Revocation Service
     │  (operator tool)  │      (management interface, v0.1's own
     └─────────────────┘        cli crate is the *test harness*,
                                 not this — this is the operator tool
                                 for a running broauth-server)
```

Channel labels:
- Client SDK ↔ Auth Server: HTTPS/TLS 1.3. OPAQUE messages during registration/login prove password knowledge without revealing it. After login, every request carries a DPoP proof JWT signed by a key only the client holds — that signature is what proves the client's identity for the request, not the transport.
- Auth Server ↔ KMS (FROST signers): internal network, mutually authenticated (mTLS or equivalent — exact mechanism is an implementation detail for `broauth-server`, not fixed here). What proves identity: each signer's participation in FROST's two-round protocol using its own key shard; the Auth Server never sees a reconstructed issuer private key at any point.
- Auth Server ↔ Token Service: internal, trusted boundary (same deployment unit is reasonable for v0.1-of-the-server; can be split later). What proves identity: successful OPAQUE completion is the precondition Token Service trusts before binding a token to the presented DPoP key.
- Token Service / Auth Server ↔ Revocation Service: internal event publication.
- Revocation Service → external subscribers: SSF (Shared Signals Framework) push, carrying CAEP-profile Security Event Tokens (SETs) — real, verified specs (OpenID SSF 1.0 / CAEP 1.0, both final). What proves identity: the SET is itself a signed JWT; subscribers verify it the same way any JWT is verified — through the hardened token module, not a separate trust mechanism.
- Credential Verifier ↔ anyone: stateless, needs only the FROST group public key (public information) to verify `issuer_signature`. This is the component other relying parties (not just this project's own server) embed to accept broauth credentials directly, without going through the OIDC adapter.
- Adapter Layer ↔ existing OIDC relying parties: standard OIDC/OAuth 2.1 wire protocol — this is the compatibility bridge so unmodified existing software can accept broauth-backed identities.

## 2B — Component descriptions

**Auth Server**
- Purpose: verifies OPAQUE registration/login, orchestrates FROST signer group to issue credentials.
- Owns: no long-term secret material of its own — the OPAQUE record lives in Postgres, the issuer key is sharded across KMS, nothing sensitive is uniquely held here.
- Trusts: KMS to actually hold t-of-n shards honestly (see Threat Model #8); Postgres for record storage integrity.
- Trust basis: a completed OPAQUE exchange is the only thing that authorizes issuing a credential to a given `user_id`.

**Credential Verifier**
- Purpose: verify `issuer_signature` on a presented credential against the FROST group public key. Stateless — designed to be embedded directly in third-party relying parties, not just used internally.
- Owns: nothing persistent (holds only the public group key, which is not secret).
- Trusts: the FROST group public key it was configured with is the genuine one for this deployment (an out-of-band trust establishment problem, same as trusting any IdP's public key today — not solved uniquely by this design).
- Trust basis: cryptographic signature verification only.

**Token Service**
- Purpose: issues DPoP-bound access tokens after Auth Server confirms a successful login, binding the token to the DPoP public key the client presented at that moment.
- Owns: token issuance logic; if tokens are self-contained JWTs, no per-token storage is required, only the signing key used to issue them (itself a candidate for a future FROST split, not designed further here since it's not one of the four resolved primitives for v0.1).
- Trusts: Auth Server's assertion that OPAQUE login succeeded.
- Trust basis: possession of the DPoP private key matching the `jkt` (JWK thumbprint) bound into the token, per RFC 9449.

**Revocation Service**
- Purpose: publishes revocation events (logout, device revoked, credential revoked, account disabled) as CAEP-profile SETs over SSF, so relying parties can react to a security event in near-real-time instead of waiting for token expiry.
- Owns: `revocation_events` table (append-only log + delivery/sequence state).
- Trusts: only the Auth Server/Token Service as legitimate event sources.
- Trust basis: internal trust boundary for producing events; the SET's own signature is what downstream subscribers actually verify.

**Key Management Service (FROST signer group)**
- Purpose: hold the issuer's key material as t-of-n FROST shards across n independent processes (ideally n independent machines/operators for the insider-threat mitigation in Threat Model #8 to mean anything); participate in the two-round FROST signing protocol on request.
- Owns: one key shard each — no single process holds a reconstructable issuer private key.
- Trusts: the other participating signers only to the extent FROST's protocol requires (t-of-n, not full mutual trust — that's the point of threshold signatures).
- Trust basis: each signer's own shard + the FROST protocol's cryptographic guarantees.

**Client SDK**
- Purpose: performs OPAQUE client-side registration/login, derives the device Ed25519 key from `export_key`, generates ephemeral DPoP keypairs, signs per-request DPoP proofs, stores the credential and device key.
- Owns: the device private key and DPoP private keys — the most sensitive client-side material in the whole system (see Threat Model #10).
- Trusts: the Auth Server it's talking to is genuine (standard TLS server-authentication trust, no different from any web client today).
- Trust basis: for the server, an OPAQUE-derived session key; for subsequent requests, DPoP proof signatures.
- v0.1 note: the `broauth-cli` crate is a test harness exercising this role programmatically, not a real end-user SDK (no secure-hardware-backed key storage, no real UI) — that's a genuine future Client SDK phase.

**Admin CLI**
- Purpose: operator management interface for a running `broauth-server` deployment — disable a user, revoke a credential, view the audit log.
- Owns: nothing itself; acts through the Auth Server/Revocation Service using an admin credential.
- Trusts: whoever holds the admin credential.
- Trust basis: a separate, higher-privilege credential from ordinary user credentials — exact mechanism (itself OPAQUE-based, or a simpler bootstrap credential) is an open decision for the `broauth-server` phase, not fixed here to avoid inventing an under-designed privileged-auth path.

**Adapter Layer (OIDC bridge)**
- Purpose: let unmodified, existing OIDC relying parties accept broauth-backed identities without adopting OPAQUE/FROST/DPoP directly.
- Owns: nothing new; translates broauth credentials into standard OIDC ID tokens/userinfo responses.
- Trusts: the Credential Verifier's judgment on any presented credential.
- Trust basis: standard OIDC token signing at the bridge boundary — this is intentionally where a v0.2+ design must be careful not to reintroduce header-driven algorithm confusion (Threat Model #5's residual-risk note) at the exact point where this system's own hardened guarantees stop and standard, more permissive OIDC/JWT handling on the relying-party side begins.

## 2C — Data flow for each authentication mode

**New user registration** — see the numbered flow already specified in `ARCHITECTURE_DECISION.md`'s "Updated Protocol Flow" section (OPAQUE registration → device key derivation → FROST-signed credential issuance). Not repeated here to avoid two documents drifting out of sync; that document is the source of truth for this flow.

**Returning user login** — see the same document's "LOGIN" flow (OPAQUE login → DPoP keypair generation → per-request DPoP-signed access).

**Selective disclosure presentation to a verifier** — **not designed**, because BBS is deferred (see `ARCHITECTURE_DECISION.md` Problem 1). Documenting a flow for a mechanism that doesn't exist yet would be exactly the speculation this project is trying to avoid. Placeholder for v0.2, to be written once a BBS library actually confirms current-draft compliance.

**Token refresh using DPoP:**
1. Client generates a fresh DPoP proof (new `iat`/`jti`, same or rotated DPoP key) bound to the existing access token's `jkt`.
2. Client sends refresh request with the DPoP proof and existing token.
3. Token Service verifies the DPoP proof matches the token's bound key (via the hardened token module — no header-driven algorithm trust).
4. Token Service issues a new token bound to the same (or newly presented) DPoP key.

**Real-time revocation event propagation:**
1. An event occurs (logout, device revoked, credential revoked, account disabled) at the Auth Server or Token Service.
2. Revocation Service records it in `revocation_events` and constructs a CAEP-profile SET.
3. Revocation Service pushes the SET to subscribed relying parties over SSF.
4. Each relying party verifies the SET's signature (hardened token module) and acts on it (e.g., terminates a local session) without waiting for the original token to expire.

**AI agent delegated authentication** — **explicitly not designed.** Per Threat Model #11, this system has no delegation/provenance mechanism today. Including a flow diagram for this would misrepresent an unscoped, unsolved problem as if it were handled by the existing primitives. If this becomes a real goal later, it needs its own dedicated protocol design (e.g., a capability-token model), not an assumption that OPAQUE/FROST/DPoP happen to cover it.

## 2D — Failure modes

| Component | If it goes down | Recoverable without user impact? |
|---|---|---|
| Auth Server | New registrations/logins fail; existing DPoP-bound sessions keep working until token expiry (Token Service is a separate concern). | Yes, for already-authenticated users, until their token needs refresh. |
| KMS (FROST signers) | Credential issuance fails if fewer than t signers are reachable. Existing credentials remain valid (verification doesn't need the signers, only the public group key). | Yes for verification of existing credentials; no for issuing new ones until t signers are back. |
| Token Service | No new/refreshed tokens issued; existing unexpired tokens keep working. | Yes, until token expiry. |
| Revocation Service | Revocation events are delayed, not lost (assuming durable queuing before delivery) — a compromised credential can't be revoked in real time during the outage. | No — this is a real security-relevant degradation, not just an availability one; must be called out operationally, not hand-waved. |
| Credential Verifier | Whichever relying party embeds it can't verify anything — but it's a stateless library, not a service with its own uptime; "down" really means the relying party's own process is down, which is that party's own availability problem. | N/A — not a shared-fate component. |
| Postgres | Everything server-side stops (registration, login persistence, revocation log). | No — this is the single real stateful dependency; its own HA story (out of scope here) determines overall system availability. |
| Client SDK / device | Only that one user is affected. | User-specific, not systemic. |

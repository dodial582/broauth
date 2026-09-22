# Signer authorization: options for a decision

A decision memo, not a plan. Nothing here is implemented, and no option is
recommended over the others without an owner and auditor decision on the
questions at the end. Context: DESIGN_DELTA #175.

## The threat

A threshold signature proves that at least `t` genuine key shares signed one
exact byte string. It does not prove that the byte string should have been
signed. If the party that chooses the bytes - the coordinator - is compromised,
or anyone obtains the coordinator's signer credentials, can it have arbitrary
credentials or ID tokens signed?

Today: **yes.**

## Current behavior, from the source

- A signer authenticates the caller by bearer token only: the `Authorization:
  Bearer` value is compared in constant time with the signer's configured token
  (`crates/broauth-signer/src/auth.rs:36`).
- `POST /sign/round1` returns fresh commitments for any `ceremony_id`
  (`crates/broauth-signer/src/routes/sign.rs:31-48`).
- `POST /sign/round2` deserializes the `SigningPackage` the coordinator sends
  and signs it (`crates/broauth-signer/src/routes/sign.rs:67-81`, the signature
  share at line 81). **Nothing inspects the message inside the package** -
  whether it is a credential or an ID token, whose it is, what claims it
  carries, or how long it lives.
- The coordinator holds every signer's bearer token (`frost_config.rs:10`,
  `SignerPeer::bearer_token`) and sends it on each call
  (`crates/broauth-server/src/credential.rs:314` and `:354`).
- The message bytes are built by the coordinator alone
  (`broauth-signing-input`: `credential_signing_bytes`, `lib.rs:78`;
  `id_token_signing_input`, `lib.rs:117`).
- A legitimate instance of "whoever holds the signer tokens can mint":
  `crates/broauth-server/src/bin/admin-setup.rs:77` issues a `role: "admin"`
  credential with nothing but local access to the signer configuration.

So FROST here defends against **theft of the complete issuer key** (no process
holds it). It does not defend against **misuse of the coordinator**. That
matters only if the signers are operated by parties independent of the
coordinator's operator; with one operator running all of them, no signer-side
check changes who can mint.

## Design options

Each option lets signers independently refuse some messages. They are not
mutually exclusive.

### A. Signer-side policy on the message content

Signers decode the signing input (it is a known, versioned format) and refuse
messages that violate a static policy: for example no `role`/`admin_id` claims
outside a separately authorized admin path, ID tokens only with this issuer,
lifetimes within bounds, audiences from an allowlist.

- **Defends against:** a compromised coordinator minting admin credentials,
  overlong tokens, tokens for foreign issuers or unlisted audiences.
- **Does not defend against:** a normal-looking token for **any existing user**.
  A signer cannot tell whether that user actually authenticated.
- **Trust moved:** part of the authorization policy moves into every signer, and
  must stay identical there (version skew between signer and coordinator
  policies becomes an outage).
- **Cost:** moderate. Parsing plus rules, and tests for policy agreement.
- **Latency / availability:** negligible latency. A policy mismatch refuses
  signing, which is fail-closed but an outage.

### B. Signers verify evidence that the user authenticated

The coordinator must attach evidence a signer can check on its own. For
example, a statement ("issue a token for client X, audience Y, nonce N") signed
by the user's device key or DPoP key, which the signer verifies against that
user's registered public key.

- **Defends against:** a compromised coordinator minting tokens for existing
  users who did not take part in the flow.
- **Does not defend against:** a compromised user device; accounts the
  coordinator itself registers (it can create a user and then mint for it);
  refresh-token paths, unless they carry equivalent evidence.
- **Trust moved:** signers need their own trustworthy view of users' public keys
  - a replicated, integrity-protected registry - not the coordinator's database
  as served by the coordinator.
- **Cost:** high. Protocol change on the client, coordinator and signers, plus a
  key-registry design.
- **Latency / availability:** one extra signature verification per signing
  request, and a new dependency on the key registry at signing time.

### C. Authentication itself distributed across signers

Each signer takes part in authenticating the user - for example a threshold
variant of OPAQUE, where no single server can complete a login - so a
coordinator alone cannot produce the precondition for signing.

- **Defends against:** coordinator compromise minting for existing users, without
  trusting the coordinator to relay evidence faithfully.
- **Does not defend against:** compromise of `t` signers; client compromise.
- **Trust moved:** authentication moves from the coordinator into the signer
  quorum.
- **Cost:** very high. New cryptographic protocol work that would itself need
  external review.
- **Latency / availability:** every login needs a signer quorum, which adds round
  trips, and login availability becomes signer availability.

### D. Detective controls at the signers

Signers keep an append-only, hash-chained log of every message they sign, cap
signatures per time window (and per subject, if A's decoding exists), and an
independent monitor reconciles signed artifacts against coordinator records.

- **Defends against:** undetected mass minting; it bounds the rate of misuse.
- **Does not defend against:** a small number of targeted forgeries before
  detection.
- **Trust moved:** to whoever operates the monitor and holds the logs.
- **Cost:** low to moderate.
- **Latency / availability:** negligible latency. Caps set too low refuse
  legitimate load.

## Questions that need an owner or auditor decision

1. **Is coordinator compromise in the threat model?** If not, the current
   behavior is acceptable and only needs to be documented accurately, which the
   corrected THREAT_MODEL #9, SECURITY.md and announcement draft now do.
2. **Are the signers operated by independent parties?** If one operator runs
   the coordinator and every signer, options A-D add little against that
   operator.
3. Which artifacts must signers be able to refuse? Admin credentials only
   (option A covers it), or any token for an existing user (option B or C)?
4. What added signing latency, and what new signing-time dependencies, are
   acceptable?
5. Should the admin-credential path (`bin/admin-setup.rs`) require an
   authorization the signers can verify, instead of possession of the signer
   tokens?
6. Does the auditor want option C's protocol work reviewed as part of the
   engagement, or treated as out of scope?

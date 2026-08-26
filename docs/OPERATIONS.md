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
3. `dkg-setup` **refuses to run again** if `issuer-frost.json` already exists, specifically to prevent an operator from accidentally re-running it and orphaning every credential already issued under the current key. A deliberate key rotation means moving that file aside first, understanding that every previously-issued credential becomes unverifiable against the new key.

Each signer persists its own `KeyPackage` share to `SIGNER_SECRETS_DIR/key-package.age` after round 3 and will reload it (skipping DKG) on every subsequent restart, as long as `BROAUTH_AGE_IDENTITY`/`BROAUTH_AGE_IDENTITY_FILE` for that restart is the *same* identity used when it was written.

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

**A real, verified gap in the restore path, not a hypothetical one**: restoring those four volumes' content into fresh, empty named volumes and then running `docker compose up --wait` does **not** bring `broauth-server` up. `dkg-setup` correctly detects the restored `issuer-frost.json` and refuses to overwrite it (exactly the intended, protective behavior — see `dkg-setup-entrypoint.sh`), but exits non-zero to signal that refusal, and `docker-compose.yml`'s `depends_on: dkg-setup: condition: service_completed_successfully` cannot distinguish "correctly declined to destroy good data" from "actually failed" — either way `broauth-server` never starts. Confirmed live: `docker compose logs dkg-setup` shows the exact refusal message ("refusing to overwrite an existing issuer key..."), while `broauth-server` sits in `Created`, never attempted. The real, verified workaround: `docker compose up -d --no-deps broauth-server` once postgres/signers are healthy and `dkg-setup` has exited (for either reason) — this bypasses the compose dependency gate directly. Verified end-to-end: after a real `docker compose down -v` + volume restore + this workaround, `GET /.well-known/jwks.json` returned the byte-identical public key from before the simulated disaster (proving genuine key-material continuity, not a fresh DKG silently substituting a new group), and a real account registration succeeded against the restored topology.

### Rotating an at-rest identity

There is no automated rotation tool. The real procedure, for either the coordinator's OPAQUE config or a signer's key package:

1. Decrypt the existing file with the current identity (`age::decrypt`, or the equivalent standalone `age` CLI invocation against the raw ciphertext file).
2. Generate a new identity (`age-keygen`).
3. Re-encrypt the same plaintext to the new identity's public key.
4. Replace the on-disk file, and update `BROAUTH_AGE_IDENTITY`/`BROAUTH_AGE_IDENTITY_FILE` for that process to the new identity before its next restart.
5. Securely destroy the old identity once the rotation is confirmed working.

This is a maintenance-window operation for the process being rotated — it involves a manual decrypt/re-encrypt step, not a live no-downtime rotation, and should be treated accordingly.

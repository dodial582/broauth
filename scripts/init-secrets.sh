#!/usr/bin/env bash
# Generate this installation's own dev secrets. Nothing here is committed.
#
#   scripts/init-secrets.sh              # generate .env if it does not exist
#   scripts/init-secrets.sh --force      # overwrite an existing .env
#   scripts/init-secrets.sh --from-git <rev>
#                                        # recover the values a stack was built
#                                        # with, from a historical compose file
#   scripts/init-secrets.sh --self-test  # check the generator, write nothing
#
# Why this exists, specifically
# ----------------------------
# This repository used to ship working key material: six age identities, five
# signer bearer tokens and the dev database password, hard-coded in
# docker-compose.yml and docker-compose.quorum-3of5.yml. They were labelled
# LOCAL-DEV-ONLY and they only ever gated throwaway stacks - but every clone
# got the same keys, and anyone who read the repository could decrypt any dev
# stack built from it. A default that is secret-shaped and identical everywhere
# is not a default, it is a published key (DESIGN_DELTA #185).
#
# Now the compose files have no values at all: each reads ${VAR:?...}, so a
# stack with no .env refuses to start with a message naming this script,
# instead of silently coming up with known-public keys.
#
# What it writes: .env in the repository root, mode 600, which is gitignored
# and which `docker compose` reads automatically. The values never appear on a
# command line and are never printed by this script.
#
# IMPORTANT for an existing stack: a running stack's volumes hold FROST key
# shares and an OPAQUE server config encrypted to the identities it was created
# with. Generating fresh identities does not re-encrypt them, so a stack that
# already completed its DKG must either keep its original values (recover them
# with --from-git) or be recreated from scratch with a new ceremony.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENV_FILE="$ROOT/.env"

# age's identity encoding: bech32 (BIP-173) over 32 random bytes, human-readable
# part "age-secret-key-", then the whole string upper-cased. age itself is a Rust
# library here with `cli-common` deliberately off, so there is no age-keygen to
# call; python3 is already required by the rest of this repo's tooling.
gen_age_identity() {
    python3 - <<'PY'
import os
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def polymod(values):
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk
def hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
def convertbits(data, frombits, tobits, pad=True):
    acc = 0; bits = 0; ret = []
    maxv = (1 << tobits) - 1
    for b in data:
        acc = (acc << frombits) | b
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret
def encode(hrp, data):
    combined = data + [(polymod(hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ 1) >> 5 * (5 - i) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in combined)
key = os.urandom(32)
print(encode("age-secret-key-", convertbits(key, 8, 5)).upper())
PY
}

gen_token() { openssl rand -hex 32; }
gen_password() { openssl rand -hex 24; }

# The names the compose files read. Keep in step with docker-compose.yml and
# docker-compose.quorum-3of5.yml; check-no-secrets.sh fails if a value ever
# lands back in a tracked file.
VARS=(
    BROAUTH_DB_PASSWORD
    BROAUTH_COORDINATOR_AGE_IDENTITY
    BROAUTH_SIGNER1_AGE_IDENTITY BROAUTH_SIGNER2_AGE_IDENTITY BROAUTH_SIGNER3_AGE_IDENTITY
    BROAUTH_SIGNER4_AGE_IDENTITY BROAUTH_SIGNER5_AGE_IDENTITY
    BROAUTH_SIGNER1_BEARER_TOKEN BROAUTH_SIGNER2_BEARER_TOKEN BROAUTH_SIGNER3_BEARER_TOKEN
    BROAUTH_SIGNER4_BEARER_TOKEN BROAUTH_SIGNER5_BEARER_TOKEN
    BROAUTH_PGHA_SUPERUSER_PASSWORD BROAUTH_PGHA_REPLICATION_PASSWORD
)

self_test() {
    local fail=0 id
    echo "==> init-secrets self-test"
    id="$(gen_age_identity)"
    if [[ "$id" =~ ^AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}$ ]]; then
        echo "    ok   age identity has age's shape (74 chars, bech32 charset)"
    else
        echo "    FAIL age identity does not match age's shape: ${#id} chars" >&2; fail=1
    fi
    if [ "$(gen_age_identity)" != "$(gen_age_identity)" ]; then
        echo "    ok   two identities differ"
    else
        echo "    FAIL identities repeat" >&2; fail=1
    fi
    # bech32 checksums are position-dependent: flipping one character must break
    # the checksum, which is what proves the encoder is not emitting noise.
    python3 - "$id" <<'PY' || fail=1
import sys
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def polymod(values):
    GEN=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3]; chk=1
    for v in values:
        b=chk>>25; chk=(chk&0x1ffffff)<<5^v
        for i in range(5): chk ^= GEN[i] if ((b>>i)&1) else 0
    return chk
def hrp_expand(h): return [ord(c)>>5 for c in h]+[0]+[ord(c)&31 for c in h]
def verify(s):
    s=s.lower(); pos=s.rfind("1"); hrp=s[:pos]; data=[CHARSET.find(c) for c in s[pos+1:]]
    if -1 in data: return False
    return polymod(hrp_expand(hrp)+data)==1
ident=sys.argv[1]
ok = verify(ident)
bad = ident[:-1] + ("Q" if ident[-1]!="Q" else "P")
print("    ok   checksum verifies" if ok else "    FAIL checksum does not verify")
print("    ok   a one-character change fails the checksum" if not verify(bad) else "    FAIL corrupted identity still verifies")
raise SystemExit(0 if (ok and not verify(bad)) else 1)
PY
    if [ "$(gen_token)" != "$(gen_token)" ]; then
        echo "    ok   two bearer tokens differ"
    else
        echo "    FAIL tokens repeat" >&2; fail=1
    fi
    if [ "${#VARS[@]}" = 14 ]; then
        echo "    ok   14 variables to generate"
    else
        echo "    FAIL variable list changed" >&2; fail=1
    fi
    [ "$fail" = 0 ] || { echo "FAIL: init-secrets self-test" >&2; exit 1; }
    echo "==> OK: generator produces distinct, well-formed values"
}

write_env() {
    local mode="$1" rev="${2:-}"
    umask 077
    : >"$ENV_FILE.tmp"
    {
        echo "# This installation's own dev secrets. NOT committed - see .gitignore,"
        echo "# scripts/init-secrets.sh and docs/DESIGN_DELTA.md #185."
        echo "# Generated $(date -u +%Y-%m-%dT%H:%M:%SZ)${rev:+ (recovered from $rev)}"
    } >>"$ENV_FILE.tmp"
    local v
    for v in "${VARS[@]}"; do
        local value
        if [ "$mode" = "recover" ]; then
            value="$(recover_value "$v" "$rev")"
            [ -z "$value" ] && { echo "FAIL: could not recover $v from $rev" >&2; rm -f "$ENV_FILE.tmp"; exit 1; }
        else
            case "$v" in
                *AGE_IDENTITY) value="$(gen_age_identity)" ;;
                *BEARER_TOKEN) value="$(gen_token)" ;;
                *_PASSWORD) value="$(gen_password)" ;;
            esac
        fi
        printf '%s=%s\n' "$v" "$value" >>"$ENV_FILE.tmp"
    done
    mv "$ENV_FILE.tmp" "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    write_generation
    write_tls_cert
}

# The revocation feed's generation marker. It MUST live outside the database:
# its whole job is to be different after a restore from backup, and a marker
# stored in the database would be restored along with the events it is meant
# to invalidate. docker-compose.yml bind-mounts this file read-only at
# /run/broauth/revocation/generation, and deploy/kubernetes keeps the same
# value in a Secret. Replace it with a fresh UUID on every restore.
write_generation() {
    local dir="$ROOT/.secrets/revocation"
    mkdir -p "$dir"
    chmod 755 "$dir"
    if [ -e "$dir/generation" ] && [ "${1:-}" != "force" ]; then
        return 0
    fi
    python3 -c 'import uuid; print(uuid.uuid4())' >"$dir/generation"
    # Readable by the container's non-root user (uid 10001); the value is a
    # public feed identity, not a credential - it only has to be UNGUESSABLE
    # enough that a consumer cannot forge "same generation" after a restore.
    chmod 644 "$dir/generation"
}

# The local TLS keypair for docker-compose.proxy.yml / docker-compose.lb.yml.
# nginx refuses to start without docker/nginx/certs/key.pem, and a private key
# must never be committed, so every installation makes its own here. It is a
# SELF-SIGNED certificate for https://localhost:8443 only: browsers will warn,
# and a real deployment replaces both files with its own CA-issued pair.
# Generated when either file is missing. An existing pair is regenerated only
# if it is this script's own self-signed CN=localhost certificate and expires
# within 7 days. Any other certificate - an operator's own - is never touched,
# even with --force; an expiring one only gets a warning.
TLS_DIR="$ROOT/docker/nginx/certs"
TLS_DAYS=90
TLS_SELF="CN=localhost"
write_tls_cert() {
    local key="$TLS_DIR/key.pem" cert="$TLS_DIR/cert.pem"
    command -v openssl >/dev/null || { echo "FAIL: openssl is required to generate $key" >&2; exit 1; }
    if [ -s "$key" ] && [ -s "$cert" ]; then
        local subject issuer
        # Spaces stripped: OpenSSL 1.1 prints "CN = localhost", 3.x "CN=localhost".
        subject="$(openssl x509 -in "$cert" -noout -subject 2>/dev/null | sed 's/^subject=//; s/ //g')"
        issuer="$(openssl x509 -in "$cert" -noout -issuer 2>/dev/null | sed 's/^issuer=//; s/ //g')"
        if openssl x509 -in "$cert" -noout -checkend 604800 >/dev/null 2>&1; then
            TLS_STATUS="kept existing $cert"
            return 0
        fi
        if [ "$subject" != "$TLS_SELF" ] || [ "$issuer" != "$TLS_SELF" ]; then
            TLS_STATUS="WARNING: $cert (subject '$subject') expires within 7 days or has expired; it is not this script's own certificate, so it was left untouched - renew it yourself"
            return 0
        fi
    fi
    mkdir -p "$TLS_DIR"
    (
        umask 077
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
            -keyout "$key.tmp" -out "$cert.tmp" -days "$TLS_DAYS" -subj "/CN=localhost" \
            -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
    ) || { rm -f "$key.tmp" "$cert.tmp"; echo "FAIL: openssl could not generate the local TLS keypair" >&2; exit 1; }
    mv "$key.tmp" "$key"
    mv "$cert.tmp" "$cert"
    # The key stays private to this user. nginx's master process (root in the
    # container) reads it before dropping privileges; the cert is public.
    chmod 600 "$key"
    chmod 644 "$cert"
    TLS_STATUS="wrote $key and $cert (self-signed, CN=localhost, $TLS_DAYS days)"
}

# Pull one value out of a historical compose file, for a stack whose volumes are
# already encrypted to it. Reads git history only - it never resurrects a value
# into a tracked file.
recover_value() {
    local var="$1" rev="$2" old_main old_quorum
    old_main="$(git -C "$ROOT" show "$rev:docker-compose.yml" 2>/dev/null)"
    old_quorum="$(git -C "$ROOT" show "$rev:docker-compose.quorum-3of5.yml" 2>/dev/null)"
    case "$var" in
        BROAUTH_PGHA_SUPERUSER_PASSWORD)
            git -C "$ROOT" show "$rev:docker-compose.pg-ha.yml" 2>/dev/null | sed -n 's/.*PATRONI_SUPERUSER_PASSWORD: *\([^ ]*\).*/\1/p' | head -1 ;;
        BROAUTH_PGHA_REPLICATION_PASSWORD)
            git -C "$ROOT" show "$rev:docker-compose.pg-ha.yml" 2>/dev/null | sed -n 's/.*PATRONI_REPLICATION_PASSWORD: *\([^ ]*\).*/\1/p' | head -1 ;;
        BROAUTH_DB_PASSWORD)  sed -n 's/.*POSTGRES_PASSWORD: *\([^ ]*\).*/\1/p' <<<"$old_main" | head -1 ;;
        BROAUTH_COORDINATOR_AGE_IDENTITY)
            awk '/broauth-server:/,0' <<<"$old_main" | sed -n 's/.*BROAUTH_AGE_IDENTITY: *"\([^"]*\)".*/\1/p' | head -1 ;;
        BROAUTH_SIGNER[123]_AGE_IDENTITY)
            awk -v n="signer${var:15:1}:" '$0 ~ n,0' <<<"$old_main" | sed -n 's/.*BROAUTH_AGE_IDENTITY: *"\([^"]*\)".*/\1/p' | head -1 ;;
        BROAUTH_SIGNER[45]_AGE_IDENTITY)
            awk -v n="signer${var:15:1}:" '$0 ~ n,0' <<<"$old_quorum" | sed -n 's/.*BROAUTH_AGE_IDENTITY: *"\([^"]*\)".*/\1/p' | head -1 ;;
        BROAUTH_SIGNER[123]_BEARER_TOKEN)
            awk -v n="signer${var:15:1}:" '$0 ~ n,0' <<<"$old_main" | sed -n 's/.*SIGNER_BEARER_TOKEN: *"\([^"]*\)".*/\1/p' | head -1 ;;
        BROAUTH_SIGNER[45]_BEARER_TOKEN)
            awk -v n="signer${var:15:1}:" '$0 ~ n,0' <<<"$old_quorum" | sed -n 's/.*SIGNER_BEARER_TOKEN: *"\([^"]*\)".*/\1/p' | head -1 ;;
    esac
}

TLS_STATUS=""
case "${1:-}" in
    --self-test) self_test; exit 0 ;;
    --from-git)
        rev="${2:?usage: scripts/init-secrets.sh --from-git <rev>}"
        write_env recover "$rev"
        echo "Recovered this stack's original values from $rev into .env (mode 600, gitignored)."
        echo "They are the repository's old published fixtures: they protect nothing that is not already public."
        echo "Local TLS (docker-compose.proxy.yml): $TLS_STATUS"
        exit 0 ;;
    --force) write_env generate ;;
    "")
        if [ -e "$ENV_FILE" ]; then
            # The generation marker and the TLS keypair are independent of
            # .env: an installation that predates them still needs them, and
            # both helpers leave an existing, valid value alone.
            write_generation
            write_tls_cert
            echo ".env already exists - keeping it. Use --force to replace it, but note that a stack"
            echo "whose DKG has already run cannot decrypt its volumes with new identities."
            echo "Revocation generation: $ROOT/.secrets/revocation/generation"
            echo "Local TLS (docker-compose.proxy.yml): $TLS_STATUS"
            exit 0
        fi
        write_env generate ;;
    *) echo "usage: scripts/init-secrets.sh [--force | --from-git <rev> | --self-test]" >&2; exit 2 ;;
esac

echo "Wrote $ENV_FILE (mode 600, gitignored): ${#VARS[@]} values for this installation only."
echo "Wrote $ROOT/.secrets/revocation/generation (gitignored): this deployment's revocation-feed generation."
echo "Local TLS (docker-compose.proxy.yml): $TLS_STATUS"
echo "  That certificate is self-signed for https://localhost:8443 - local use only. A real deployment"
echo "  puts its own CA-issued cert.pem/key.pem there instead (docs/DEPLOYMENT.md section 3d)."
echo "docker compose reads it automatically. Nothing secret was printed here and nothing is committed."

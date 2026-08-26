#!/bin/sh
# One-shot entrypoint for the dkg-setup container.
#
# `dkg-setup` itself (crates/broauth-server/src/bin/dkg-setup.rs) only
# reads an already-existing $SECRETS_DIR/signers.json - it never generates
# one. This script is what makes the container self-contained: it renders
# signers.json from the SIGNERS_CONFIG_JSON env var (set in
# docker-compose.yml, listing each signer's compose-network hostname and
# bearer token) into the shared /secrets volume, then hands off to the
# real binary. If signers.json is already there (e.g. a prior run left it,
# or an operator pre-seeded the volume by hand), it is left untouched.
set -eu

SECRETS_DIR="${SECRETS_DIR:-/secrets}"
SIGNERS_PATH="$SECRETS_DIR/signers.json"

mkdir -p "$SECRETS_DIR"

if [ -f "$SIGNERS_PATH" ]; then
    echo "dkg-setup-entrypoint: $SIGNERS_PATH already exists, leaving it as-is"
else
    if [ -z "${SIGNERS_CONFIG_JSON:-}" ]; then
        echo "dkg-setup-entrypoint: SIGNERS_CONFIG_JSON is not set and $SIGNERS_PATH does not" \
             "already exist - nothing to write. Set SIGNERS_CONFIG_JSON (see" \
             "docker-compose.yml) or pre-populate the volume." >&2
        exit 1
    fi
    printf '%s' "$SIGNERS_CONFIG_JSON" > "$SIGNERS_PATH"
    echo "dkg-setup-entrypoint: wrote $SIGNERS_PATH from SIGNERS_CONFIG_JSON"
fi

exec /usr/local/bin/dkg-setup

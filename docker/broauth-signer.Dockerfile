# syntax=docker/dockerfile:1.7
#
# broauth-signer: one FROST-Ed25519 threshold-signing participant. Run one
# genuinely separate container per signer (docs/OPERATIONS.md Sec.1) - the
# same image, different SIGNER_IDENTIFIER/SIGNER_SECRETS_DIR/bearer
# token/age identity per instance, wired in docker-compose.yml.
#
# Build context is the repo root (a Cargo workspace) - see
# broauth-server.Dockerfile's comment for why the whole `crates/` tree is
# copied even though only broauth-signer's own dependency graph compiles.
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin broauth-signer -p broauth-signer

FROM debian:bookworm-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251 AS runtime

# netcat-openbsd backs this image's HEALTHCHECK below. There is no
# `/health` route on broauth-signer either, and every real route it does
# have requires `auth::BearerAuth` (docs/AUDIT_NOTES.md: "every route
# requires this extractor") - so there isn't even an unauthenticated HTTP
# ping to point a healthcheck at. A bare TCP accept check is genuinely the
# best available signal today (docs/DEPLOYMENT.md Sec.4).
RUN apt-get update \
    && apt-get install -y --no-install-recommends netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# Fixed uid for consistency with the other two images' convention (not
# functionally required here since no other container mounts this
# signer's own volume).
RUN useradd --system --no-create-home --shell /usr/sbin/nologin --uid 10001 broauth

COPY --from=builder /build/target/release/broauth-signer /usr/local/bin/broauth-signer

# Pre-create SIGNER_SECRETS_DIR (docker-compose.yml mounts a named volume
# here) owned by the non-root `broauth` user *before* that volume is first
# attached - Docker populates a brand-new named volume from whatever
# already exists at its mount point in the image, ownership included, so
# this is what makes `storage.rs`'s `fs::create_dir_all`/`fs::write` into
# /data succeed as this non-root user instead of hitting a root-owned,
# read-only-to-us directory.
RUN mkdir -p /data && chown broauth:broauth /data
VOLUME ["/data"]

USER broauth

EXPOSE 9100

HEALTHCHECK --interval=3s --timeout=3s --start-period=5s --retries=10 \
    CMD nc -z 127.0.0.1 9100 || exit 1

ENTRYPOINT ["/usr/local/bin/broauth-signer"]

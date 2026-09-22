# syntax=docker/dockerfile:1.7
#
# broauth-server: the coordinator. Never holds a FROST key share (see
# docs/SYSTEM_ARCHITECTURE.md) - it talks to broauth-signer processes over
# HTTP for every signing ceremony. Build context is the repo root (see
# docker-compose.yml's `build.context: .`), because this is a Cargo
# workspace and every member crate's Cargo.toml must be present for
# `cargo build` to resolve the workspace, even though only broauth-server's
# own dependency graph actually gets compiled.
#
# rustc >=1.94.0 is required (docs/DEPLOYMENT.md Sec.1, sqlx 0.9.0's own
# floor). 1.98-bookworm matches the toolchain this workspace's test suite
# was actually verified against locally - substitute the closest available
# `rust:1.9x-bookworm` >=1.94 if this exact tag isn't mirrored in your
# registry.
# The browser login page and the admin console both load a wasm-bindgen
# bundle. This stage BUILDS it rather than trusting the copy committed to
# the repo: an image whose front end comes from a checked-in binary is an
# image that ships whatever that binary last happened to be. The committed
# copy still exists for native `cargo run` and is kept honest separately by
# `./scripts/build-wasm.sh --check` in CI.
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS wasm-builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY scripts/build-wasm.sh ./scripts/build-wasm.sh
RUN rustup target add wasm32-unknown-unknown \
 && cargo install wasm-pack --version 0.15.0 --locked
# Tells the script it is already in the pinned environment, so it builds
# natively here instead of recursing into another docker build.
ENV BROAUTH_WASM_IN_CONTAINER=1
RUN ./scripts/build-wasm.sh

FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# SQLX_OFFLINE: this builder stage has no network access to any Postgres
# instance (compose services aren't available to a Docker build stage) -
# `sqlx::query!`/`query_as!` type-check against the committed
# crates/broauth-server/.sqlx cache instead of a live DB connection.
# Regenerate that cache with `cargo sqlx prepare` (run from
# crates/broauth-server, against a real migrated DATABASE_URL) whenever a
# query changes, and commit the result - a stale cache fails this build
# the same way a missing one does.
ENV SQLX_OFFLINE=true

# --locked: build against the exact dependency versions already verified by
# `cargo test --workspace` (90/90 passing), never a silently newer
# resolution picked at image-build time.
RUN cargo build --release --locked --bin broauth-server -p broauth-server

FROM debian:bookworm-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251 AS runtime

# ca-certificates: broauth-server's `reqwest::Client` talks to signers over
# plain HTTP inside the compose network today, but a real multi-host
# deployment (docs/OPERATIONS.md) may put TLS in front of a signer, so the
# trust store is included rather than assumed unnecessary.
# netcat-openbsd: backs this image's own optional HEALTHCHECK below - there
# is no `/health` route in this codebase (confirmed by reading every route
# registration in src/routes/mod.rs; see docs/DEPLOYMENT.md Sec.4), so this
# is a bare TCP accept check, nothing more.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# Fixed uid (10001), matching dkg-setup.Dockerfile's own `broauth` user
# exactly: both containers mount the *same* named `/secrets` volume
# (docker-compose.yml), and whichever container's image first populates an
# empty named volume determines its on-disk ownership - a uid mismatch
# between the two images would leave the second container unable to write
# into a directory the first one's uid already owns.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin --uid 10001 broauth

COPY --from=builder /build/target/release/broauth-server /usr/local/bin/broauth-server

# LOGIN_PAGE_DIR: real, confirmed bug, not a hypothetical one - the
# previous version of this comment assumed the compile-time default
# (`concat!(env!("CARGO_MANIFEST_DIR"), "/../broauth-web/static")`, baked
# into the binary as the literal string
# `/build/crates/broauth-server/../broauth-web/static`) would resolve here
# "regardless of this stage's WORKDIR." It does not: POSIX resolves `..`
# by walking each path component in order, and the *builder* stage's
# `/build/crates/broauth-server` directory is never copied into this
# fresh runtime stage - only the one line below exists here. The kernel
# ENOENTs on that missing intermediate component before it ever reaches
# `..`, even though `/build/crates/broauth-web/static` genuinely exists
# right next to it - confirmed directly: `ls` on the canonical path
# succeeds in the running container, `ls` on the compiled literal path
# fails. `tower_http::ServeDir` turns that I/O error into a 404
# indistinguishable from the route not existing at all, which is exactly
# what shipped and went undetected (no test exercises `GET
# /v1/oidc/login` itself - only that `/authorize` redirects there).
# LOGIN_PAGE_DIR overrides `routes::login_page_dir()`'s compile-time
# default with this stage's real, COPY-verified path; native `cargo run`/
# `cargo test` leave it unset and keep using the default, since the
# sibling crate directory genuinely exists there.
COPY crates/broauth-web/static /build/crates/broauth-web/static
# Overwrite the committed bundle with the one just built from source. This
# COPY is what makes the image independent of the checked-in artifact.
COPY --from=wasm-builder /build/crates/broauth-web/static/pkg \
     /build/crates/broauth-web/static/pkg
ENV LOGIN_PAGE_DIR=/build/crates/broauth-web/static
RUN chown -R broauth:broauth /build

# Pre-create SECRETS_DIR (docker-compose.yml mounts a named volume here,
# shared with the dkg-setup one-shot container) owned by the non-root
# `broauth` user *before* that volume is first attached, for the same
# reason as broauth-signer.Dockerfile's /data: `config::load` needs to
# `fs::write` a freshly generated `opaque-server-config.age` into this
# directory on first boot, and a root-owned volume would refuse that write.
RUN mkdir -p /secrets && chown broauth:broauth /secrets
VOLUME ["/secrets"]

USER broauth

EXPOSE 8080

# Not an application-level health signal - see docs/DEPLOYMENT.md Sec.4's
# stated gap. This only proves the process is up and accepting TCP
# connections on BIND_ADDR's port, not that migrations/secrets loaded or
# that any signer is reachable.
HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=6 \
    CMD nc -z 127.0.0.1 8080 || exit 1

ENTRYPOINT ["/usr/local/bin/broauth-server"]

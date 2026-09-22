# syntax=docker/dockerfile:1.7
#
# dkg-setup: one-shot operator tool. Drives the real 3-round FROST DKG
# ceremony over HTTP against already-running broauth-signer processes and
# writes secrets/issuer-frost.json (docs/OPERATIONS.md Sec.1). Meant to
# run exactly once per group key; docker-compose.yml runs it as a
# `depends_on: condition: service_completed_successfully` gate in front of
# broauth-server, then it exits and stays exited.
#
# This binary lives in the broauth-server crate
# (crates/broauth-server/src/bin/dkg-setup.rs), not a separate crate.
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# SQLX_OFFLINE: dkg-setup shares the broauth-server package (see below), so
# the lib crate's sqlx::query! macros must type-check here too, against no
# live DB - see broauth-server.Dockerfile's matching comment for the full
# reasoning and the crates/broauth-server/.sqlx cache this depends on.
ENV SQLX_OFFLINE=true

RUN cargo build --release --locked --bin dkg-setup -p broauth-server

FROM debian:bookworm-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251 AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Same fixed uid as broauth-server.Dockerfile - see that file's comment.
# This container and broauth-server both mount the same named `/secrets`
# volume (dkg-setup writes issuer-frost.json into it; broauth-server later
# reads that file and writes its own opaque-server-config.age alongside
# it), so both images' `broauth` users must resolve to the same uid or
# whichever container's image populates the empty volume first locks the
# other out of writing to it.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin --uid 10001 broauth

COPY --from=builder /build/target/release/dkg-setup /usr/local/bin/dkg-setup
COPY docker/dkg-setup-entrypoint.sh /usr/local/bin/dkg-setup-entrypoint.sh
RUN chmod +x /usr/local/bin/dkg-setup-entrypoint.sh \
    && mkdir -p /secrets \
    && chown broauth:broauth /secrets

VOLUME ["/secrets"]
USER broauth

ENTRYPOINT ["/usr/local/bin/dkg-setup-entrypoint.sh"]

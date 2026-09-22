# syntax=docker/dockerfile:1.7
#
# Purpose-built minimal admin helper for the account-disable-bypass live
# verification: loads the admin credential/private key from the shared
# secrets volume *inside this container* and performs the real
# POST /v1/admin/users/{id}/disable call - the raw key material never
# leaves this container. Same builder/runtime/non-root convention as
# docker/broauth-server.Dockerfile and the admin-setup image.
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
ENV SQLX_OFFLINE=true
RUN cargo build --release --locked --bin admin-disable-user -p broauth-server

FROM debian:bookworm-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251 AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Same fixed uid (10001) as every other image sharing coordinator-secrets.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin --uid 10001 broauth

COPY --from=builder /build/target/release/admin-disable-user /usr/local/bin/admin-disable-user
RUN chmod +x /usr/local/bin/admin-disable-user

USER broauth
ENTRYPOINT ["/usr/local/bin/admin-disable-user"]

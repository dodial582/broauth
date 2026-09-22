# One Patroni-managed Postgres 18 node (docker-compose.pg-ha.yml).
#
# Patroni runs Postgres itself: bootstrap, streaming replication, synchronous
# standby selection, leader election through etcd, promotion and pg_rewind of
# a returning old primary. Packages come from the PGDG apt repository the
# official postgres:18 image already trusts, pinned for reproducible builds.
FROM postgres:18@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      patroni=4.1.5-1.pgdg13+1 \
      python3-etcd \
      python3-psycopg2 \
 && rm -rf /var/lib/apt/lists/*

COPY docker/patroni/patroni.yml /etc/patroni/patroni.yml
COPY --chmod=0755 docker/patroni/post-bootstrap.sh /usr/local/bin/broauth-post-bootstrap.sh

RUN mkdir -p /var/lib/postgresql/patroni \
 && chown -R postgres:postgres /var/lib/postgresql

USER postgres
EXPOSE 5432 8008
ENTRYPOINT ["patroni", "/etc/patroni/patroni.yml"]

#!/bin/sh
# Patroni's post_bootstrap hook: runs once, on the node that initialised the
# cluster, with a superuser connection string as $1. Replicas receive the
# result through replication, so this never runs twice.
set -eu
: "${BROAUTH_DB_PASSWORD:?BROAUTH_DB_PASSWORD must be set}"
psql "$1" -v ON_ERROR_STOP=1 -v app_password="$BROAUTH_DB_PASSWORD" <<'SQL'
CREATE ROLE broauth LOGIN PASSWORD :'app_password';
CREATE DATABASE broauth OWNER broauth;
SQL

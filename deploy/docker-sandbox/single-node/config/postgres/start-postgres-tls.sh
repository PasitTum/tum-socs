#!/bin/sh
# ==============================================================================
# TUM-OpenSIEM PostgreSQL 16 TLS Fail-Closed Entrypoint Wrapper
# Enforces mandatory SSL/TLS (TLSv1.2+) and applies strict 0600 permissions on
# server.key inside container-local storage (compatible with Windows & Linux hosts).
# ==============================================================================
set -eu

CERT_SRC="/certs"
SSL_DIR="/var/lib/postgresql/tum_ssl"

if [ ! -f "${CERT_SRC}/root-ca.pem" ] || [ ! -f "${CERT_SRC}/tum-app-db.pem" ] || [ ! -f "${CERT_SRC}/tum-app-db-key.pem" ]; then
  echo "[FATAL] Mandatory PostgreSQL TLS certificates not found in ${CERT_SRC}." >&2
  echo "        Generate certificates first: docker compose -f generate-certs.yml run --rm cert-generator" >&2
  exit 1
fi

mkdir -p "${SSL_DIR}"
cp "${CERT_SRC}/root-ca.pem" "${SSL_DIR}/root-ca.crt"
cp "${CERT_SRC}/tum-app-db.pem" "${SSL_DIR}/server.crt"
cp "${CERT_SRC}/tum-app-db-key.pem" "${SSL_DIR}/server.key"

chown -R postgres:postgres "${SSL_DIR}"
chmod 700 "${SSL_DIR}"
chmod 644 "${SSL_DIR}/root-ca.crt" "${SSL_DIR}/server.crt"
chmod 600 "${SSL_DIR}/server.key"

exec docker-entrypoint.sh postgres \
  -c ssl=on \
  -c ssl_cert_file="${SSL_DIR}/server.crt" \
  -c ssl_key_file="${SSL_DIR}/server.key" \
  -c ssl_ca_file="${SSL_DIR}/root-ca.crt" \
  -c ssl_min_protocol_version=TLSv1.2

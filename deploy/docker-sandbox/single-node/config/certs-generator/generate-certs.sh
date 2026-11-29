#!/bin/sh
# ==============================================================================
# TUM-OpenSIEM OpenSSL X.509 v3 PKI Generator (Audited OpenSSL Engine)
# Generates Root CA + signed SAN certificates for SIEM, PostgreSQL, Redis, Agent
# ==============================================================================
set -eu

CERT_DIR="/certificates"
CA_DAYS="${CA_DAYS:-3650}"
CERT_DAYS="${CERT_DAYS:-825}"
FORCE_REGENERATE="${FORCE_REGENERATE:-false}"
SIEM_EXTRA_SANS="${SIEM_EXTRA_SANS:-}"

mkdir -p "${CERT_DIR}"

if [ "${FORCE_REGENERATE}" != "true" ] \
  && [ -f "${CERT_DIR}/root-ca.pem" ] \
  && [ -f "${CERT_DIR}/tum-siem-server.pem" ] \
  && [ -f "${CERT_DIR}/tum-siem-server-key.pem" ] \
  && [ -f "${CERT_DIR}/tum-app-db.pem" ] \
  && [ -f "${CERT_DIR}/tum-app-db-key.pem" ] \
  && [ -f "${CERT_DIR}/tum-app-cache.pem" ] \
  && [ -f "${CERT_DIR}/tum-app-cache-key.pem" ]; then
  echo "[INFO] TUM-OpenSIEM SSL/TLS certificates already exist in ${CERT_DIR} (set FORCE_REGENERATE=true to rotate)."
  exit 0
fi

echo "[INFO] Installing OpenSSL in ephemeral generator container..."
apk add --no-cache openssl >/dev/null

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[1/5] Generating TUM-OpenSIEM Root CA (RSA-4096, SHA-256, ${CA_DAYS} days)..."
cat > "${TMP_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_ca
prompt = no

[req_distinguished_name]
C = TH
O = TUM Trust Security
OU = TUM-OpenSIEM PKI Authority
CN = TUM-OpenSIEM Root CA

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
EOF

openssl genrsa -out "${CERT_DIR}/root-ca.key" 4096 2>/dev/null
openssl req -x509 -new -nodes \
  -key "${CERT_DIR}/root-ca.key" \
  -sha256 -days "${CA_DAYS}" \
  -out "${CERT_DIR}/root-ca.pem" \
  -config "${TMP_DIR}/ca.cnf"

generate_node_cert() {
  NODE_NAME="$1"
  CN="$2"
  SAN_LIST="$3"
  EKU="$4"

  echo "  -> Signing certificate: ${NODE_NAME} (SAN: ${SAN_LIST})"
  cat > "${TMP_DIR}/${NODE_NAME}.cnf" <<EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = TH
O = TUM Trust Security
OU = TUM-OpenSIEM Node
CN = ${CN}

[v3_req]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = ${EKU}
subjectAltName = ${SAN_LIST}
EOF

  openssl genrsa -out "${CERT_DIR}/${NODE_NAME}-key.pem" 2048 2>/dev/null
  openssl req -new \
    -key "${CERT_DIR}/${NODE_NAME}-key.pem" \
    -out "${TMP_DIR}/${NODE_NAME}.csr" \
    -config "${TMP_DIR}/${NODE_NAME}.cnf"
  openssl x509 -req \
    -in "${TMP_DIR}/${NODE_NAME}.csr" \
    -CA "${CERT_DIR}/root-ca.pem" \
    -CAkey "${CERT_DIR}/root-ca.key" \
    -CAcreateserial \
    -out "${CERT_DIR}/${NODE_NAME}.pem" \
    -days "${CERT_DAYS}" \
    -sha256 \
    -extfile "${TMP_DIR}/${NODE_NAME}.cnf" \
    -extensions v3_req 2>/dev/null
}

SIEM_SANS="DNS:tum-siem-server,DNS:localhost,IP:127.0.0.1"
if [ -n "${SIEM_EXTRA_SANS}" ]; then
  SIEM_SANS="${SIEM_SANS},${SIEM_EXTRA_SANS}"
fi

echo "[2/5] Signing TUM-OpenSIEM Server HTTPS certificate..."
generate_node_cert "tum-siem-server" "tum-siem-server" "${SIEM_SANS}" "serverAuth,clientAuth"

echo "[3/5] Signing PostgreSQL Control-Plane DB TLS certificate..."
generate_node_cert "tum-app-db" "tum-app-db" "DNS:tum-app-db,DNS:localhost,IP:127.0.0.1" "serverAuth"

echo "[4/5] Signing Redis Cache TLS certificate..."
generate_node_cert "tum-app-cache" "tum-app-cache" "DNS:tum-app-cache,DNS:localhost,IP:127.0.0.1" "serverAuth"

echo "[5/5] Signing Endpoint Agent Client certificate..."
generate_node_cert "tum-agent-client" "tum-agent-client" "DNS:tum-agent-client,DNS:localhost,IP:127.0.0.1" "clientAuth"

rm -f "${CERT_DIR}/root-ca.srl"

# Verify every certificate cryptographically against Root CA (fail-closed)
echo "[VERIFY] Validating X.509 certificate chains against root-ca.pem..."
for node in tum-siem-server tum-app-db tum-app-cache tum-agent-client; do
  openssl verify -CAfile "${CERT_DIR}/root-ca.pem" "${CERT_DIR}/${node}.pem"
done

# Permissions: restrict private keys strictly; match container runtime UIDs where read directly on :ro mount.
chmod 644 "${CERT_DIR}"/*.pem
chmod 600 "${CERT_DIR}/root-ca.key" "${CERT_DIR}/tum-app-db-key.pem" "${CERT_DIR}/tum-agent-client-key.pem"
chown 1000:1000 "${CERT_DIR}/tum-siem-server-key.pem"
chmod 600 "${CERT_DIR}/tum-siem-server-key.pem"
# redis:7-alpine runs redis-server as redis (uid 999, gid 1000): only that account may read the cache key.
chown 999:1000 "${CERT_DIR}/tum-app-cache-key.pem"
chmod 600 "${CERT_DIR}/tum-app-cache-key.pem"
# Containers only need to traverse the bind-mounted directory to open known file names, not list it.
chmod 711 "${CERT_DIR}"

echo "[OK] TUM-OpenSIEM X.509 SSL/TLS PKI generated and verified in ${CERT_DIR}."

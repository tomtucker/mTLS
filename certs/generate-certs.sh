#!/bin/bash
# Usage:
#   bash generate-certs.sh              — full setup: CA + server + initial client
#   bash generate-certs.sh <name>       — add a new client cert signed by the existing CA
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
PASSWORD="changeme"
DAYS_CA=3650
DAYS_LEAF=365

generate_client() {
    local NAME="$1"
    local PFX="$DIR/${NAME}.pfx"

    if [ ! -f "$DIR/ca.crt" ] || [ ! -f "$DIR/ca.key" ]; then
        echo "Error: CA not found in $DIR. Run without arguments first to do full setup." >&2
        exit 1
    fi

    echo "==> Generating client certificate: $NAME..."
    openssl genrsa -out "$DIR/${NAME}.key" 2048 2>/dev/null
    openssl req -new \
        -key "$DIR/${NAME}.key" \
        -out "$DIR/${NAME}.csr" \
        -subj "/CN=${NAME}/O=mTLS POC Client/C=US"

    # extendedKeyUsage=clientAuth restricts this cert to client authentication only.
    # Modern TLS stacks reject client certs that omit this or set it to serverAuth.
    printf "extendedKeyUsage=clientAuth\n" > "$DIR/${NAME}.ext"

    openssl x509 -req -days $DAYS_LEAF \
        -in "$DIR/${NAME}.csr" \
        -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
        -extfile "$DIR/${NAME}.ext" \
        -out "$DIR/${NAME}.crt" 2>/dev/null

    # Bundle the cert and private key into a PKCS#12 (.pfx) file. .NET's X509Certificate2
    # loads from PFX because it needs both the cert and the key in a single file.
    openssl pkcs12 -export \
        -inkey "$DIR/${NAME}.key" \
        -in "$DIR/${NAME}.crt" \
        -out "$PFX" \
        -passout "pass:$PASSWORD"

    rm -f "$DIR/${NAME}.csr" "$DIR/${NAME}.ext"

    THUMBPRINT=$(openssl x509 -in "$DIR/${NAME}.crt" -fingerprint -sha1 -noout | sed 's/.*=//' | tr -d ':')
    echo "  ${NAME}.pfx  — Client cert + key  (password: $PASSWORD)"
    echo ""
    echo "  Add to AllowedClients in MtlsServer/appsettings.json:"
    echo "  { \"Name\": \"${NAME}\", \"Thumbprint\": \"${THUMBPRINT}\" }"
}

# --- Add a single named client and exit ---
if [ $# -ge 1 ]; then
    generate_client "$1"
    exit 0
fi

# --- Full setup: CA + server + initial client ---

if [ -f "$DIR/ca.crt" ]; then
    echo "Error: CA already exists in $DIR." >&2
    echo "  To add a new client:      bash generate-certs.sh <name>" >&2
    echo "  To start over (destroys all existing certs):  rm $DIR/ca.* $DIR/*.pfx $DIR/*.crt $DIR/*.key && bash generate-certs.sh" >&2
    exit 1
fi

echo "==> Generating CA..."
openssl genrsa -out "$DIR/ca.key" 4096 2>/dev/null
openssl req -new -x509 -days $DAYS_CA \
    -key "$DIR/ca.key" \
    -out "$DIR/ca.crt" \
    -subj "/CN=mTLS-POC-CA/O=mTLS POC/C=US"

echo "==> Generating server certificate..."
openssl genrsa -out "$DIR/server.key" 2048 2>/dev/null
openssl req -new \
    -key "$DIR/server.key" \
    -out "$DIR/server.csr" \
    -subj "/CN=localhost/O=mTLS POC Server/C=US"

# SAN (Subject Alternative Name) is required — modern TLS clients ignore the CN field
# and validate the hostname against SANs only. extendedKeyUsage=serverAuth restricts
# this cert to server authentication, mirroring clientAuth on the client side.
cat > "$DIR/server.ext" <<EOF
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF

openssl x509 -req -days $DAYS_LEAF \
    -in "$DIR/server.csr" \
    -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
    -extfile "$DIR/server.ext" \
    -out "$DIR/server.crt" 2>/dev/null

# Bundle cert and private key into PKCS#12 (.pfx) for .NET to load as X509Certificate2.
openssl pkcs12 -export \
    -inkey "$DIR/server.key" \
    -in "$DIR/server.crt" \
    -out "$DIR/server.pfx" \
    -passout "pass:$PASSWORD"

rm -f "$DIR/server.csr" "$DIR/server.ext"

echo ""
echo "Certificates written to $DIR:"
echo "  ca.crt      — Root CA (used to validate both sides)"
echo "  server.pfx  — Server cert + key  (password: $PASSWORD)"

generate_client "client"

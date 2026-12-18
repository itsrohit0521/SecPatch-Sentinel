#!/bin/bash
# =============================================================================
# Generate Self-Signed TLS Certificates for Local Docker Testing
# DO NOT USE SELF-SIGNED CERTIFICATES IN PRODUCTION
# In production, mount trusted CA certificates or Let's Encrypt certificates.
# =============================================================================
set -e
CERTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ ! -f "$CERTS_DIR/server.key" ] || [ ! -f "$CERTS_DIR/server.crt" ]; then
    echo "[+] Generating 2048-bit RSA self-signed SSL/TLS key and certificate..."
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
        -keyout "$CERTS_DIR/server.key" \
        -out "$CERTS_DIR/server.crt" \
        -subj "/C=US/ST=Security/L=Operations/O=SecPatch Sentinel/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,DNS:secpatch.local,IP:127.0.0.1"
    chmod 600 "$CERTS_DIR/server.key"
    chmod 644 "$CERTS_DIR/server.crt"
    echo "[+] Generated $CERTS_DIR/server.key and $CERTS_DIR/server.crt"
else
    echo "[+] Certificates already exist in $CERTS_DIR."
fi

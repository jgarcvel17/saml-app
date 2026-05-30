#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════
# entrypoint.sh — Docker container entrypoint
# Runs before Gunicorn starts:
#   1. Generates SP X.509 certificates (if missing)
#   2. Injects IdP configuration from env vars into settings.json
# ════════════════════════════════════════════════════════════════════════════
set -e

CERTS_DIR="/app/saml/certs"

# ── 1. Generate SP certificates ──────────────────────────────────────────────
if [ ! -f "${CERTS_DIR}/sp.crt" ] || [ ! -f "${CERTS_DIR}/sp.key" ]; then
    echo "🔐 Generating SP X.509 self-signed certificate..."
    openssl req -new -x509 \
        -days 3650 \
        -nodes \
        -newkey rsa:2048 \
        -out "${CERTS_DIR}/sp.crt" \
        -keyout "${CERTS_DIR}/sp.key" \
        -subj "/C=ES/ST=Madrid/L=Madrid/O=SAML Demo SP/OU=IT/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        2>/dev/null
    chmod 600 "${CERTS_DIR}/sp.key"
    chmod 644 "${CERTS_DIR}/sp.crt"
    echo "✅ SP certificate generated at ${CERTS_DIR}/"
else
    echo "✅ SP certificate already exists — skipping generation."
fi

# ── 2. Inject IdP settings from environment variables ────────────────────────
echo "⚙️  Applying IdP configuration from environment variables..."
python3 /app/update_settings.py

# ── 3. Print SP metadata URL for reference ───────────────────────────────────
echo ""
echo "═══════════════════════════════════════════════════"
echo "  SAML SP is starting"
echo "  Metadata URL : https://localhost:8080/saml/metadata"
echo "  ACS URL      : https://localhost:8080/saml/acs"
echo "  Login URL    : https://localhost:8080/login"
echo "═══════════════════════════════════════════════════"
echo ""

# ── 4. Start the app ──────────────────────────────────────────────────────────
exec "$@"

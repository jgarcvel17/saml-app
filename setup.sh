#!/bin/bash
# ════════════════════════════════════════════════════════════════════════════
# setup.sh — One-time local setup script
# Run this ONCE before docker-compose up --build
# Generates the self-signed TLS certificate for the nginx proxy (HTTPS)
# ════════════════════════════════════════════════════════════════════════════
set -e

CERTS_DIR="./nginx/certs"

echo ""
echo "╔══════════════════════════════════════════════════╗"
echo "║      SAML Demo App — Initial Setup               ║"
echo "╚══════════════════════════════════════════════════╝"
echo ""

# ── 1. Check dependencies ────────────────────────────────────────────────────
if ! command -v openssl &> /dev/null; then
    echo "❌ openssl is required but not found. Please install it first."
    exit 1
fi
if ! command -v docker &> /dev/null; then
    echo "❌ docker is required but not found. Please install Docker first."
    exit 1
fi

# ── 2. Generate nginx SSL certificate ────────────────────────────────────────
echo "🔐 Generating self-signed TLS certificate for nginx (localhost)..."
mkdir -p "${CERTS_DIR}"

openssl req -x509 \
    -nodes \
    -days 825 \
    -newkey rsa:2048 \
    -keyout "${CERTS_DIR}/nginx.key" \
    -out "${CERTS_DIR}/nginx.crt" \
    -subj "/C=ES/ST=Madrid/L=Madrid/O=SAML Demo/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    2>/dev/null

chmod 600 "${CERTS_DIR}/nginx.key"
chmod 644 "${CERTS_DIR}/nginx.crt"
echo "   ✅ Certificate: ${CERTS_DIR}/nginx.crt"
echo "   ✅ Private key: ${CERTS_DIR}/nginx.key"

# ── 3. Create .env file from example if not present ──────────────────────────
if [ ! -f ".env" ]; then
    echo ""
    echo "📋 Creating .env file from .env.example..."
    cp .env.example .env
    echo "   ✅ .env created — fill in your Entra ID values before starting"
fi

# ── 4. Summary ───────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════╗"
echo "║  Setup complete!                                 ║"
echo "╠══════════════════════════════════════════════════╣"
echo "║  Next steps:                                     ║"
echo "║  1. Register the app in Microsoft Entra ID       ║"
echo "║  2. Fill in Entra ID values in .env              ║"
echo "║  3. Run: docker-compose up --build               ║"
echo "║  4. Open: https://localhost:8080                 ║"
echo "║     (accept the self-signed cert warning)        ║"
echo "╚══════════════════════════════════════════════════╝"
echo ""

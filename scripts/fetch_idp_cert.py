#!/usr/bin/env python3
"""
fetch_idp_cert.py
-----------------
Fetches the active signing certificate(s) directly from the Entra ID
federation metadata endpoint — the authoritative source of truth.

Compares them with the certificate currently in .env / settings.json
and updates .env with the correct one.

Usage:
    python3 scripts/fetch_idp_cert.py
"""

import json
import os
import re
import sys
import urllib.request
import urllib.error

# ── Paths ────────────────────────────────────────────────────────────────────
ROOT         = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS_FILE = os.path.join(ROOT, "app", "saml", "settings.json")
ENV_FILE      = os.path.join(ROOT, ".env")


def read_current_cert() -> str:
    """Read the IdP cert currently stored in settings.json."""
    try:
        with open(SETTINGS_FILE) as f:
            s = json.load(f)
        return s.get("idp", {}).get("x509cert", "")
    except Exception as e:
        print(f"⚠️  Could not read settings.json: {e}")
        return ""


def fetch_metadata(tenant_id: str) -> str:
    """Download the Entra ID federation metadata XML."""
    url = (
        f"https://login.microsoftonline.com/{tenant_id}"
        f"/federationmetadata/2007-06/federationmetadata.xml"
    )
    print(f"\n🌐 Fetching federation metadata from:\n   {url}\n")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "saml-cert-helper/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        print(f"❌ HTTP {e.code}: {e.reason}")
        print("   Make sure the Tenant ID is correct.")
        sys.exit(1)
    except urllib.error.URLError as e:
        print(f"❌ Network error: {e.reason}")
        sys.exit(1)


def extract_certs(metadata_xml: str) -> list[str]:
    """Extract all X509Certificate values from the metadata XML."""
    raw = re.findall(
        r"<X509Certificate>(.*?)</X509Certificate>",
        metadata_xml,
        re.DOTALL,
    )
    # Normalise: strip whitespace and line breaks
    return [c.replace("\n", "").replace("\r", "").replace(" ", "") for c in raw]


def update_env(cert: str) -> None:
    """Replace IDP_X509CERT in .env with the correct certificate."""
    if not os.path.exists(ENV_FILE):
        print(f"⚠️  .env file not found at {ENV_FILE}")
        print("    Create it from env.example and add the cert manually.")
        return

    with open(ENV_FILE) as f:
        content = f.read()

    if "IDP_X509CERT=" in content:
        content = re.sub(r"IDP_X509CERT=.*", f"IDP_X509CERT={cert}", content)
    else:
        content += f"\nIDP_X509CERT={cert}\n"

    with open(ENV_FILE, "w") as f:
        f.write(content)

    print(f"✅ .env updated with the correct certificate.")


def main() -> None:
    print("╔══════════════════════════════════════════════════════╗")
    print("║   Entra ID Certificate Fetcher & Verifier            ║")
    print("╚══════════════════════════════════════════════════════╝")

    # ── Read Tenant ID ────────────────────────────────────────────────────
    tenant_id = input("\n📋 Enter your Entra ID Tenant ID: ").strip()
    if not tenant_id:
        print("❌ Tenant ID cannot be empty.")
        sys.exit(1)

    # ── Fetch metadata ────────────────────────────────────────────────────
    xml = fetch_metadata(tenant_id)
    certs = extract_certs(xml)

    if not certs:
        print("❌ No certificates found in the federation metadata.")
        print("   Verify the Tenant ID is correct.")
        sys.exit(1)

    # Remove duplicates preserving order
    seen = set()
    unique_certs = []
    for c in certs:
        if c not in seen:
            seen.add(c)
            unique_certs.append(c)

    print(f"✅ Found {len(unique_certs)} unique certificate(s) in metadata:\n")

    # ── Compare with current cert ─────────────────────────────────────────
    current = read_current_cert()

    for i, cert in enumerate(unique_certs):
        match = "✅ MATCH" if cert == current else "❌ MISMATCH"
        print(f"  Cert {i + 1}: {len(cert)} chars  ← {match} with settings.json")
        print(f"    First 60: {cert[:60]}")
        print(f"    Last  20: {cert[-20:]}\n")

    if len(unique_certs) == 1:
        chosen = unique_certs[0]
        if chosen == current:
            print("━" * 56)
            print("⚠️  The certificate already matches — the issue may be")
            print("   something else (see suggestions below).")
        else:
            print("━" * 56)
            print("🔧 Updating .env with the certificate from Entra ID metadata...")
            update_env(chosen)
    else:
        print("━" * 56)
        print("Multiple certificates found. Select which one to use:")
        for i, cert in enumerate(unique_certs):
            print(f"  [{i + 1}] Cert {i + 1}")
        try:
            choice = int(input("\nEnter number: ").strip()) - 1
            chosen = unique_certs[choice]
        except (ValueError, IndexError):
            print("❌ Invalid selection.")
            sys.exit(1)
        update_env(chosen)

    print("\n╔══════════════════════════════════════════════════════╗")
    print("║  Next step: restart the containers                   ║")
    print("║    docker-compose up --build                         ║")
    print("╚══════════════════════════════════════════════════════╝\n")

    if current == (chosen if "chosen" in dir() else unique_certs[0]):
        print("🔍 Since the cert already matched, also check:")
        print("   1. The cert in .env has NO spaces or line breaks")
        print("   2. The Tenant ID in IDP_ENTITY_ID and IDP_SSO_URL is correct")
        print("   3. Try: python3 scripts/diagnose_saml.py (see below)")


if __name__ == "__main__":
    main()

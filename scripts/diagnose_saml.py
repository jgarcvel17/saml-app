#!/usr/bin/env python3
"""
diagnose_saml.py
----------------
Decodes the base64 SAMLResponse from the logs and extracts the
embedded X509Certificate used by Entra ID to sign it.
Compares it with the certificate currently in settings.json.

Usage:
    python3 scripts/diagnose_saml.py

When prompted, paste the full SAMLResponse base64 string from the app logs.
"""

import base64
import json
import os
import re
import sys
import zlib

ROOT          = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS_FILE = os.path.join(ROOT, "app", "saml", "settings.json")


def decode_saml_response(b64: str) -> str:
    """Decode a base64-encoded SAMLResponse (POST binding — not deflated)."""
    # Fix padding
    b64 = b64.strip()
    missing = len(b64) % 4
    if missing:
        b64 += "=" * (4 - missing)
    raw = base64.b64decode(b64)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        # Try decompressing (Redirect binding uses deflate)
        return zlib.decompress(raw, -15).decode("utf-8")


def extract_cert_from_response(xml: str) -> list[str]:
    """Extract X509Certificate values embedded in the SAMLResponse XML."""
    certs = re.findall(
        r"<(?:[^:]+:)?X509Certificate>(.*?)</(?:[^:]+:)?X509Certificate>",
        xml,
        re.DOTALL,
    )
    return [c.replace("\n", "").replace("\r", "").replace(" ", "") for c in certs]


def read_settings_cert() -> str:
    with open(SETTINGS_FILE) as f:
        s = json.load(f)
    return s.get("idp", {}).get("x509cert", "")


def main() -> None:
    print("╔══════════════════════════════════════════════════════╗")
    print("║   SAML Response Diagnostic Tool                      ║")
    print("╚══════════════════════════════════════════════════════╝")
    print()
    print("Paste the full SAMLResponse base64 string from the app logs.")
    print("(Find it in the log line starting with 'SAMLResponse :')")
    print("Press ENTER twice when done:\n")

    lines = []
    while True:
        line = input()
        if line == "" and lines:
            break
        lines.append(line)

    b64 = "".join(lines).strip()
    if not b64:
        print("❌ No input provided.")
        sys.exit(1)

    # ── Decode ────────────────────────────────────────────────────────────
    try:
        xml = decode_saml_response(b64)
    except Exception as e:
        print(f"❌ Could not decode SAMLResponse: {e}")
        sys.exit(1)

    print(f"\n✅ Decoded SAMLResponse ({len(xml)} chars)\n")

    # ── Show destination ──────────────────────────────────────────────────
    dest = re.search(r'Destination="([^"]+)"', xml)
    if dest:
        print(f"📍 Destination: {dest.group(1)}")

    issuer = re.search(r"<(?:[^:]+:)?Issuer[^>]*>(.*?)</(?:[^:]+:)?Issuer>", xml)
    if issuer:
        print(f"📍 Issuer (IdP): {issuer.group(1)}")

    status = re.search(r'StatusCode Value="([^"]+)"', xml)
    if status:
        print(f"📍 Status: {status.group(1)}")

    print()

    # ── Extract embedded certs ────────────────────────────────────────────
    embedded = extract_cert_from_response(xml)
    if not embedded:
        print("⚠️  No X509Certificate found embedded in the SAMLResponse.")
        print("   Entra ID may be using a certificate from its metadata endpoint.")
        print("   Run: python3 scripts/fetch_idp_cert.py")
        sys.exit(0)

    current = read_settings_cert()

    print(f"🔑 Found {len(embedded)} certificate(s) embedded in the SAMLResponse:\n")
    for i, cert in enumerate(embedded):
        match = cert == current
        status_icon = "✅ MATCHES settings.json" if match else "❌ DOES NOT MATCH settings.json"
        print(f"  Cert {i + 1}: {len(cert)} chars  ← {status_icon}")
        print(f"    First 80: {cert[:80]}")
        print(f"    Last  20: {cert[-20:]}\n")

    if not any(c == current for c in embedded):
        print("━" * 56)
        print("🔴 DIAGNOSIS: Certificate mismatch confirmed.")
        print("   The cert in settings.json is different from the one")
        print("   Entra ID is using to sign the SAMLResponse.\n")
        print("   FIX: Run this to get the correct certificate:")
        print("   python3 scripts/fetch_idp_cert.py\n")

        # Offer to auto-fix
        fix = input("   Or update settings.json NOW with the embedded cert? [y/N]: ").strip().lower()
        if fix == "y":
            # Pick the first embedded cert
            correct_cert = embedded[0]
            with open(SETTINGS_FILE) as f:
                settings = json.load(f)
            settings["idp"]["x509cert"] = correct_cert
            with open(SETTINGS_FILE, "w") as f:
                json.dump(settings, f, indent=4)
            print("\n✅ settings.json updated with embedded certificate.")
            print("   Run: docker-compose up --build")
    else:
        print("━" * 56)
        print("✅ Certificate matches — signature mismatch has another cause.")
        print("   Possible causes:")
        print("   1. Clock skew between server and Entra ID")
        print("   2. The SAMLResponse was tampered in transit (unusual)")
        print("   3. xmlsec1 library version issue")
        print("\n   Try setting 'strict': false in settings.json temporarily")
        print("   to isolate whether it's a time/condition validation issue.")


if __name__ == "__main__":
    main()

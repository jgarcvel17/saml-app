#!/usr/bin/env python3
"""
update_settings.py
------------------
Reads Entra ID configuration from environment variables and writes them
into app/saml/settings.json at container startup.

Required environment variables:
  IDP_ENTITY_ID   — https://sts.windows.net/<tenant-id>/
  IDP_SSO_URL     — https://login.microsoftonline.com/<tenant-id>/saml2
  IDP_SLO_URL     — https://login.microsoftonline.com/<tenant-id>/saml2  (same in Entra ID)
  IDP_X509CERT    — Base-64 encoded X.509 certificate (no headers, no line-breaks)

Optional:
  SP_ENTITY_ID    — default: https://localhost:8080/saml/metadata
  SP_ACS_URL      — default: https://localhost:8080/saml/acs
  SP_SLO_URL      — default: https://localhost:8080/saml/slo
"""

import json
import os
import sys

SETTINGS_FILE = os.path.join(os.path.dirname(__file__), "saml", "settings.json")

REQUIRED_IDP_VARS = ["IDP_ENTITY_ID", "IDP_SSO_URL", "IDP_X509CERT"]


def check_env() -> bool:
    """Return True if all required IdP variables are set and non-placeholder."""
    missing = []
    for var in REQUIRED_IDP_VARS:
        val = os.environ.get(var, "")
        if not val or val.startswith("REPLACE_"):
            missing.append(var)
    if missing:
        print(
            f"⚠️  Missing or placeholder IdP env vars: {', '.join(missing)}\n"
            "   The app will start but SAML login will NOT work until these are set.\n"
            "   Edit your .env file and restart the containers.",
            file=sys.stderr,
        )
        return False
    return True


def update_settings() -> None:
    with open(SETTINGS_FILE, "r") as f:
        settings = json.load(f)

    # ── IdP section ──────────────────────────────────────────────────────
    idp_entity_id = os.environ.get("IDP_ENTITY_ID", "")
    idp_sso_url   = os.environ.get("IDP_SSO_URL", "")
    idp_slo_url   = os.environ.get("IDP_SLO_URL", idp_sso_url)  # Entra ID uses same URL
    idp_cert      = os.environ.get("IDP_X509CERT", "")

    if idp_entity_id:
        settings["idp"]["entityId"] = idp_entity_id
    if idp_sso_url:
        settings["idp"]["singleSignOnService"]["url"] = idp_sso_url
    if idp_slo_url:
        settings["idp"]["singleLogoutService"]["url"] = idp_slo_url
    if idp_cert:
        # Strip PEM headers/footers and whitespace if user pasted them
        cert = (
            idp_cert
            .replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", "")
            .replace("\n", "")
            .replace("\r", "")
            .strip()
        )
        settings["idp"]["x509cert"] = cert

    # ── SP section (optional overrides) ──────────────────────────────────
    sp_entity_id = os.environ.get("SP_ENTITY_ID", "")
    sp_acs_url   = os.environ.get("SP_ACS_URL", "")
    sp_slo_url   = os.environ.get("SP_SLO_URL", "")

    if sp_entity_id:
        settings["sp"]["entityId"] = sp_entity_id
    if sp_acs_url:
        settings["sp"]["assertionConsumerService"]["url"] = sp_acs_url
    if sp_slo_url:
        settings["sp"]["singleLogoutService"]["url"] = sp_slo_url

    with open(SETTINGS_FILE, "w") as f:
        json.dump(settings, f, indent=4)

    print("✅ settings.json updated from environment variables.")


if __name__ == "__main__":
    check_env()
    update_settings()

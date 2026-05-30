import os
import json
import logging
from functools import wraps
from flask import (
    Flask, request, redirect, url_for,
    session, render_template, make_response
)
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from werkzeug.middleware.proxy_fix import ProxyFix

# ── Logging ────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

# ── App setup ───────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key-in-production")

# Trust proxy headers set by nginx (X-Forwarded-Proto, X-Forwarded-For, Host)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1, x_for=1)

# Path to the SAML configuration directory
SAML_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "saml")

# ── Entra ID UPN attribute names (multiple variants for robustness) ─────────
UPN_CLAIM_NAMES = [
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
    "http://schemas.microsoft.com/identity/claims/upn",
    "http://schemas.xmlsoap.org/claims/UPN",
    "upn",
]


# ── SAML helpers ────────────────────────────────────────────────────────────
def _prepare_flask_request(req):
    """
    Convert a Flask request object into the dictionary format
    expected by python3-saml.

    IMPORTANT — port handling:
    python3-saml's get_self_host() strips the port from http_host and then
    re-appends server_port separately to build the ACS URL.
    If server_port comes from WSGI's SERVER_PORT it will be the *internal*
    Gunicorn port (5000), producing a broken URL like https://localhost:8080:5000/saml/acs.
    Fix: always derive server_port from the Host header so both values agree.
    """
    host = req.host  # e.g. "localhost:8080"
    if ":" in host:
        # Extract the external port from the Host header (set by nginx)
        server_port = host.rsplit(":", 1)[1]   # "8080"
    else:
        server_port = "443" if req.scheme == "https" else "80"

    return {
        "https":        "on" if req.scheme == "https" else "off",
        "http_host":    host,
        "server_port":  server_port,           # matches the port in http_host
        "script_name":  req.path,
        "get_data":     req.args.copy(),
        "post_data":    req.form.copy(),
        "query_string": req.query_string,
    }


def _init_saml_auth(req):
    """Initialise python3-saml Auth object from a Flask request."""
    saml_req = _prepare_flask_request(req)
    return OneLogin_Saml2_Auth(saml_req, custom_base_path=SAML_PATH)


# ── Auth decorator ──────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "saml_user" not in session:
            logger.info("Unauthenticated access to %s – redirecting to login", request.path)
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


# ── Routes ──────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    """Root: redirect to dashboard if logged in, otherwise show login page."""
    if "saml_user" in session:
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/login")
def login():
    """
    SP-Initiated SSO.
    Builds a SAMLRequest and redirects the browser to Entra ID.

    We explicitly set return_to=dashboard so that python3-saml uses
    that as the RelayState. Without this, python3-saml defaults to the
    current URL (/login?username=...&password=...) which causes the ACS
    handler to redirect back to /login, creating an infinite loop.
    """
    auth = _init_saml_auth(request)
    # Force RelayState to the dashboard URL so ACS redirects there after login
    return_to = url_for("dashboard", _external=True)
    sso_url = auth.login(return_to=return_to)
    logger.info("Initiating SAML SSO – redirecting to IdP: %s", sso_url[:80])
    return redirect(sso_url)


@app.route("/saml/acs", methods=["POST"])
def saml_acs():
    """
    Assertion Consumer Service (ACS).
    Receives the SAMLResponse from Entra ID via HTTP-POST binding,
    validates the signature, extracts attributes and creates a local session.
    """
    auth = _init_saml_auth(request)
    auth.process_response()

    errors = auth.get_errors()
    if errors:
        reason = auth.get_last_error_reason()
        logger.error("══ SAML ACS ERROR ════════════════════════════")
        logger.error("Errors       : %s", errors)
        logger.error("Last reason  : %s", reason)
        logger.error("SAMLResponse : %s", request.form.get("SAMLResponse", "")[:200])
        logger.error("═════════════════════════════════════════════")
        return render_template("error.html", errors=errors, reason=reason), 400

    if not auth.is_authenticated():
        logger.warning("SAML authentication failed – not authenticated")
        return render_template(
            "error.html",
            errors=["Authentication failed"],
            reason="The IdP did not authenticate the user.",
        ), 401

    # ── Extract UPN from SAML attributes ──────────────────────────────────
    attributes = auth.get_attributes()
    logger.info("SAML attributes received: %s", list(attributes.keys()))

    upn = None
    for claim in UPN_CLAIM_NAMES:
        if claim in attributes and attributes[claim]:
            upn = attributes[claim][0]
            break

    # Fallback: use NameID (usually the UPN in Entra ID)
    if not upn:
        upn = auth.get_nameid()
        logger.info("UPN not found in attributes, falling back to NameID: %s", upn)

    # ── Store session data ─────────────────────────────────────────────────
    session.clear()
    session["saml_user"]          = upn
    session["saml_nameid"]        = auth.get_nameid()
    session["saml_nameid_format"] = auth.get_nameid_format()
    session["saml_session_index"] = auth.get_session_index()
    logger.info("Session created for user: %s", upn)

    # ── Honour RelayState (original URL) ──────────────────────────────────
    relay_state = request.form.get("RelayState", "")
    if relay_state and not relay_state.endswith(url_for("saml_acs")):
        return redirect(relay_state)
    return redirect(url_for("dashboard"))


@app.route("/saml/metadata")
def saml_metadata():
    """
    SP Metadata endpoint.
    Returns the XML metadata document that Entra ID needs to register this SP.
    """
    auth = _init_saml_auth(request)
    settings = auth.get_settings()
    metadata = settings.get_sp_metadata()

    errors = settings.validate_metadata(metadata)
    if errors:
        logger.error("SP metadata validation errors: %s", errors)
        return "<br>".join(errors), 500

    resp = make_response(metadata, 200)
    resp.headers["Content-Type"] = "text/xml; charset=utf-8"
    return resp


@app.route("/saml/slo")
def saml_slo():
    """
    Single Log-Out (SLO) endpoint.
    Initiates or processes a SAML Logout request/response.
    """
    auth = _init_saml_auth(request)

    # Capture session values before clearing
    name_id        = session.get("saml_nameid")
    name_id_format = session.get("saml_nameid_format")
    session_index  = session.get("saml_session_index")

    session.clear()

    slo_url = auth.logout(
        name_id=name_id,
        session_index=session_index,
        nq=name_id_format,
    )
    logger.info("SLO initiated – redirecting to IdP: %s", slo_url[:80])
    return redirect(slo_url)


@app.route("/dashboard")
@login_required
def dashboard():
    """Protected page — displays the authenticated user's UPN."""
    upn = session.get("saml_user", "Unknown")
    return render_template("dashboard.html", upn=upn)


@app.route("/logout")
def logout():
    """Local session logout (does NOT propagate to the IdP)."""
    session.clear()
    return redirect(url_for("index"))


# ── Entry point (development only) ──────────────────────────────────────────
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)

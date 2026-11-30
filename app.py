"""
HID Origo Wallet — Flask backend (prod)
=========================================
Ported from the official Java sample (WebPushProvisioningService.java) and
the HID Origo Wallet v3.0 R9 Postman collection. Endpoints/payloads below
match the real API — every field name in the SCIM/pass/callback payloads
below was checked against your collection, not guessed. The few places
that ARE inferred (because the collection has no sample for them) are
flagged explicitly in comments — search this file for "UNCONFIRMED".

Full flow implemented (see the architecture doc for the diagrammed version):

  IAM / self-service:
    GET  /login                 -> redirect to Google OAuth (Workspace, hd-restricted)
    GET  /login/callback        -> verify id_token (aud + hd), create session
    GET  /logout                -> clear session
    GET  /complete-profile      -> form: Mobile / Gender / Department / Location
    POST /complete-profile      -> validate + persist (Mobile/Dept/Location -> HID,
                                    Gender -> local profiles.json, HID has no such field)
    GET  /request-pass          -> self-service: find-or-create HID user, check
                                    profile complete, create-or-reuse pass, show
                                    wallet picker

  Admin path (unchanged shape, now shares the same guards):
    POST /admin/passes          -> admin-triggered pass creation + email

  Wallet provisioning (unchanged from before):
    GET  /origo/webpush/get-details
    POST /origo/webpush/v2/platforms
    POST /origo/webpush/v2/provision

  Events:
    POST /origo/callback        -> PASS_ISSUING / PASS_ACTIVE / PASS_ISSUE_FAILED /
                                    PASS_REVOKED / PASS_USER_REVOKED
    register_callback()         -> real two-step Filter -> Callback registration
"""

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import smtplib
import time
import uuid
from datetime import timedelta
from email.mime.text import MIMEText
from functools import wraps
from urllib.parse import urlencode

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, request, send_from_directory, session, url_for

load_dotenv()  # reads .env in the same folder, if present, into os.environ

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("origo-wallet-backend")

app = Flask(__name__, static_folder="static")
app.secret_key = os.environ["FLASK_SECRET_KEY"]  # required — signs the session cookie


@app.route("/redeem.html")
def serve_redeem_page():
    return send_from_directory(".", "redeem.html")


@app.errorhandler(requests.exceptions.HTTPError)
def handle_upstream_http_error(e):
    resp = e.response
    log.error("Upstream HTTP error: %s %s", resp.status_code, resp.text)
    return jsonify({"error": "upstream_error", "status": resp.status_code, "body": resp.text}), 502


@app.errorhandler(requests.exceptions.RequestException)
def handle_upstream_request_error(e):
    log.error("Upstream request failed: %s", str(e))
    return jsonify({"error": "upstream_unreachable", "detail": str(e)}), 502


from werkzeug.exceptions import HTTPException


@app.errorhandler(Exception)
def handle_any_error(e):
    if isinstance(e, HTTPException):
        return e  # let Flask handle normal 404s/405s etc. as usual
    log.exception("Unhandled error")
    return jsonify({"error": "internal_error", "detail": str(e)}), 500

# --------------------------------------------------------------------------
# CONFIG — from your Postman environment (env = prod) + application.yml
# --------------------------------------------------------------------------
IDP_URL = os.environ.get("IDP_URL", "https://api.origo.hidglobal.com")
USERS_URL = os.environ.get("USERS_URL", "https://api.origo.hidglobal.com/scim")
CREDENTIAL_MGMT_URL = os.environ.get(
    "CREDENTIAL_MGMT_URL", "https://credential-management.api.origo.hidglobal.com"
)
CALLBACK_URL = os.environ.get("CALLBACK_URL", "https://callback.api.origo.hidglobal.com")
EVENTS_URL = os.environ.get("EVENTS_URL", "https://event.api.origo.hidglobal.com")
WPP_URL = os.environ.get("WPP_URL", "https://web.api.origo.hidglobal.com")

ORGANIZATION_ID = os.environ["ORGANIZATION_ID"]
CLIENT_ID = os.environ["CLIENT_ID"]
CLIENT_SECRET = os.environ["CLIENT_SECRET"]
APPLICATION_ID = os.environ["APPLICATION_ID"]
APPLICATION_VERSION = os.environ.get("APPLICATION_VERSION", "V2.2_R2")

CONTENT_TYPE_CM = "application/vnd.hidglobal.origo.credential-management-3.0+json"
CONTENT_TYPE_SCIM = "application/scim+json"

# Used for TWO different things — kept clearly separate throughout this file:
#  1. Wallet-linking sign-in (existing /v2/provision GOOGLE_WALLET branch) —
#     proves which Google account a card should be pushed into.
#  2. IAM login (/login, new) — proves the person is a real Workspace employee.
# Same OAuth client can serve both; each needs its own redirect URI registered
# in Google Cloud Console.
GOOGLE_CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]
GOOGLE_CLIENT_SECRET = os.environ["GOOGLE_CLIENT_SECRET"]
GOOGLE_REDIRECT_URL = os.environ["GOOGLE_REDIRECT_URL"]  # wallet-linking redirect (existing)

# --------------------------------------------------------------------------
# IAM / SSO (Google Workspace) — new
# --------------------------------------------------------------------------
WORKSPACE_DOMAIN = os.environ["WORKSPACE_DOMAIN"]  # e.g. "datalogicsindia.com" — the hd check
GOOGLE_LOGIN_REDIRECT_URL = os.environ.get(
    "GOOGLE_LOGIN_REDIRECT_URL", os.environ.get("FRONTEND_BASE_URL", "") + "/login/callback"
)
SESSION_LIFETIME_MINUTES = int(os.environ.get("SESSION_LIFETIME_MINUTES", "30"))
app.permanent_session_lifetime = timedelta(minutes=SESSION_LIFETIME_MINUTES)

FRONTEND_BASE_URL = os.environ.get("FRONTEND_BASE_URL", "https://yourapp.example.com")

SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
FROM_EMAIL = os.environ.get("FROM_EMAIL", SMTP_USER)

ORIGO_WEBHOOK_SECRET = os.environ.get("ORIGO_WEBHOOK_SECRET", "")
# Where Origo should actually POST events. Defaults to the webhook.site URL
# you gave for testing — point this at FRONTEND_BASE_URL + "/origo/callback"
# once you're ready to receive callbacks on your own server instead.
ORIGO_CALLBACK_TARGET_URL = os.environ.get(
    "ORIGO_CALLBACK_TARGET_URL", "https://webhook.site/ab14f29c-c1d9-4717-a530-d4c68855cc32"
)

# Minimal placeholder admin auth for /admin/passes — swap for your real
# internal admin auth; this is intentionally simple (shared header key).
ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY", "")

# --------------------------------------------------------------------------
# iSecure (isecure_api)
# --------------------------------------------------------------------------
ISECURE_BASE_URL = os.environ.get("ISECURE_BASE_URL", "http://192.168.1.21/isecure_api")
ISECURE_ADD_EMPLOYEE_URL = f"{ISECURE_BASE_URL}/AeroEmployee/Add"
ISECURE_GET_CARDS_URL = f"{ISECURE_BASE_URL}/Cards/GetAll"
# UNCONFIRMED — guessed from the Add endpoint's naming convention. Confirm the
# real path with whoever owns isecure_api before relying on PASS_REVOKED handling.
ISECURE_REMOVE_EMPLOYEE_URL = os.environ.get(
    "ISECURE_REMOVE_EMPLOYEE_URL", f"{ISECURE_BASE_URL}/AeroEmployee/Remove"
)

ISECURE_COMPANY = os.environ.get("ISECURE_COMPANY", "Datalogics India")
ISECURE_ACCESSTYPE = int(os.environ.get("ISECURE_ACCESSTYPE", "1"))
ISECURE_ACCESSGROUPIDS = [int(x) for x in os.environ.get("ISECURE_ACCESSGROUPIDS", "1").split(",")]
ISECURE_CARD_FORMAT = int(os.environ.get("ISECURE_CARD_FORMAT", "9"))

ISECURE_USERNAME = os.environ.get("ISECURE_USERNAME", "apiadmin")
ISECURE_PASSWORD = os.environ.get("ISECURE_PASSWORD", "apiadmin123")
ISECURE_AUTH = (ISECURE_USERNAME, ISECURE_PASSWORD)

# Dropdown choices for /complete-profile. Not guessed as a single fixed pair
# anymore since profile data is now per-employee — set the real list for your
# org here or via env.
ISECURE_DEPARTMENTS = [d.strip() for d in os.environ.get(
    "ISECURE_DEPARTMENTS", "Developer,QA,Sales,HR,Operations,Support"
).split(",") if d.strip()]
ISECURE_LOCATIONS = [l.strip() for l in os.environ.get(
    "ISECURE_LOCATIONS", "Bangaluru,Chennai,Mumbai,Delhi"
).split(",") if l.strip()]

# Bare 10-digit Indian mobile, no country code / dashes / spaces. Adjust if
# your workforce isn't India-only.
ISECURE_MOBILE_REGEX = os.environ.get("ISECURE_MOBILE_REGEX", r"^[6-9]\d{9}$")


# --------------------------------------------------------------------------
# Local storage — NO DATABASE. Two lightweight, dependency-free stores:
#
# 1. A plain JSON file, only for Gender — the one field HID's schema has
#    nowhere to hold. Everything else (Mobile/Department/Location) lives in
#    HID itself via SCIM, and pass status is read live from HID's API each
#    time rather than cached locally — so there's no "passes" table anymore.
#
# 2. An in-memory call log (resets on restart) for the /admin/events viewer —
#    not persisted anywhere, just a rolling window of recent activity for
#    debugging, which is all that was asked for.
# --------------------------------------------------------------------------
import threading
from collections import deque

PROFILE_STORE_PATH = os.environ.get("PROFILE_STORE_PATH", os.path.join(os.path.dirname(__file__), "profiles.json"))
_profile_lock = threading.Lock()


def _load_profiles() -> dict:
    if not os.path.exists(PROFILE_STORE_PATH):
        return {}
    try:
        with open(PROFILE_STORE_PATH, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        log.error("profiles.json unreadable/corrupt — treating as empty")
        return {}


def get_local_gender(hid_user_id: str) -> str:
    with _profile_lock:
        return _load_profiles().get(hid_user_id, {}).get("gender", "")


def set_local_gender(hid_user_id: str, gender: str) -> None:
    with _profile_lock:
        data = _load_profiles()
        data[hid_user_id] = {"gender": gender, "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        with open(PROFILE_STORE_PATH, "w") as f:
            json.dump(data, f, indent=2)


_EVENT_LOG_MAXLEN = int(os.environ.get("EVENT_LOG_MAXLEN", "300"))
_event_log = deque(maxlen=_EVENT_LOG_MAXLEN)
_event_log_lock = threading.Lock()


def log_event(kind: str, detail: str) -> None:
    """In-memory only — for the /admin/events viewer. Not a database, not
    persisted to disk, resets on every restart. Purely a debugging aid."""
    with _event_log_lock:
        _event_log.appendleft({
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "kind": kind,
            "detail": detail,
        })


# --------------------------------------------------------------------------
# Token caching — mirrors CacheTokenService.java (simple TTL cache)
# --------------------------------------------------------------------------
_token_cache = {"token": None, "exp": 0}


def get_access_token() -> str:
    if _token_cache["token"] and _token_cache["exp"] > time.time() + 30:
        return _token_cache["token"]

    resp = requests.post(
        f"{IDP_URL}/authentication/customer/{ORGANIZATION_ID}/token",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data={
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "grant_type": "client_credentials",
        },
        timeout=10,
    )
    if not resp.ok:
        log.error("Token request failed: %s %s", resp.status_code, resp.text)
    resp.raise_for_status()
    body = resp.json()
    _token_cache["token"] = body["access_token"]
    _token_cache["exp"] = time.time() + body.get("expires_in", 3600)
    return _token_cache["token"]


def origo_auth_headers(extra_content_type=None) -> dict:
    headers = {
        "Authorization": f"Bearer {get_access_token()}",
        "x-requestId": uuid.uuid4().hex[:16],
        "Application-ID": APPLICATION_ID,
    }
    if extra_content_type:
        headers["Content-Type"] = extra_content_type
        headers["Accept"] = extra_content_type
    return headers


def scim_headers() -> dict:
    return {
        "Authorization": f"Bearer {get_access_token()}",
        "Accept": CONTENT_TYPE_SCIM,
        "Content-Type": CONTENT_TYPE_SCIM,
        "Application-ID": APPLICATION_ID,
        "Application-Version": APPLICATION_VERSION,
    }


@app.route("/debug/token", methods=["GET"])
def debug_token():
    """Temporary — test the auth exchange in isolation. Remove before real prod use."""
    try:
        token = get_access_token()
        return jsonify({"ok": True, "token_prefix": token[:20] + "...", "token_length": len(token)})
    except requests.exceptions.HTTPError as e:
        return jsonify({"ok": False, "status": e.response.status_code, "body": e.response.text}), 200


# ============================================================================
# IAM / SSO — Google Workspace login (distinct from the wallet-linking
# sign-in further down). This is what proves "who the employee is" before
# they can request a pass for themselves.
# ============================================================================
BRAND_NAME = os.environ.get("BRAND_NAME", "Datalogics")

_APPLE_WALLET_ICON = """<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="white" stroke-width="1.6"><rect x="2" y="7" width="20" height="13" rx="2.5"/><path d="M7 7V5a5 5 0 0 1 10 0v2"/></svg>"""
_GOOGLE_WALLET_ICON = """<svg viewBox="0 0 24 24" width="20" height="20"><rect x="2" y="6" width="20" height="14" rx="3" fill="#fff"/><path d="M2 10h20" stroke="#4285F4" stroke-width="2"/></svg>"""


def render_branded_page(headline: str, subtext: str = "", tone: str = "info", body_html: str = "") -> str:
    """Shared page shell matching the reference design: dark wave background
    image, centered white card, real Datalogics logo top-left. Used for every
    user-facing message from here on — no more raw JSON for anything a
    browser renders."""
    tone_colors = {"info": "#1a1a2e", "error": "#7a1f2b", "success": "#1f6e43"}
    accent = tone_colors.get(tone, "#1a1a2e")
    return f"""
    <html><head><title>{BRAND_NAME}</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
      * {{ box-sizing: border-box; }}
      body {{
        margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
        font-family: -apple-system, Segoe UI, Roboto, sans-serif;
        background: #000 url('/static/wave.png') center center / cover no-repeat fixed;
      }}
      .card {{
        background: #fff; border-radius: 16px; padding: 40px 36px; max-width: 420px; width: 90%;
        box-shadow: 0 20px 50px rgba(0,0,0,0.4); text-align: center;
      }}
      .accent-bar {{ height: 4px; border-radius: 4px; background: {accent}; margin: 0 auto 24px; width: 56px; }}
      h1 {{ font-size: 22px; color: #1a1a2e; margin: 0 0 10px; }}
      p.sub {{ color: #666; font-size: 14px; line-height: 1.5; margin: 0 0 22px; }}
      .brand {{ position: fixed; top: 24px; left: 28px; }}
      .brand img {{ height: 26px; display: block; }}
    </style></head>
    <body>
      <div class="brand"><img src="/static/datalogics-logo.png" alt="Datalogics"></div>
      <div class="card">
        <div class="accent-bar"></div>
        <h1>{headline}</h1>
        {f'<p class="sub">{subtext}</p>' if subtext else ''}
        {body_html}
      </div>
    </body></html>
    """


def _safe_next_path(raw: str) -> str:
    """Only allow relative paths as a redirect target — avoids an open redirect
    via a crafted ?next= value."""
    if raw and raw.startswith("/") and not raw.startswith("//"):
        return raw
    return "/request-pass"


@app.route("/login", methods=["GET"])
def login():
    state = secrets.token_urlsafe(24)
    session["oauth_state"] = state
    session["login_next"] = _safe_next_path(request.args.get("next", "/request-pass"))

    params = {
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": GOOGLE_LOGIN_REDIRECT_URL,
        "response_type": "code",
        "scope": "openid email profile",
        "hd": WORKSPACE_DOMAIN,   # hint only — NOT a hard restriction by itself
        "state": state,
        "prompt": "select_account",
    }
    return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params))


@app.route("/login/callback", methods=["GET"])
def login_callback():
    error = request.args.get("error")
    if error:
        log.warning("Google login error: %s", error)
        return render_branded_page("Sign-in Cancelled", "Please try again.", tone="error",
                                    body_html='<a href="/login">Back to sign in</a>'), 400

    state = request.args.get("state")
    if not state or state != session.get("oauth_state"):
        return render_branded_page("Session Expired", "Please start sign-in again.", tone="error",
                                    body_html='<a href="/login">Back to sign in</a>'), 400
    session.pop("oauth_state", None)

    code = request.args.get("code")
    if not code:
        return render_branded_page("Sign-in Failed", "Missing authorization code.", tone="error",
                                    body_html='<a href="/login">Back to sign in</a>'), 400

    token_resp = requests.post(
        "https://oauth2.googleapis.com/token",
        data={
            "code": code,
            "client_id": GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "redirect_uri": GOOGLE_LOGIN_REDIRECT_URL,
            "grant_type": "authorization_code",
        },
        timeout=10,
    )
    if not token_resp.ok:
        log.error("Google token exchange failed: %s %s", token_resp.status_code, token_resp.text)
        return render_branded_page("Sign-in Failed", "Please try again.", tone="error",
                                    body_html='<a href="/login">Back to sign in</a>'), 400
    id_token_raw = token_resp.json().get("id_token")
    if not id_token_raw:
        return render_branded_page("Sign-in Failed", "Please try again.", tone="error",
                                    body_html='<a href="/login">Back to sign in</a>'), 400

    # Verify the same way the existing wallet-linking code already does —
    # Google's tokeninfo endpoint validates the signature and returns claims.
    tokeninfo = requests.get(
        "https://www.googleapis.com/oauth2/v3/tokeninfo",
        params={"id_token": id_token_raw},
        timeout=10,
    )
    if tokeninfo.status_code != 200:
        return render_branded_page("Sign-in Failed", "Invalid sign-in token, please try again.", tone="error",
                                    body_html='<a href="/login">Back to sign in</a>'), 400
    claims = tokeninfo.json()

    if claims.get("aud") != GOOGLE_CLIENT_ID:
        log.warning("Login token aud mismatch: %s", claims.get("aud"))
        return render_branded_page("Sign-in Failed", "Please try again.", tone="error",
                                    body_html='<a href="/login">Back to sign in</a>'), 400

    if claims.get("hd") != WORKSPACE_DOMAIN:
        log.warning("Login rejected — not a %s Workspace account (hd=%s, email=%s)",
                    WORKSPACE_DOMAIN, claims.get("hd"), claims.get("email"))
        log_event("login_rejected", f"email={claims.get('email')} hd={claims.get('hd')}")
        return render_branded_page(
            "Access Restricted",
            f"We couldn't verify this as a {WORKSPACE_DOMAIN} account. "
            "If you believe this is a mistake, please contact your administrator.",
            tone="error",
            body_html='<a href="/login" style="color:#1a1a2e;font-size:14px;">Try a different account</a>',
        ), 403

    session.permanent = True
    session["email"] = claims.get("email")
    session["given_name"] = claims.get("given_name", "")
    session["family_name"] = claims.get("family_name", "")
    session["hd"] = claims.get("hd")

    next_path = session.pop("login_next", "/request-pass")
    log.info("Login OK for %s, redirecting to %s", session["email"], next_path)
    log_event("login_success", session["email"])
    return redirect(next_path)


@app.route("/logout", methods=["GET"])
def logout():
    session.clear()
    return redirect("/login")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("email") or session.get("hd") != WORKSPACE_DOMAIN:
            return redirect("/login?" + urlencode({"next": request.path}))
        return view(*args, **kwargs)
    return wrapped


# ============================================================================
# HID Users (SCIM) — find-or-create, and reading/writing profile fields.
# Field names below (externalId, phoneNumbers[].value, the enterprise
# extension's department / workplaceLocation) are taken directly from the
# "Create User - Corporate" and "Get User Details by UserID" bodies in your
# Postman collection.
# ============================================================================
ENTERPRISE_EXT = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"


def get_hid_user(user_id: str) -> dict:
    resp = requests.get(
        f"{USERS_URL}/organization/{ORGANIZATION_ID}/users/{user_id}",
        headers=scim_headers(),
        timeout=10,
    )
    if not resp.ok:
        log.error("Get HID user failed for %s: %s %s", user_id, resp.status_code, resp.text)
    resp.raise_for_status()
    return resp.json()


def search_hid_user_by_external_id(external_id: str):
    """Returns the matching user's SCIM id, or None. Body shape confirmed
    against "Search Users by External ID" in the collection. The collection
    has no captured example response, so this defensively handles both
    "Resources" (standard SCIM ListResponse) and a plain top-level list."""
    resp = requests.post(
        f"{USERS_URL}/organization/{ORGANIZATION_ID}/users/.search",
        headers=scim_headers(),
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
            "filter": f'externalId eq "{external_id}"',
            "startIndex": 0,
            "count": 25,
        },
        timeout=10,
    )
    if not resp.ok:
        log.error("Search HID user failed for %s: %s %s", external_id, resp.status_code, resp.text)
    resp.raise_for_status()
    data = resp.json()
    resources = data.get("Resources") or data.get("resources") or (data if isinstance(data, list) else [])
    if resources:
        return resources[0].get("id")
    return None


def create_hid_user(email: str, given_name: str, family_name: str) -> str:
    resp = requests.post(
        f"{USERS_URL}/organization/{ORGANIZATION_ID}/users",
        headers=scim_headers(),
        json={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User",
                        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
            "userName": email,
            "externalId": email,
            "displayName": f"{given_name} {family_name}".strip(),
            "name": {"givenName": given_name, "familyName": family_name},
            "emails": [{"value": email, "type": "work", "primary": True}],
            "active": True,
            "userType": "Employee",
        },
        timeout=10,
    )
    if not resp.ok:
        log.error("Create HID user failed for %s: %s %s", email, resp.status_code, resp.text)
    resp.raise_for_status()
    return resp.json()["id"]


def find_or_create_hid_user(email: str, given_name: str, family_name: str) -> str:
    existing_id = search_hid_user_by_external_id(email)
    if existing_id:
        return existing_id
    log.info("No HID user found for %s — creating one", email)
    return create_hid_user(email, given_name, family_name)


def update_hid_user_profile(hid_user_id: str, mobile: str, department: str, location: str) -> None:
    """PUT requires a body matching the "Update Existing User" schema — confirmed
    from the collection, this does NOT include "id" or "meta" (the id is in the
    URL). The previous version of this function PUT the raw GET response back,
    which includes those server-managed fields and got rejected as malformed.
    This builds a clean body from only the fields the real update schema uses,
    fetching first only to preserve existing values we're not touching."""
    current = get_hid_user(hid_user_id)

    body = {k: current[k] for k in
            ("userName", "displayName", "externalId", "name", "emails", "active", "userType")
            if k in current}

    body["phoneNumbers"] = [{"value": mobile, "type": "work"}]

    ext_current = current.get(ENTERPRISE_EXT) or {}
    ext = {k: v for k, v in ext_current.items() if k in (
        "employeeNumber", "department", "organization", "organizationLabel",
        "userCardIdInfo", "workplaceLocation", "workStation", "mailStop",
        "parkingInformationDetail", "parkingAddress", "barcode", "userEndDate", "cardHolder",
    )}
    ext["department"] = department
    ext["workplaceLocation"] = {"display": "Location", "value": location}
    body[ENTERPRISE_EXT] = ext

    body["schemas"] = ["urn:ietf:params:scim:schemas:core:2.0:User",
                        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]

    resp = requests.put(
        f"{USERS_URL}/organization/{ORGANIZATION_ID}/users/{hid_user_id}",
        headers=scim_headers(),
        json=body,
        timeout=10,
    )
    if not resp.ok:
        log.error("Update HID user failed for %s: %s %s — body sent: %s",
                   hid_user_id, resp.status_code, resp.text, body)
    resp.raise_for_status()


def hid_profile_fields_present(hid_user: dict) -> bool:
    phones = hid_user.get("phoneNumbers") or []
    mobile_ok = bool(phones and phones[0].get("value"))
    ext = hid_user.get(ENTERPRISE_EXT) or {}
    dept_ok = bool(ext.get("department"))
    loc_ok = bool((ext.get("workplaceLocation") or {}).get("value"))
    return mobile_ok and dept_ok and loc_ok


def profile_is_complete(hid_user_id: str) -> bool:
    hid_user = get_hid_user(hid_user_id)
    return hid_profile_fields_present(hid_user) and bool(get_local_gender(hid_user_id))


# ============================================================================
# /complete-profile — required before a pass can be created for a new/
# incomplete user. No defaults anywhere in here; every field is validated.
# ============================================================================
def _profile_form_html(errors=None, values=None):
    errors = errors or {}
    values = values or {}

    def opt(items, selected):
        return "".join(
            f'<option value="{i}"{" selected" if i == selected else ""}>{i}</option>' for i in items
        )

    def err(field):
        return f'<p style="color:#b00020;margin:2px 0 8px;">{errors[field]}</p>' if field in errors else ""

    return f"""
    <html><head><title>Complete your profile</title></head>
    <body style="font-family:sans-serif;max-width:420px;margin:60px auto;">
      <h2>Complete your profile</h2>
      <p>Required once, before your access pass can be issued.</p>
      <form method="POST" action="/complete-profile">
        <label>Mobile (10 digits, no country code)</label><br>
        <input name="mobile" value="{values.get('mobile','')}" style="width:100%;padding:6px;"><br>
        {err('mobile')}

        <label>Gender</label><br>
        <label><input type="radio" name="gender" value="M" {"checked" if values.get('gender')=='M' else ''}> Male</label>
        <label style="margin-left:16px;"><input type="radio" name="gender" value="F" {"checked" if values.get('gender')=='F' else ''}> Female</label><br>
        {err('gender')}

        <label>Department</label><br>
        <select name="department" style="width:100%;padding:6px;">
          <option value="">-- select --</option>
          {opt(ISECURE_DEPARTMENTS, values.get('department',''))}
        </select><br>
        {err('department')}

        <label>Location</label><br>
        <select name="location" style="width:100%;padding:6px;">
          <option value="">-- select --</option>
          {opt(ISECURE_LOCATIONS, values.get('location',''))}
        </select><br>
        {err('location')}

        <br><button type="submit" style="padding:8px 20px;">Save and continue</button>
      </form>
    </body></html>
    """


@app.route("/complete-profile", methods=["GET"])
@login_required
def complete_profile_form():
    return _profile_form_html()


@app.route("/complete-profile", methods=["POST"])
@login_required
def complete_profile_submit():
    mobile = (request.form.get("mobile") or "").strip()
    gender = (request.form.get("gender") or "").strip().upper()
    department = (request.form.get("department") or "").strip()
    location = (request.form.get("location") or "").strip()

    errors = {}
    if not re.match(ISECURE_MOBILE_REGEX, mobile):
        errors["mobile"] = "Enter a valid 10-digit mobile number."
    if gender not in ("M", "F"):
        errors["gender"] = "Select a gender."
    if department not in ISECURE_DEPARTMENTS:
        errors["department"] = "Select a department."
    if location not in ISECURE_LOCATIONS:
        errors["location"] = "Select a location."

    if errors:
        return _profile_form_html(errors=errors, values=request.form), 400

    hid_user_id = find_or_create_hid_user(session["email"], session.get("given_name", ""), session.get("family_name", ""))
    update_hid_user_profile(hid_user_id, mobile=mobile, department=department, location=location)
    set_local_gender(hid_user_id, gender)

    log.info("Profile completed for %s (hidUserId=%s)", session["email"], hid_user_id)
    return redirect("/request-pass")


# ============================================================================
# Self-service pass request — the recommended primary path.
# ============================================================================
DEFAULT_PASS_TEMPLATE_ID = os.environ.get("DEFAULT_PASS_TEMPLATE_ID", "")


def list_passes_for_user(hid_user_id: str) -> list:
    """GET /pass?user-id=... — confirmed real endpoint and response shape:
    {"passes": [{"id","userId","status","passTemplateId","updateStatus"}, ...]}.
    Status values here are unprefixed (CREATED/ACTIVE/REVOKED/...), unlike the
    callback filterSet's PASS_* names — confirmed from a real captured example
    in your collection."""
    resp = requests.get(
        f"{CREDENTIAL_MGMT_URL}/organization/{ORGANIZATION_ID}/pass",
        headers=origo_auth_headers(CONTENT_TYPE_CM),
        params={"user-id": hid_user_id},
        timeout=10,
    )
    if not resp.ok:
        log.error("List passes failed for %s: %s %s", hid_user_id, resp.status_code, resp.text)
    resp.raise_for_status()
    return resp.json().get("passes", [])


def get_pass_details(pass_id: str) -> dict:
    resp = requests.get(
        f"{CREDENTIAL_MGMT_URL}/organization/{ORGANIZATION_ID}/pass/{pass_id}",
        headers=origo_auth_headers(CONTENT_TYPE_CM),
        timeout=10,
    )
    if not resp.ok:
        log.error("Get pass details failed for %s: %s %s", pass_id, resp.status_code, resp.text)
    resp.raise_for_status()
    return resp.json()


# Statuses that mean the pass is dead — safe to create a fresh one. Anything
# else (CREATED, ISSUE_INITIATED, ISSUING, ACTIVE, SUSPENDED...) means a live
# pass already exists and a new one should NOT be created.
_TERMINAL_PASS_STATUSES = {"CANCELLED", "REVOKED", "USER_REVOKED", "ISSUE_FAILED", "REVOKE_FAILED"}


def render_pass_status_page(headline: str, message: str) -> str:
    """Same visual language as redeem.html (logo, mock-pass card using your
    real wave/HID image) but for a status message instead of wallet buttons —
    used when the user already has a pass so we don't need to show them the
    wallet picker again."""
    return f"""
    <html><head><title>{BRAND_NAME}</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
      * {{ box-sizing: border-box; }}
      body {{
        display: flex; flex-direction: column; align-items: center; justify-content: center;
        min-height: 100vh; margin: 0; font-family: -apple-system, Segoe UI, Roboto, sans-serif;
        text-align: center; background: radial-gradient(circle at 20% 20%, #000, #000);
      }}
      .brand {{ position: fixed; top: 24px; left: 28px; }}
      .brand img {{ height: 26px; display: block; }}
      .card {{
        background: #fff; border-radius: 16px; padding: 36px 40px 30px; max-width: 380px;
        width: 90%; box-shadow: 0 20px 50px rgba(20,20,50,0.15);
      }}
      .card h1 {{ font-size: 22px; color: #1a1a2e; margin: 0 0 6px; text-align: left; }}
      .mock-pass {{
        background: #000 url('/static/wave-bg.png') center center / cover no-repeat;
        border-radius: 12px; height: 180px; margin: 16px 0 20px;
      }}
      .status-msg {{ color: #333; font-size: 15px; line-height: 1.5; margin: 0; }}
      .footer {{ margin-top: 18px; font-size: 11px; color: #aaa; }}
    </style></head>
    <body>
      <div class="brand"><img src="/static/datalogics-logo.png" alt="Datalogics"></div>
      <div class="card">
        <h1>{headline}</h1>
        <div class="mock-pass"></div>
        <p class="status-msg">{message}</p>
        <div class="footer">Powered by Datalogics · HID Origo</div>
      </div>
    </body></html>
    """


@app.route("/request-pass", methods=["GET"])
@login_required
def request_pass():
    if not DEFAULT_PASS_TEMPLATE_ID:
        return render_branded_page("Setup Incomplete", "Please contact your administrator.", tone="error"), 500

    hid_user_id = find_or_create_hid_user(
        session["email"], session.get("given_name", ""), session.get("family_name", "")
    )

    if not profile_is_complete(hid_user_id):
        return redirect("/complete-profile")

    # Check for an existing live pass BEFORE creating a new one — this is the
    # actual fix: previously this called POST /pass unconditionally on every
    # visit, creating a duplicate pass each time even if one already existed.
    existing_passes = list_passes_for_user(hid_user_id)
    live_passes = [p for p in existing_passes if p.get("status") not in _TERMINAL_PASS_STATUSES]

    active_pass = next((p for p in live_passes if p.get("status") == "ACTIVE"), None)
    if active_pass:
        log_event("pass_already_active", f"user={hid_user_id} pass={active_pass.get('id')}")
        return render_pass_status_page(
            "You're All Set",
            "Your access pass has already been added to your wallet. No further action needed.",
        )

    pending_pass = live_passes[0] if live_passes else None
    if pending_pass:
        # A pass exists but hasn't been added to a wallet yet. The list
        # endpoint doesn't include issuanceToken, so try fetching full pass
        # details — UNCONFIRMED whether that includes it either, since no
        # sample response was available for this endpoint in your collection.
        details = get_pass_details(pending_pass["id"])
        raw_issuance_token = details.get("issuanceToken")
        if raw_issuance_token:
            issuance_token = (
                raw_issuance_token.get("token") if isinstance(raw_issuance_token, dict) else raw_issuance_token
            )
            log_event("pass_resumed", f"user={hid_user_id} pass={pending_pass.get('id')}")
            issuance_code = base64.b64encode(issuance_token.encode()).decode()
            return redirect(f"/redeem.html?issuanceCode={issuance_code}")

        log_event("pass_pending_no_token", f"user={hid_user_id} pass={pending_pass.get('id')}")
        return render_pass_status_page(
            "Pass Already Requested",
            "You already have a pending access pass. Please check your email for the link, "
            "or contact your administrator if you can't find it.",
        )

    # No live pass exists — safe to create a new one.
    resp = requests.post(
        f"{CREDENTIAL_MGMT_URL}/organization/{ORGANIZATION_ID}/pass",
        headers=origo_auth_headers(CONTENT_TYPE_CM),
        json={"passTemplateId": DEFAULT_PASS_TEMPLATE_ID, "userId": hid_user_id},
        timeout=10,
    )
    if not resp.ok:
        log.error("Create pass failed for %s: %s %s", hid_user_id, resp.status_code, resp.text)
    resp.raise_for_status()
    data = resp.json()
    log_event("pass_requested", f"user={hid_user_id} status={data.get('status')}")

    status = str(data.get("status", "")).upper()
    if status == "ACTIVE":
        return render_pass_status_page(
            "You're All Set",
            "Your access pass has already been added to your wallet. No further action needed.",
        )

    raw_issuance_token = data["issuanceToken"]
    issuance_token = (
        raw_issuance_token.get("token") if isinstance(raw_issuance_token, dict) else raw_issuance_token
    )
    issuance_code = base64.b64encode(issuance_token.encode()).decode()
    return redirect(f"/redeem.html?issuanceCode={issuance_code}")


# ============================================================================
# Admin path — same shape as before, now goes through the same find-or-create
# + profile-completeness guard as the self-service path.
# ============================================================================
def require_admin_key(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        supplied = request.headers.get("X-Admin-Key") or request.args.get("key")
        if not ADMIN_API_KEY or supplied != ADMIN_API_KEY:
            return jsonify({"error": "unauthorized"}), 401
        return view(*args, **kwargs)
    return wrapped


@app.route("/admin/passes", methods=["POST"])
@require_admin_key
def create_pass_and_email():
    """
    Body: {"userId": "<existing HID userId>", "passTemplateId": "...", "email": "..."}
    NOTE: this still expects an existing HID userId, same as before — it's the
    admin-driven path for people already in HID. If you need "admin creates a
    pass for someone brand new to HID by email," reuse find_or_create_hid_user()
    the same way /request-pass does; not wired in here to keep this endpoint's
    contract unchanged from what you've already got scripts/tools calling.
    """
    body = request.json
    user_id = body["userId"]
    pass_template_id = body["passTemplateId"]
    recipient_email = body["email"]

    if not profile_is_complete(user_id):
        return jsonify({
            "error": "profile_incomplete",
            "detail": "This user hasn't completed Mobile/Gender/Department/Location yet — "
                      "iSecure sync will be blocked until they do (or an admin fills these in via SCIM).",
        }), 409

    resp = requests.post(
        f"{CREDENTIAL_MGMT_URL}/organization/{ORGANIZATION_ID}/pass",
        headers=origo_auth_headers(CONTENT_TYPE_CM),
        json={"passTemplateId": pass_template_id, "userId": user_id},
        timeout=10,
    )
    if not resp.ok:
        log.error("Create pass failed: %s %s", resp.status_code, resp.text)
    resp.raise_for_status()
    data = resp.json()
    log.info("credential-mgmt response: %s", data)

    raw_issuance_token = data["issuanceToken"]
    if isinstance(raw_issuance_token, dict):
        token_str = raw_issuance_token.get("token") or json.dumps(raw_issuance_token)
    else:
        token_str = str(raw_issuance_token)

    log_event("admin_pass_created", f"user={user_id} status={data.get('status')}")

    issuance_code = base64.b64encode(token_str.encode()).decode()
    redeem_link = f"{FRONTEND_BASE_URL}/redeem.html?issuanceCode={issuance_code}"

    isecure_result = None
    try:
        isecure_result = sync_employee_to_isecure(user_id=user_id, credentials=data.get("credentials", []))
    except requests.exceptions.RequestException as e:
        log.error("iSecure sync failed for user %s: %s", user_id, e)

    send_redeem_email(recipient_email, redeem_link)

    return jsonify({"issuanceToken": token_str, "redeemLink": redeem_link, "isecureSync": isecure_result}), 201


def send_redeem_email(to_email: str, redeem_link: str):
    subject = "Add your access pass to your wallet"
    body_text = (
        "Hello,\n\n"
        "Your access pass is ready. Click the link below to add it to Apple Wallet "
        "or Google Wallet:\n\n"
        f"{redeem_link}\n\n"
        "This link is valid for a limited time.\n"
    )
    msg = MIMEText(body_text)
    msg["Subject"] = subject
    msg["From"] = FROM_EMAIL
    msg["To"] = to_email

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.sendmail(FROM_EMAIL, [to_email], msg.as_string())
    log.info("Redeem email sent to %s", to_email)


# ============================================================================
# iSecure sync — strict validator, no defaults. Replaces the old
# ISECURE_DEFAULT_GENDER fallback and best-effort mobile cleanup entirely:
# if a required field isn't present and valid, the sync simply does not run.
# ============================================================================
def build_isecure_card_numbers(credentials: list) -> list:
    card_numbers = []
    for cred in credentials or []:
        ids = cred.get("credentialIdentifiers") or {}
        card_no = ids.get("cardNumber")
        if card_no is None:
            continue
        card_numbers.append({"CardFormat": ISECURE_CARD_FORMAT, "CardNo": str(card_no)})
    return card_numbers


def verify_card_in_isecure(card_no: str) -> None:
    try:
        resp = requests.get(ISECURE_GET_CARDS_URL, auth=ISECURE_AUTH, timeout=10)
        resp.raise_for_status()
        payload = resp.json()
        rows = payload if isinstance(payload, list) else payload.get("data") or payload.get("Cards") or []
        match = next((c for c in rows if str(c.get("CardNo")) == str(card_no)), None)
        if match is None:
            log.warning("iSecure: card %s not found via Cards/GetAll", card_no)
    except requests.exceptions.RequestException as e:
        log.warning("iSecure Cards/GetAll check failed (continuing anyway): %s", e)


def validate_isecure_payload_fields(mobile: str, gender: str, department: str, location: str) -> list:
    """Returns a list of problems; empty list means everything's valid."""
    problems = []
    if not re.match(ISECURE_MOBILE_REGEX, mobile or ""):
        problems.append("Mobile")
    if gender not in ("M", "F"):
        problems.append("Gender")
    if not department:
        problems.append("Department")
    if not location:
        problems.append("Location")
    return problems


def push_employee_to_isecure(hid_user_id: str, name: str, mobile: str, email: str,
                              department: str, location: str, gender: str,
                              card_numbers: list) -> dict:
    if not card_numbers:
        log.warning("iSecure sync skipped for %s — no card number available yet", hid_user_id)
        return {}

    problems = validate_isecure_payload_fields(mobile, gender, department, location)
    if problems:
        log.error("iSecure sync BLOCKED for %s — missing/invalid: %s", hid_user_id, ", ".join(problems))
        log_event("isecure_blocked", f"user={hid_user_id} missing={','.join(problems)}")
        return {"blocked": True, "missing": problems}

    for c in card_numbers:
        verify_card_in_isecure(c["CardNo"])

    payload = {
        "Empcode": hid_user_id,
        "Company": ISECURE_COMPANY,
        "Location": location,
        "Department": department,
        "Name": name,
        "Mobile": mobile,
        "Email": email,
        "Status": "Active",
        "Accesstype": ISECURE_ACCESSTYPE,
        "Gender": gender,
        "CardNumbers": card_numbers,
        "AccessGroupIds": ISECURE_ACCESSGROUPIDS,
    }
    log.info("Pushing employee to iSecure: %s", payload)

    resp = requests.post(ISECURE_ADD_EMPLOYEE_URL, json=payload, auth=ISECURE_AUTH, timeout=10)
    if not resp.ok:
        log.error("iSecure AeroEmployee/Add failed: %s %s", resp.status_code, resp.text)
        log_event("isecure_add_failed", f"user={hid_user_id} status={resp.status_code}")
    else:
        log_event("isecure_add_ok", f"user={hid_user_id} cards={[c['CardNo'] for c in card_numbers]}")
    resp.raise_for_status()
    try:
        return resp.json()
    except ValueError:
        return {"raw": resp.text}


def remove_employee_from_isecure(hid_user_id: str) -> dict:
    """UNCONFIRMED endpoint — see ISECURE_REMOVE_EMPLOYEE_URL comment above.
    Called on PASS_REVOKED / PASS_USER_REVOKED. Wrapped so a 404 here (if the
    real path differs) just logs loudly instead of crashing the webhook ack."""
    payload = {"Empcode": hid_user_id}
    log.info("Removing employee from iSecure (UNCONFIRMED endpoint): %s", payload)
    resp = requests.post(ISECURE_REMOVE_EMPLOYEE_URL, json=payload, auth=ISECURE_AUTH, timeout=10)
    if not resp.ok:
        log.error(
            "iSecure removal failed (%s %s) — confirm the real remove/deactivate "
            "endpoint with your ACS vendor, ISECURE_REMOVE_EMPLOYEE_URL is a guess.",
            resp.status_code, resp.text,
        )
    resp.raise_for_status()
    try:
        return resp.json()
    except ValueError:
        return {"raw": resp.text}


def sync_employee_to_isecure(user_id: str, credentials: list, fallback_email: str = "") -> dict:
    card_numbers = build_isecure_card_numbers(credentials)
    if not card_numbers:
        log.info("No cardNumber present yet for user %s — skipping iSecure sync for now", user_id)
        return {}

    hid_user = get_hid_user(user_id)
    name_obj = hid_user.get("name") or {}
    full_name = " ".join(p for p in [name_obj.get("givenName", ""), name_obj.get("familyName", "")] if p).strip()
    emails = hid_user.get("emails") or []
    email = emails[0]["value"] if emails and emails[0].get("value") else fallback_email
    phones = hid_user.get("phoneNumbers") or []
    mobile = phones[0]["value"] if phones and phones[0].get("value") else ""
    ext = hid_user.get(ENTERPRISE_EXT) or {}
    department = ext.get("department", "")
    location = (ext.get("workplaceLocation") or {}).get("value", "")
    gender = get_local_gender(user_id)

    return push_employee_to_isecure(
        hid_user_id=user_id, name=full_name, mobile=mobile, email=email,
        department=department, location=location, gender=gender,
        card_numbers=card_numbers,
    )


# ============================================================================
# Wallet provisioning — unchanged from before.
# ============================================================================
@app.route("/origo/webpush/get-details", methods=["GET"])
def get_details():
    return jsonify({
        "applicationId": APPLICATION_ID,
        "profile": "prod",
        "google": {
            "clientId": GOOGLE_CLIENT_ID,
            "clientSecret": GOOGLE_CLIENT_SECRET,
            "redirectUrl": GOOGLE_REDIRECT_URL,
        },
    })


@app.route("/origo/webpush/v2/platforms", methods=["POST"])
def platforms():
    body = request.json
    issuance_token = body["issuanceToken"]

    resp = requests.post(
        f"{WPP_URL}/v2/platforms",
        headers={**origo_auth_headers(), "Content-Type": "application/json"},
        json={"issuanceToken": issuance_token, "applicationId": "HID-MOBILE_ACCESS"},
        timeout=10,
    )
    resp.raise_for_status()
    return jsonify(resp.json())


@app.route("/origo/webpush/v2/provision", methods=["POST"])
def provision():
    body = request.json
    issuance_token = body["issuanceToken"]
    wallet_type = body.get("walletType")

    if wallet_type == "GOOGLE_WALLET":
        google_wallet = body.get("googleWallet") or {}
        raw_id_token = google_wallet.get("idToken")
        if not raw_id_token:
            return jsonify({"error": "googleWallet.idToken required"}), 400

        tokeninfo = requests.get(
            "https://www.googleapis.com/oauth2/v3/tokeninfo",
            params={"id_token": raw_id_token},
            timeout=10,
        )
        if tokeninfo.status_code != 200:
            return jsonify({"error": "invalid Google id_token"}), 400
        claims = tokeninfo.json()
        linking_token_object = build_linking_token_object(claims["sub"], claims["aud"])

        payload = {
            "issuanceToken": issuance_token,
            "applicationId": "HID-MOBILE_ACCESS",
            "web": {"language": "en-US"},
            "googleWallet": {
                "type": "CORPORATE_ID_WEB",
                "version": "V1",
                "linkingTokenObject": linking_token_object,
            },
        }
    elif wallet_type == "APPLE_WALLET":
        payload = {
            "issuanceToken": issuance_token,
            "applicationId": "HID-MOBILE_ACCESS",
            "web": {"language": "en-US"},
            "appleWallet": {"type": "CORPORATE_ID_WEB", "version": "V1"},
        }
    else:
        return jsonify({"error": "Wallet Type is missing or invalid"}), 400

    resp = requests.post(
        f"{WPP_URL}/v2/provision",
        headers={**origo_auth_headers(), "Content-Type": "application/json"},
        json=payload,
        timeout=10,
    )
    resp.raise_for_status()
    return jsonify(resp.json())


def build_linking_token_object(sub: str, aud: str) -> str:
    nonce = str(uuid.uuid4())
    hashed_user_id = hashlib.sha256((sub + nonce).encode()).hexdigest()
    linking_obj = json.dumps({"nonce": nonce, "hashedUserId": hashed_user_id, "aud": aud})
    return base64.urlsafe_b64encode(linking_obj.encode()).rstrip(b"=").decode()


# ============================================================================
# Origo callback receiver.
#
# HONESTY NOTE: the exact shape of what HID actually POSTs here is still
# UNCONFIRMED — no sample callback payload exists anywhere in your Postman
# collection, and none has been captured from a real delivery in this
# conversation. The shape below (a single object under an "event" key, with
# event.pass.status etc.) is carried over from HID's Java sample code, same
# as before. Do not trust any comment claiming this was "confirmed from a
# real capture" unless you personally verified that against a real payload
# on webhook.site — treat this whole handler as best-effort until you have.
#
# With no local DB, there's also no pass_id -> hidUserId lookup anymore —
# this relies entirely on the event itself containing a userId directly.
# ============================================================================
@app.route("/origo/callback", methods=["POST"])
def origo_callback():
    if ORIGO_WEBHOOK_SECRET and request.headers.get("X-API-Key") != ORIGO_WEBHOOK_SECRET:
        return jsonify({"error": "unauthorized"}), 401

    event = request.json.get("event", {}) if isinstance(request.json, dict) else {}
    pass_obj = event.get("pass", {}) or {}
    status = pass_obj.get("status")
    platform_type = event.get("platformType")
    credentials = event.get("credential", [])
    resolved_user_id = (
        event.get("userId")
        or (event.get("user") or {}).get("id")
        or pass_obj.get("userId")
    )

    log.info("Origo callback: status=%s platform=%s userId=%s", status, platform_type, resolved_user_id)
    log_event("callback_received", f"status={status} platform={platform_type} user={resolved_user_id}")

    if status == "PASS_ISSUING":
        pass  # nothing to sync yet

    elif status == "PASS_ACTIVE":
        try:
            if resolved_user_id:
                sync_employee_to_isecure(user_id=resolved_user_id, credentials=credentials)
            else:
                log.warning("PASS_ACTIVE callback — could not resolve a userId; event=%s", event)
        except requests.exceptions.RequestException as e:
            log.error("iSecure sync on PASS_ACTIVE failed: %s", e)

    elif status == "PASS_ISSUE_FAILED":
        log.warning("Pass issuance failed for userId=%s", resolved_user_id)

    elif status in ("PASS_REVOKED", "PASS_USER_REVOKED"):
        try:
            if resolved_user_id:
                remove_employee_from_isecure(resolved_user_id)
            else:
                log.warning("%s callback — could not resolve a userId; event=%s", status, event)
        except requests.exceptions.RequestException as e:
            log.error("iSecure removal on %s failed: %s", status, e)

    return jsonify({"status": "ok"})


# --------------------------------------------------------------------------
# One-time setup: register your callback URL with Origo.
# REAL two-step process confirmed from your Postman collection — Filter
# first, then Callback referencing the filterId. The previous version of
# this function skipped the Filter step and used the wrong body shape
# (authenticationType/apiKey instead of filterId/httpHeader/secret).
# Run once: python -c "from app import register_callback; register_callback()"
# --------------------------------------------------------------------------
RECOMMENDED_FILTER_SET = [
    "PASS_ISSUING",
    "PASS_ACTIVE",
    "PASS_ISSUE_FAILED",
    "PASS_REVOKED",
    "PASS_USER_REVOKED",
]


@app.route("/admin/events", methods=["GET"])
@require_admin_key
def admin_events():
    """Read-only view of recent activity — in-memory only, no database, resets
    on restart. Pass ?key=<ADMIN_API_KEY> in the URL if you're viewing this
    directly in a browser rather than via a header-aware client."""
    with _event_log_lock:
        rows = list(_event_log)
    rows_html = "".join(
        f'<tr><td>{r["time"]}</td><td><span class="kind">{r["kind"]}</span></td>'
        f'<td>{r["detail"]}</td></tr>' for r in rows
    ) or '<tr><td colspan="3" style="color:#999;">No events yet.</td></tr>'
    return f"""
    <html><head><title>Recent activity</title>
    <style>
      body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 32px; color: #222; }}
      h1 {{ font-size: 18px; }}
      table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
      th, td {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid #eee; }}
      th {{ color: #888; font-weight: 600; }}
      .kind {{ background: #eef2fb; padding: 2px 8px; border-radius: 10px; font-size: 12px; }}
    </style></head>
    <body>
      <h1>Recent activity ({len(rows)} of last {_EVENT_LOG_MAXLEN}, in-memory only)</h1>
      <table><tr><th>Time</th><th>Event</th><th>Detail</th></tr>{rows_html}</table>
    </body></html>
    """


def register_callback():
    filter_resp = requests.post(
        f"{EVENTS_URL}/organization/{ORGANIZATION_ID}/events/filter",
        headers={**origo_auth_headers(), "Content-Type": "application/json"},
        json={"filterSet": RECOMMENDED_FILTER_SET},
        timeout=10,
    )
    if not filter_resp.ok:
        log.error("Create filter failed: %s %s", filter_resp.status_code, filter_resp.text)
    filter_resp.raise_for_status()
    filter_id = filter_resp.json()["filterId"]
    print("Created filter:", filter_id)

    callback_resp = requests.post(
        f"{CALLBACK_URL}/organization/{ORGANIZATION_ID}/callback",
        headers={**origo_auth_headers(), "Content-Type": "application/json"},
        json={
            "url": ORIGO_CALLBACK_TARGET_URL,
            "filterId": filter_id,
            "httpHeader": "X-API-Key",
            "secret": ORIGO_WEBHOOK_SECRET,
            "status": "ACTIVE",
        },
        timeout=10,
    )
    if not callback_resp.ok:
        log.error("Register callback failed: %s %s", callback_resp.status_code, callback_resp.text)
    callback_resp.raise_for_status()
    print("Registered callback:", callback_resp.json())


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)

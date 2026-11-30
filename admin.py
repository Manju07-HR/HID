"""
Google Workspace SSO - Flask backend only (JSON + redirects). No HID, no iSecure.

  GET  /?next=/dashboard               -> start login (redirect to Google account picker)
  GET  /?code=...&state=...            -> Google returns here (same address registered in Google); verify, set session, redirect to frontend
  POST /auth/logout   (also POST /api/logout)
  GET  /api/me                         -> {"authenticated": true, "email": ..., "name": ...} or 401

Protect any other route with @login_required (returns 401 JSON).
"""
import os
import secrets
from datetime import timedelta
from functools import wraps
from urllib.parse import urlencode

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, request, session
from flask_cors import CORS

load_dotenv()

FRONTEND_URL = os.environ["FRONTEND_URL"].rstrip("/")      # e.g. https://pass.datalogicsindia.com
GOOGLE_CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]
GOOGLE_CLIENT_SECRET = os.environ["GOOGLE_CLIENT_SECRET"]
WORKSPACE_DOMAIN = os.environ["WORKSPACE_DOMAIN"]          # datalogicsindia.com
GOOGLE_REDIRECT_URL = os.environ["GOOGLE_LOGIN_REDIRECT_URL"]              # register this in Google Cloud Console
SAMESITE = os.environ.get("SESSION_COOKIE_SAMESITE", "Lax")
DEFAULT_NEXT = os.environ.get("DEFAULT_NEXT", "/dashboard")   # page opened after login when ?next= is missing
ERROR_PATH = os.environ.get("ERROR_PATH", "/login-error")     # frontend page that shows ?code=...  # "None" if frontend/backend domains are unrelated

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]
app.permanent_session_lifetime = timedelta(minutes=int(os.environ.get("SESSION_LIFETIME_MINUTES", "30")))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE=SAMESITE,
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true" or SAMESITE == "None",
    SESSION_COOKIE_DOMAIN=os.environ.get("SESSION_COOKIE_DOMAIN") or None,
)
CORS(app, origins=[FRONTEND_URL], supports_credentials=True,
     allow_headers=["Content-Type"], methods=["GET", "POST", "OPTIONS"])


def login_required(view):
    @wraps(view)
    def wrapped(*a, **k):
        if not session.get("email") or session.get("hd") != WORKSPACE_DOMAIN:
            return jsonify({"error": "not_authenticated"}), 401
        return view(*a, **k)
    return wrapped


def _safe_next(raw):
    """Frontend path only - blocks open redirects."""
    if raw and raw.startswith("/") and not raw.startswith("//") and "\\" not in raw:
        return raw
    return DEFAULT_NEXT


def _fail(code):
    return redirect(f"{FRONTEND_URL}{ERROR_PATH}?" + urlencode({"code": code}))


@app.route("/")
def home():
    # Google sends the user back to this same address with ?code= / ?error=
    if request.args.get("code") or request.args.get("error") or request.args.get("state"):
        return handle_google_return()
    return start_login()


def start_login():
    state = secrets.token_urlsafe(24)
    session["oauth_state"] = state
    session["login_next"] = _safe_next(request.args.get("next"))
    q = {"client_id": GOOGLE_CLIENT_ID, "redirect_uri": GOOGLE_REDIRECT_URL, "response_type": "code",
         "scope": "openid email profile", "hd": WORKSPACE_DOMAIN,  # hd is only a hint; enforced below
         "state": state, "prompt": "select_account"}
    return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(q))


@app.route("/login/callback")
@app.route("/auth/callback")
def handle_google_return():
    if request.args.get("error"):
        return _fail("cancelled")
    state = request.args.get("state")
    if not state or state != session.pop("oauth_state", None):
        return _fail("session_expired")
    code = request.args.get("code")
    if not code:
        return _fail("failed")

    # 1. exchange the code for an id_token (server to server, uses the client secret)
    tr = requests.post("https://oauth2.googleapis.com/token", timeout=10, data={
        "code": code, "client_id": GOOGLE_CLIENT_ID, "client_secret": GOOGLE_CLIENT_SECRET,
        "redirect_uri": GOOGLE_REDIRECT_URL, "grant_type": "authorization_code"})
    id_token = tr.json().get("id_token") if tr.ok else None
    if not id_token:
        return _fail("failed")

    # 2. let Google verify the signature and return the claims
    ti = requests.get("https://www.googleapis.com/oauth2/v3/tokeninfo", params={"id_token": id_token}, timeout=10)
    if ti.status_code != 200:
        return _fail("failed")
    claims = ti.json()

    # 3. our own checks
    if claims.get("aud") != GOOGLE_CLIENT_ID:
        return _fail("failed")
    if claims.get("hd") != WORKSPACE_DOMAIN:          # personal Gmail has no hd at all
        return _fail("not_workspace_account")

    nxt = session.pop("login_next", DEFAULT_NEXT)
    session.clear()
    session.permanent = True
    session.update(email=claims.get("email"), given_name=claims.get("given_name", ""),
                   family_name=claims.get("family_name", ""), hd=claims["hd"])
    return redirect(FRONTEND_URL + nxt)


@app.route("/auth/logout", methods=["POST"])
@app.route("/api/logout", methods=["POST"])
def auth_logout():
    session.clear()
    return jsonify({"ok": True})


@app.route("/api/me")
def me():
    if not session.get("email") or session.get("hd") != WORKSPACE_DOMAIN:
        return jsonify({"authenticated": False}), 401
    return jsonify({"authenticated": True, "email": session["email"],
                    "name": f"{session.get('given_name', '')} {session.get('family_name', '')}".strip()})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5030)

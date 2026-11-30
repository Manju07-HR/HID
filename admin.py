import secrets
from datetime import timedelta
from functools import wraps
from urllib.parse import urlencode

import requests
from flask import Flask, jsonify, redirect, request, session
from flask_cors import CORS

# ===================== EDIT THESE =====================
SITE_URL = "https://admin.datalogicsindia.com"   # this backend (must equal the redirect URI registered in Google)
FRONTEND_URL = "http://localhost:8080"            # where the frontend page runs (no trailing slash)
GOOGLE_CLIENT_ID = "your-client-id.apps.googleusercontent.com"
GOOGLE_CLIENT_SECRET = "your-client-secret"
WORKSPACE_DOMAIN = "datalogicsindia.com"
SECRET_KEY = "put-a-long-random-string-here"
AFTER_LOGIN_PAGE = "/index.html"                  # frontend page opened after login
ERROR_PAGE = "/index.html"                        # frontend page opened when login fails (gets ?code=...)
COOKIE_SAMESITE = "None"                          # "None" if frontend is on a different address, "Lax" if the same
PORT = 5030
# ======================================================

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.permanent_session_lifetime = timedelta(minutes=30)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE=COOKIE_SAMESITE,
                  SESSION_COOKIE_SECURE=True)
CORS(app, origins=[FRONTEND_URL], supports_credentials=True,
     allow_headers=["Content-Type"], methods=["GET", "POST", "OPTIONS"])


def login_required(view):                          # use on any API that needs a signed-in user
    @wraps(view)
    def wrapped(*a, **k):
        if not session.get("email"):
            return jsonify({"error": "not_authenticated"}), 401
        return view(*a, **k)
    return wrapped


def safe_next(raw):
    if raw and raw.startswith("/") and not raw.startswith("//") and "\\" not in raw:
        return raw
    return AFTER_LOGIN_PAGE


def fail(code):
    return redirect(FRONTEND_URL + ERROR_PAGE + "?" + urlencode({"code": code}))


@app.route("/")
def root():
    # Google comes back to this same address with ?code=... ; otherwise this starts the sign-in.
    if request.args.get("code") or request.args.get("error") or request.args.get("state"):
        return finish_login()
    state = secrets.token_urlsafe(24)
    session["state"] = state
    session["next"] = safe_next(request.args.get("next"))
    q = {"client_id": GOOGLE_CLIENT_ID, "redirect_uri": SITE_URL, "response_type": "code",
         "scope": "openid email profile", "hd": WORKSPACE_DOMAIN, "state": state,
         "prompt": "select_account"}
    return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(q))


def finish_login():
    if request.args.get("error"):
        return fail("cancelled")
    if not request.args.get("state") or request.args.get("state") != session.pop("state", None):
        return fail("session_expired")
    code = request.args.get("code")
    if not code:
        return fail("failed")

    tr = requests.post("https://oauth2.googleapis.com/token", timeout=10, data={
        "code": code, "client_id": GOOGLE_CLIENT_ID, "client_secret": GOOGLE_CLIENT_SECRET,
        "redirect_uri": SITE_URL, "grant_type": "authorization_code"})
    id_token = tr.json().get("id_token") if tr.ok else None
    if not id_token:
        return fail("failed")

    ti = requests.get("https://www.googleapis.com/oauth2/v3/tokeninfo",
                      params={"id_token": id_token}, timeout=10)
    if ti.status_code != 200:
        return fail("failed")
    claims = ti.json()
    if claims.get("aud") != GOOGLE_CLIENT_ID:
        return fail("failed")
    if claims.get("hd") != WORKSPACE_DOMAIN:       # personal Gmail has no "hd"
        return fail("not_workspace_account")

    nxt = session.pop("next", AFTER_LOGIN_PAGE)
    session.clear()
    session.permanent = True
    session.update(email=claims.get("email"), given_name=claims.get("given_name", ""),
                   family_name=claims.get("family_name", ""), hd=claims["hd"])
    return redirect(FRONTEND_URL + nxt)


@app.route("/api/me")
def me():
    if not session.get("email"):
        return jsonify({"authenticated": False}), 401
    return jsonify({"authenticated": True, "email": session["email"],
                    "name": f"{session.get('given_name', '')} {session.get('family_name', '')}".strip()})


@app.route("/auth/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)

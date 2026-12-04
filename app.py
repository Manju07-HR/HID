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

  Connector (iSecure push, async — see connector.py):
    Flask cannot reach iSecure directly (iSecure is inside your office LAN;
    Flask runs in the cloud). So PASS_ACTIVE / PASS_REVOKED never call
    iSecure themselves — they just build the payload and queue a job:
      GET  /connector/pending-syncs  -> Connector polls this (own API key)
      POST /connector/ack/<job_id>   -> Connector reports success/failure
      GET  /admin/jobs               -> admin-key debug view of the queue
    connector.py (separate script, run on a PC on iSecure's LAN) polls the
    first endpoint, executes the real POST against iSecure locally, and acks.

  iSecure employee lifecycle (state-based routing):
    Every PASS_ACTIVE is routed by what state this Empcode is in inside
    iSecure (see get_isecure_state):

      state "none"         -> add_employee     -> AeroEmployee/Add
                               (first time this person ever reaches iSecure)
      state "active"       -> update_cards     -> AeroEmployee/UpdateCards
                               (already live; only the card list changes —
                               body is just Empcode + CardNumbers)
      state "deactivated"  -> update_employee  -> AeroEmployee/Update
                               (payload has Status "Active", which
                               reactivates them; also refreshes CardNumbers)

    Card handling (confirmed API behaviour):
      Add / Update   -> carry ONE card (the one from the triggering event).
      UpdateCards    -> REPLACES the employee's whole card list, so it is
                        always sent the COMPLETE set (see collect_all_cards).
      Because UpdateCards erases anything not in the list, the Connector
      READS the employee's current cards from iSecure first, keeps the ones
      HID doesn't manage (added directly in iSecure), and writes
      (kept cards + HID's active cards). See connector.py.

    A pass going REVOKED / USER_REVOKED enqueues deactivate_employee ->
    AeroEmployee/DeactivateEmployee (Status Inactive; the record is NOT
    deleted). AeroEmployee/Remove was an UNCONFIRMED guess and does not
    exist on this iSecure instance.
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

# --------------------------------------------------------------------------
# File logging with a loud, unambiguous startup banner. BASE_DIR resolves
# via os.path.abspath so it's correct no matter what directory you launch
# from. If you don't see the two [startup] lines below in your terminal or
# journalctl output when this process starts, you are not running this file.
# --------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE_PATH = os.environ.get("LOG_FILE_PATH", os.path.join(BASE_DIR, "app.log"))

print(f"[startup] app.py file location : {os.path.abspath(__file__)}", flush=True)
print(f"[startup] Log file target      : {LOG_FILE_PATH}", flush=True)

try:
    _file_handler = logging.FileHandler(LOG_FILE_PATH)
    _file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    _file_handler.setLevel(logging.INFO)
    logging.getLogger().addHandler(_file_handler)  # root logger, so werkzeug/gunicorn logs land here too
    print(f"[startup] File logging ACTIVE  -> {LOG_FILE_PATH}", flush=True)
    logging.getLogger().info("=== app.py started — logging to %s ===", LOG_FILE_PATH)
except OSError as e:
    print(f"[startup] FILE LOGGING FAILED  : {e}", flush=True)
    print(f"[startup] Check write permission on: {os.path.dirname(LOG_FILE_PATH)}", flush=True)
    log.warning("Could not open log file at %s (%s) — file logging disabled, stdout only", LOG_FILE_PATH, e)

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

GOOGLE_CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]
GOOGLE_CLIENT_SECRET = os.environ["GOOGLE_CLIENT_SECRET"]
GOOGLE_REDIRECT_URL = os.environ["GOOGLE_REDIRECT_URL"]  # wallet-linking redirect (existing)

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
ORIGO_CALLBACK_TARGET_URL = os.environ.get(
    "ORIGO_CALLBACK_TARGET_URL", "https://webhook.site/66f55fcc-b65f-4e65-89bc-81c3b9a8e575"
)

ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY", "")

# Used ONLY by the Connector process (separate from ADMIN_API_KEY on purpose).
CONNECTOR_API_KEY = os.environ.get("CONNECTOR_API_KEY", "")

# --------------------------------------------------------------------------
# iSecure (isecure_api)
#
# Flask never calls these URLs itself — iSecure sits on your office LAN.
# They are the single source of truth for the endpoint names; connector.py
# mirrors them in its ACTION_TO_PATH map.
# --------------------------------------------------------------------------
ISECURE_BASE_URL = os.environ.get("ISECURE_BASE_URL", "http://192.168.1.40/isecure_api")
ISECURE_ADD_EMPLOYEE_URL = f"{ISECURE_BASE_URL}/AeroEmployee/Add"
ISECURE_GET_CARDS_URL = f"{ISECURE_BASE_URL}/Cards/GetAll"
# Confirmed: Update accepts a PARTIAL body — only Empcode is always
# required — and handles ONE card. Used to reactivate a deactivated Empcode
# by sending Status "Active" with the triggering event's card; any further
# cards are then set by a follow-up UpdateCards.
ISECURE_UPDATE_EMPLOYEE_URL = os.environ.get(
    "ISECURE_UPDATE_EMPLOYEE_URL", f"{ISECURE_BASE_URL}/AeroEmployee/Update"
)
# Confirmed: UpdateCards takes only {"Empcode": ..., "CardNumbers": [...]},
# supports multiple cards, and REPLACES the existing card list with what is
# sent — so it must always receive the complete set.
ISECURE_UPDATE_CARDS_URL = os.environ.get(
    "ISECURE_UPDATE_CARDS_URL", f"{ISECURE_BASE_URL}/AeroEmployee/UpdateCards"
)
# Confirmed: Deactivate takes a JSON ARRAY of Empcodes as its body (not an
# object) — e.g. ["NewApi01"] — and flips Status to Inactive without
# deleting the underlying record.
ISECURE_DEACTIVATE_EMPLOYEE_URL = os.environ.get(
    "ISECURE_DEACTIVATE_EMPLOYEE_URL", f"{ISECURE_BASE_URL}/AeroEmployee/DeactivateEmployee"
)

ISECURE_COMPANY = os.environ.get("ISECURE_COMPANY", "Datalogics India")
ISECURE_ACCESSTYPE = int(os.environ.get("ISECURE_ACCESSTYPE", "1"))
ISECURE_ACCESSGROUPIDS = [int(x) for x in os.environ.get("ISECURE_ACCESSGROUPIDS", "1").split(",")]
ISECURE_CARD_FORMAT = int(os.environ.get("ISECURE_CARD_FORMAT", "9"))

ISECURE_USERNAME = os.environ.get("ISECURE_USERNAME", "apiadmin")
ISECURE_PASSWORD = os.environ.get("ISECURE_PASSWORD", "apiadmin123")
ISECURE_AUTH = (ISECURE_USERNAME, ISECURE_PASSWORD)

ISECURE_DEPARTMENTS = [d.strip() for d in os.environ.get(
    "ISECURE_DEPARTMENTS", "Developer,QA,Sales,HR,Operations,Support"
).split(",") if d.strip()]
ISECURE_LOCATIONS = [l.strip() for l in os.environ.get(
    "ISECURE_LOCATIONS", "Bangaluru,Chennai,Mumbai,Delhi"
).split(",") if l.strip()]

ISECURE_MOBILE_REGEX = os.environ.get("ISECURE_MOBILE_REGEX", r"^[6-9]\d{9}$")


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
        entry = data.get(hid_user_id, {})  # merge, don't overwrite — was clobbering isecure_synced before
        entry["gender"] = gender
        entry["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        data[hid_user_id] = entry
        with open(PROFILE_STORE_PATH, "w") as f:
            json.dump(data, f, indent=2)


def has_synced_to_isecure(hid_user_id: str) -> bool:
    """True once an add_employee job for this user has been successfully
    acked by the Connector at least once. Stays True even after a
    deactivation — a deactivated Empcode still exists in iSecure (just
    Status: Inactive), so it must never go out as add_employee again."""
    with _profile_lock:
        return bool(_load_profiles().get(hid_user_id, {}).get("isecure_synced"))


def mark_synced_to_isecure(hid_user_id: str) -> None:
    with _profile_lock:
        data = _load_profiles()
        entry = data.get(hid_user_id, {})
        entry["isecure_synced"] = True
        entry["isecure_synced_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        data[hid_user_id] = entry
        with open(PROFILE_STORE_PATH, "w") as f:
            json.dump(data, f, indent=2)


def set_isecure_active(hid_user_id: str, active: bool) -> None:
    """Persisted fallback for get_isecure_state() — survives the job file
    being cleaned up. True = active in iSecure, False = deactivated."""
    with _profile_lock:
        data = _load_profiles()
        entry = data.get(hid_user_id, {})
        entry["isecure_active"] = active
        entry["isecure_active_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        data[hid_user_id] = entry
        with open(PROFILE_STORE_PATH, "w") as f:
            json.dump(data, f, indent=2)


def set_isecure_cards(hid_user_id: str, card_numbers: list) -> None:
    """Remembers the card list iSecure now holds for this Empcode (the
    payload of the last successful add/update/update_cards). UpdateCards
    REPLACES the whole list, so this is the safety net used to avoid wiping
    existing cards when HID can't be reached for a fresh lookup."""
    with _profile_lock:
        data = _load_profiles()
        entry = data.get(hid_user_id, {})
        entry["isecure_cards"] = card_numbers
        data[hid_user_id] = entry
        with open(PROFILE_STORE_PATH, "w") as f:
            json.dump(data, f, indent=2)


def add_managed_cards(hid_user_id: str, card_nos: list) -> list:
    """Cards that came from the HID flow for this Empcode (ever). The
    Connector uses this to tell HID-managed cards apart from cards someone
    added directly in iSecure (physical cards etc.), which must be kept."""
    with _profile_lock:
        data = _load_profiles()
        entry = data.get(hid_user_id, {})
        merged = list(dict.fromkeys(list(entry.get("isecure_managed_cards") or []) + [str(c) for c in card_nos]))
        entry["isecure_managed_cards"] = merged
        data[hid_user_id] = entry
        with open(PROFILE_STORE_PATH, "w") as f:
            json.dump(data, f, indent=2)
        return merged


def get_isecure_cards(hid_user_id: str) -> list:
    with _profile_lock:
        return list(_load_profiles().get(hid_user_id, {}).get("isecure_cards") or [])


_EVENT_LOG_MAXLEN = int(os.environ.get("EVENT_LOG_MAXLEN", "300"))
_event_log = deque(maxlen=_EVENT_LOG_MAXLEN)
_event_log_lock = threading.Lock()


def log_event(kind: str, detail: str) -> None:
    with _event_log_lock:
        _event_log.appendleft({
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "kind": kind,
            "detail": detail,
        })


# --------------------------------------------------------------------------
# Connector job queue
# --------------------------------------------------------------------------
JOBS_STORE_PATH = os.environ.get(
    "JOBS_STORE_PATH", os.path.join(os.path.dirname(__file__), "sync_jobs.json")
)
_jobs_lock = threading.Lock()

JOB_MAX_ATTEMPTS = int(os.environ.get("JOB_MAX_ATTEMPTS", "20"))


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _load_jobs() -> dict:
    if not os.path.exists(JOBS_STORE_PATH):
        return {}
    try:
        with open(JOBS_STORE_PATH, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        log.error("sync_jobs.json unreadable/corrupt — treating as empty")
        return {}


def _save_jobs(jobs: dict) -> None:
    with open(JOBS_STORE_PATH, "w") as f:
        json.dump(jobs, f, indent=2)


def enqueue_sync_job(action: str, payload, meta: dict = None) -> str:
    """Queues a job for the Connector instead of Flask calling iSecure
    itself. `action` is one of "add_employee" / "update_employee" /
    "update_cards" / "deactivate_employee"; `payload` is the exact JSON body
    the Connector should POST to the matching iSecure endpoint. `meta` is
    private instructions for the Connector (e.g. the full card set to apply)
    and is never sent to iSecure. NOTE:
    payload is a dict for add/update/update_cards, but a plain LIST of
    Empcodes for deactivate — DeactivateEmployee's body is an array."""
    job_id = uuid.uuid4().hex
    with _jobs_lock:
        jobs = _load_jobs()
        jobs[job_id] = {
            "jobId": job_id,
            "action": action,
            "payload": payload,
            "meta": meta or {},
            "status": "pending",
            "attempts": 0,
            "createdAt": _now_iso(),
            "updatedAt": _now_iso(),
            "result": None,
            "error": None,
        }
        _save_jobs(jobs)
    log.info("Queued iSecure job %s (%s) for Connector pickup: %s", job_id, action, payload)
    log_event("job_queued", f"job={job_id} action={action}")
    return job_id


def get_pending_jobs() -> list:
    with _jobs_lock:
        jobs = _load_jobs()
        pending = []
        changed = False
        for job in jobs.values():
            if job["status"] != "pending":
                continue
            job["attempts"] += 1
            job["updatedAt"] = _now_iso()
            changed = True
            if job["attempts"] > JOB_MAX_ATTEMPTS:
                job["status"] = "failed"
                job["error"] = job.get("error") or (
                    f"gave up after {JOB_MAX_ATTEMPTS} poll attempts with no Connector ack "
                    f"(Connector likely offline or unreachable)"
                )
                log.error("Job %s (%s) exceeded max attempts — marking failed", job["jobId"], job.get("action"))
                short_action = job.get("action", "unknown").replace("_employee", "")
                log_event(f"isecure_{short_action}_failed",
                           f"user={_job_empcode(job)} job={job['jobId']} error=connector_gave_up")
                continue
            pending.append(dict(job))
        if changed:
            _save_jobs(jobs)
    pending.sort(key=lambda j: j["createdAt"])
    return pending


def _job_empcode(job: dict) -> str:
    """payload is a dict {"Empcode": ...} for add/update/update_cards, or a
    bare list ["Empcode"] for deactivate — this reads either shape."""
    payload = job.get("payload")
    if isinstance(payload, dict):
        return payload.get("Empcode")
    if isinstance(payload, list) and payload:
        return payload[0]
    return None


def get_isecure_state(empcode: str) -> str:
    """Where is this Empcode right now inside iSecure?

        "none"         never pushed -> needs add_employee
        "active"       live in iSecure -> update_cards is enough
        "deactivated"  Status Inactive -> needs update_employee (Status
                       "Active") to switch them back on

    Looks at the newest NON-FAILED lifecycle job first, so a deactivate that
    is queued but not yet acked still counts (otherwise a new card arriving
    in that window would go out as update_cards against an employee about to
    be switched off). Falls back to the persisted profile flags when no
    matching jobs exist (e.g. sync_jobs.json was cleaned up)."""
    with _jobs_lock:
        jobs = list(_load_jobs().values())
    relevant = [
        j for j in jobs
        if j["status"] in ("pending", "acked")
        and j["action"] in ("add_employee", "update_employee", "deactivate_employee")
        and _job_empcode(j) == empcode
    ]
    # sync_jobs.json is a dict, so jobs come back in the order they were
    # created. Take the LAST match rather than sorting by createdAt — that
    # timestamp only has 1-second resolution, so a revoke and a re-issue in
    # the same second would tie and the older job could win.
    if relevant:
        return "deactivated" if relevant[-1]["action"] == "deactivate_employee" else "active"

    with _profile_lock:
        prof = _load_profiles().get(empcode, {})
    if prof.get("isecure_active") is False:
        return "deactivated"
    if prof.get("isecure_synced"):
        return "active"
    return "none"


def ack_sync_job(job_id: str, success: bool, result=None, error: str = None) -> bool:
    with _jobs_lock:
        jobs = _load_jobs()
        job = jobs.get(job_id)
        if job is None:
            return False
        job["status"] = "acked" if success else "failed"
        job["result"] = result
        job["error"] = error
        job["updatedAt"] = _now_iso()
        _save_jobs(jobs)

    action = job.get("action", "unknown")
    empcode = _job_empcode(job)

    # Keep the persisted per-employee state in step with what actually
    # happened in iSecure:
    #   add_employee        -> exists + active (and remember it was synced)
    #   update_employee     -> Status "Active" was sent, so active again
    #   deactivate_employee -> inactive; the "synced" flag deliberately stays
    #                          True, the record still exists in iSecure
    #   update_cards        -> no change to active/inactive
    if success and empcode:
        if action == "add_employee":
            mark_synced_to_isecure(empcode)
            set_isecure_active(empcode, True)
            log.info("Marked %s as synced + active in iSecure", empcode)
        elif action == "update_employee":
            set_isecure_active(empcode, True)
            log.info("Marked %s as active in iSecure (reactivated via Update)", empcode)
        elif action == "deactivate_employee":
            set_isecure_active(empcode, False)
            log.info("Marked %s as deactivated in iSecure", empcode)

        # add / update / update_cards all carry the FULL card list, and
        # iSecure replaces its list with it — so remember exactly what it
        # now holds.
        if action in ("add_employee", "update_employee", "update_cards"):
            final_cards = (result or {}).get("finalCards") if isinstance(result, dict) else None
            sent_cards = final_cards or (job.get("payload") or {}).get("CardNumbers")
            if sent_cards:
                set_isecure_cards(empcode, sent_cards)

    # Per-action event name (isecure_add_ok / isecure_update_cards_failed /
    # etc.) so /admin/events shows EXACTLY what happened without opening
    # /admin/jobs.
    short_action = action.replace("_employee", "")  # add / update / update_cards / deactivate
    event_kind = f"isecure_{short_action}_{'ok' if success else 'failed'}"
    detail = f"user={empcode} job={job_id}" + (f" error={error}" if error else "")
    log_event(event_kind, detail)

    log.info("Job %s (%s, user=%s) %s%s", job_id, action, empcode,
              "ACKED OK" if success else "FAILED", f" — {error}" if error else "")
    return True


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
    try:
        token = get_access_token()
        return jsonify({"ok": True, "token_prefix": token[:20] + "...", "token_length": len(token)})
    except requests.exceptions.HTTPError as e:
        return jsonify({"ok": False, "status": e.response.status_code, "body": e.response.text}), 200


BRAND_NAME = os.environ.get("BRAND_NAME", "Datalogics")

_APPLE_WALLET_ICON = """<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="white" stroke-width="1.6"><rect x="2" y="7" width="20" height="13" rx="2.5"/><path d="M7 7V5a5 5 0 0 1 10 0v2"/></svg>"""
_GOOGLE_WALLET_ICON = """<svg viewBox="0 0 24 24" width="20" height="20"><rect x="2" y="6" width="20" height="14" rx="3" fill="#fff"/><path d="M2 10h20" stroke="#4285F4" stroke-width="2"/></svg>"""


def render_branded_page(headline: str, subtext: str = "", tone: str = "info", body_html: str = "") -> str:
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
        "hd": WORKSPACE_DOMAIN,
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


def _profile_form_html(errors=None, values=None):
    errors = errors or {}
    values = values or {}

    def opt(items, selected):
        return "".join(
            f'<option value="{i}"{" selected" if i == selected else ""}>{i}</option>' for i in items
        )

    def err(field):
        return (
            f'<p style="color:#c0392b;font-size:13px;margin:6px 0 0;">{errors[field]}</p>'
            if field in errors else ""
        )

    def err_border(field):
        return "border-color:#c0392b;" if field in errors else ""

    gender_checked_m = "checked" if values.get("gender") == "M" else ""
    gender_checked_f = "checked" if values.get("gender") == "F" else ""

    return f"""
    <html><head><title>{BRAND_NAME} — Complete your profile</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
      * {{ box-sizing: border-box; }}
      body {{
        margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
        font-family: -apple-system, Segoe UI, Roboto, sans-serif;
        background: #f2f2f4; padding: 24px;
      }}
      .card {{
        background: #fff; border-radius: 20px; padding: 36px 32px; max-width: 380px; width: 100%;
        box-shadow: 0 8px 30px rgba(0,0,0,0.08);
      }}
      h1 {{ font-size: 24px; color: #1a1a2e; margin: 0 0 8px; font-weight: 700; }}
      p.sub {{ color: #8a8a94; font-size: 14px; line-height: 1.5; margin: 0 0 28px; }}
      label.field-label {{ display: block; font-size: 13px; font-weight: 600; color: #1a1a2e; margin: 0 0 6px; }}
      .field {{ margin-bottom: 18px; }}
      input[type="text"], select {{
        width: 100%; padding: 13px 14px; font-size: 15px; color: #1a1a2e;
        border: 1px solid #e2e2e6; border-radius: 10px; background: #fafafa;
        appearance: none; -webkit-appearance: none;
        font-family: inherit;
      }}
      select {{
        background-image: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='12' height='8'><path d='M1 1l5 5 5-5' stroke='%238a8a94' stroke-width='1.5' fill='none' fill-rule='evenodd'/></svg>");
        background-repeat: no-repeat; background-position: right 14px center; padding-right: 36px;
      }}
      input:focus, select:focus {{ outline: none; border-color: #1a1a2e; background: #fff; }}
      .gender-row {{ display: flex; gap: 20px; padding: 4px 0; }}
      .gender-row label {{ display: flex; align-items: center; gap: 8px; font-size: 15px; color: #1a1a2e; cursor: pointer; }}
      .gender-row input {{ width: 18px; height: 18px; accent-color: #1a1a2e; }}
      button {{
        width: 100%; padding: 16px; margin-top: 8px; font-size: 16px; font-weight: 600;
        color: #fff; background: #1a1a2e; border: none; border-radius: 999px; cursor: pointer;
      }}
      button:hover {{ background: #000; }}
    </style></head>
    <body>
      <div class="card">
        <h1>Your Details</h1>
        <p class="sub">Please complete the following to generate your pass.</p>
        <form method="POST" action="/complete-profile">
          <div class="field">
            <label class="field-label">Mobile Number</label>
            <input type="text" name="mobile" placeholder="90000 00000"
                   value="{values.get('mobile','')}" style="{err_border('mobile')}">
            {err('mobile')}
          </div>

          <div class="field">
            <label class="field-label">Gender</label>
            <div class="gender-row">
              <label><input type="radio" name="gender" value="M" {gender_checked_m}> Male</label>
              <label><input type="radio" name="gender" value="F" {gender_checked_f}> Female</label>
            </div>
            {err('gender')}
          </div>

          <div class="field">
            <label class="field-label">Department</label>
            <select name="department" style="{err_border('department')}">
              <option value="">Select department</option>
              {opt(ISECURE_DEPARTMENTS, values.get('department',''))}
            </select>
            {err('department')}
          </div>

          <div class="field">
            <label class="field-label">Location</label>
            <select name="location" style="{err_border('location')}">
              <option value="">Select location</option>
              {opt(ISECURE_LOCATIONS, values.get('location',''))}
            </select>
            {err('location')}
          </div>

          <button type="submit">Submit Details</button>
        </form>
      </div>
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


DEFAULT_PASS_TEMPLATE_ID = os.environ.get("DEFAULT_PASS_TEMPLATE_ID", "")


def list_passes_for_user(hid_user_id: str) -> list:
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


_TERMINAL_PASS_STATUSES = {"CANCELLED", "REVOKED", "USER_REVOKED", "ISSUE_FAILED", "REVOKE_FAILED"}


def render_pass_status_page(headline: str, message: str) -> str:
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


def require_admin_key(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        supplied = request.headers.get("X-Admin-Key") or request.args.get("key")
        if not ADMIN_API_KEY or supplied != ADMIN_API_KEY:
            return jsonify({"error": "unauthorized"}), 401
        return view(*args, **kwargs)
    return wrapped


def require_connector_key(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        supplied = request.headers.get("X-Connector-Key")
        if not CONNECTOR_API_KEY or supplied != CONNECTOR_API_KEY:
            return jsonify({"error": "unauthorized"}), 401
        return view(*args, **kwargs)
    return wrapped


_connector_last_seen = {"time": None, "ip": None}
_connector_last_seen_lock = threading.Lock()


@app.route("/connector/pending-syncs", methods=["GET"])
@require_connector_key
def connector_pending_syncs():
    with _connector_last_seen_lock:
        _connector_last_seen["time"] = _now_iso()
        _connector_last_seen["ip"] = request.headers.get("X-Forwarded-For", request.remote_addr)
    log.info("Connector polled from %s", _connector_last_seen["ip"])
    jobs = get_pending_jobs()
    return jsonify({"jobs": jobs, "count": len(jobs)})


@app.route("/connector/ack/<job_id>", methods=["POST"])
@require_connector_key
def connector_ack(job_id):
    body = request.json or {}
    success = bool(body.get("success", True))
    result = body.get("result")
    error = body.get("error")
    if not ack_sync_job(job_id, success=success, result=result, error=error):
        return jsonify({"error": "job_not_found"}), 404
    return jsonify({"status": "ok"})


@app.route("/admin/jobs", methods=["GET"])
@require_admin_key
def admin_jobs():
    with _jobs_lock:
        jobs = list(_load_jobs().values())
    jobs.sort(key=lambda j: j["createdAt"], reverse=True)
    with _connector_last_seen_lock:
        connector_info = dict(_connector_last_seen)
    return jsonify({"jobs": jobs, "count": len(jobs), "connector": connector_info})


@app.route("/admin/isecure-state/<empcode>", methods=["GET"])
@require_admin_key
def admin_isecure_state(empcode):
    """Shows which route the NEXT PASS_ACTIVE for this Empcode would take:
    none -> Add, active -> UpdateCards, deactivated -> Update."""
    state = get_isecure_state(empcode)
    next_action = {"none": "add_employee", "active": "update_cards",
                   "deactivated": "update_employee"}[state]
    return jsonify({"empcode": empcode, "state": state, "nextAction": next_action})


@app.route("/admin/passes", methods=["POST"])
@require_admin_key
def create_pass_and_email():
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
    except Exception as e:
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
# iSecure sync — builds payloads and QUEUES jobs for the Connector.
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


def collect_all_cards(user_id: str, event_credentials: list) -> list:
    """Returns EVERY card this user should have in iSecure, not just the one
    from the pass that just went active.

    Why: AeroEmployee/UpdateCards (and Update) REPLACE the employee's whole
    card list. Sending only the new card erases the existing ones.

    Sources, merged and de-duplicated by CardNo:
      1. Cards on the credentials in the event that triggered this sync.
      2. Cards on every ACTIVE pass HID reports for this user (source of
         truth — revoked passes drop out automatically).
      3. ONLY if the HID lookup fails: the card list iSecure last accepted
         (isecure_cards), so a HID outage can't wipe existing cards.

    Because every sync sends the full set, two PASS_ACTIVE events arriving
    together (or out of order) both produce the same list — the result no
    longer depends on which one is processed last."""
    merged = {}

    def add(cards):
        for c in cards:
            merged.setdefault(c["CardNo"], c)

    add(build_isecure_card_numbers(event_credentials))

    hid_ok = False
    try:
        for p in list_passes_for_user(user_id):
            if str(p.get("status", "")).upper() != "ACTIVE":
                continue
            details = get_pass_details(p["id"])
            live_creds = [c for c in (details.get("credentials") or [])
                          if not str(c.get("status", "")).upper().startswith("REVOK")]
            add(build_isecure_card_numbers(live_creds))
        hid_ok = True
    except Exception as e:
        log.warning("Could not read active passes from HID for %s (%s) — "
                    "falling back to the last card list iSecure accepted", user_id, e)

    if not hid_ok:
        add(get_isecure_cards(user_id))

    return list(merged.values())


def validate_isecure_payload_fields(mobile: str, gender: str, department: str, location: str) -> list:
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
                              card_numbers: list, is_update: bool = False,
                              all_cards: list = None) -> dict:
    """Builds the FULL employee payload and queues it for the Connector.

    is_update=False -> add_employee    (AeroEmployee/Add) — first time ever.
    is_update=True  -> update_employee (AeroEmployee/Update) — used to
                       reactivate a deactivated employee: Status is always
                       sent as "Active" here, which switches them back on.

    Not used for an employee who is already active in iSecure and only has
    new cards — that goes through push_cards_to_isecure() instead."""
    if not card_numbers:
        log.warning("iSecure sync skipped for %s — no card number available yet", hid_user_id)
        return {}

    problems = validate_isecure_payload_fields(mobile, gender, department, location)
    if problems:
        log.error("iSecure sync BLOCKED for %s — missing/invalid: %s", hid_user_id, ", ".join(problems))
        log_event("isecure_blocked", f"user={hid_user_id} missing={','.join(problems)}")
        return {"blocked": True, "missing": problems}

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
    action = "update_employee" if is_update else "add_employee"
    # `card_numbers` (one card) goes to iSecure in the payload. The full set
    # the user should end up with travels in meta; after Add/Update the
    # Connector applies it with a merged UpdateCards.
    full_set = all_cards or card_numbers
    managed = add_managed_cards(hid_user_id, [c["CardNo"] for c in full_set])
    job_id = enqueue_sync_job(action, payload, meta={"allCards": full_set, "managedCards": managed})
    return {"queued": True, "jobId": job_id, "action": action}


def push_cards_to_isecure(hid_user_id: str, card_numbers: list) -> dict:
    """Employee is already ACTIVE in iSecure and only their cards are
    changing -> AeroEmployee/UpdateCards. Body is just Empcode + the card
    list (multiple cards allowed), nothing else, so no HID user lookup or
    profile validation is needed here."""
    payload = {"Empcode": hid_user_id, "CardNumbers": card_numbers}
    managed = add_managed_cards(hid_user_id, [c["CardNo"] for c in card_numbers])
    job_id = enqueue_sync_job("update_cards", payload, meta={"managedCards": managed})
    return {"queued": True, "jobId": job_id, "action": "update_cards"}


def deactivate_employee_in_isecure(hid_user_id: str) -> dict:
    """Queues a deactivate job for the Connector -> AeroEmployee/
    DeactivateEmployee. Sets Status to Inactive; the Empcode record stays
    in iSecure. A later re-issue for the same person is therefore routed by
    get_isecure_state() as "deactivated" -> update_employee (Status
    "Active"), never add_employee again.

    Payload is a bare JSON ARRAY of Empcodes, not an object:
        ["e93b959e-bb07-4fe1-90d7-9206a46c415d"]"""
    payload = [hid_user_id]
    job_id = enqueue_sync_job("deactivate_employee", payload)
    return {"queued": True, "jobId": job_id, "action": "deactivate_employee"}


def sync_employee_to_isecure(user_id: str, credentials: list, fallback_email: str = "") -> dict:
    if not build_isecure_card_numbers(credentials):
        log.info("No cardNumber present yet for user %s — skipping iSecure sync for now", user_id)
        return {}

    # Full card set (existing + new) — UpdateCards replaces the list, so
    # sending just the new card would erase the others.
    card_numbers = collect_all_cards(user_id, credentials)
    log.info("Cards to sync for %s: %s", user_id, [c["CardNo"] for c in card_numbers])

    state = get_isecure_state(user_id)
    log.info("iSecure state for %s = %s", user_id, state)

    if state == "active":
        # Already live in iSecure: only the card list changes. No HID user
        # lookup, no profile validation needed.
        return push_cards_to_isecure(user_id, card_numbers)

    # state "none"        -> Add
    # state "deactivated" -> Update (Status "Active" reactivates them)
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

    # Add / Update handle ONE card, so the employee record itself is created
    # or reactivated with just the card from the triggering event. The full
    # set rides along in the job's meta and the Connector applies it with a
    # merged UpdateCards right after (reading iSecure first so cards added
    # directly in iSecure are not erased).
    lifecycle_cards = build_isecure_card_numbers(credentials)[:1]
    return push_employee_to_isecure(
        hid_user_id=user_id, name=full_name, mobile=mobile, email=email,
        department=department, location=location, gender=gender,
        card_numbers=lifecycle_cards,
        is_update=(state == "deactivated"),
        all_cards=card_numbers,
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
# Origo callback — HID POSTs a JSON ARRAY of CloudEvents envelopes; the real
# pass data lives under each envelope's "data" key (confirmed from a real
# capture). Loops over every envelope since HID may batch several per POST.
# ============================================================================
def _normalize_callback_events(body) -> list:
    if body is None:
        return []
    envelopes = body if isinstance(body, list) else [body]
    normalized = []
    for env in envelopes:
        if not isinstance(env, dict):
            continue
        data = env.get("data")
        if isinstance(data, dict):
            credentials = data.get("credentials") or []
            normalized.append({
                "status": data.get("status"),
                "userId": data.get("userId"),
                "credentials": credentials,
                "platformType": credentials[0].get("platformType") if credentials else None,
            })
            continue
        # Legacy/guessed shape fallback, kept in case another event type
        # is ever posted this way.
        event = env.get("event", {}) or {}
        pass_obj = event.get("pass", {}) or {}
        normalized.append({
            "status": pass_obj.get("status"),
            "userId": event.get("userId") or (event.get("user") or {}).get("id") or pass_obj.get("userId"),
            "credentials": event.get("credential", []),
            "platformType": event.get("platformType"),
        })
    return normalized


@app.route("/origo/callback", methods=["POST"])
def origo_callback():
    if ORIGO_WEBHOOK_SECRET and request.headers.get("X-API-Key") != ORIGO_WEBHOOK_SECRET:
        return jsonify({"error": "unauthorized"}), 401

    events = _normalize_callback_events(request.json)
    if not events:
        log.warning("Origo callback: empty or unrecognized body: %s", request.json)

    for evt in events:
        status = evt["status"]
        platform_type = evt["platformType"]
        credentials = evt["credentials"]
        resolved_user_id = evt["userId"]

        log.info("Origo callback: status=%s platform=%s userId=%s", status, platform_type, resolved_user_id)
        log_event("callback_received", f"status={status} platform={platform_type} user={resolved_user_id}")

        if status == "PASS_ACTIVE":
            log_event("pass_active", f"user={resolved_user_id}")
            try:
                if resolved_user_id:
                    sync_employee_to_isecure(user_id=resolved_user_id, credentials=credentials)
                else:
                    log.warning("PASS_ACTIVE callback — could not resolve a userId; event=%s", evt)
                    log_event("isecure_skipped_no_userid", "status=PASS_ACTIVE")
            except Exception as e:
                log.error("iSecure sync on PASS_ACTIVE failed: %s", e)
                log_event("isecure_queue_failed", f"user={resolved_user_id} detail={e}")

        elif status == "PASS_ISSUE_FAILED":
            log.warning("Pass issuance failed for userId=%s", resolved_user_id)
            log_event("pass_issue_failed", f"user={resolved_user_id}")

        elif status in ("PASS_REVOKED", "PASS_USER_REVOKED"):
            kind = "pass_revoked" if status == "PASS_REVOKED" else "pass_user_revoked"
            log_event(kind, f"user={resolved_user_id}")
            try:
                if resolved_user_id:
                    deactivate_employee_in_isecure(resolved_user_id)
                else:
                    log.warning("%s callback — could not resolve a userId; event=%s", status, evt)
                    log_event("isecure_skipped_no_userid", f"status={status}")
            except Exception as e:
                log.error("iSecure deactivation on %s failed: %s", status, e)
                log_event("isecure_queue_failed", f"user={resolved_user_id} detail={e}")

        elif status in (
            "PASS_CREATED", "PASS_ISSUE_INITIATED", "PASS_ISSUING", "PASS_CANCELLED",
            "PASS_SUSPENDING", "PASS_SUSPENDED", "PASS_RESUMING", "PASS_USER_SUSPENDED",
            "PASS_REVOKING", "PASS_REVOKE_FAILED", "PASS_USER_REVOKING", "PASS_UPDATED",
        ):
            log_event(f"pass_{status.lower().removeprefix('pass_')}", f"user={resolved_user_id}")

        elif status in ("USER_CREATED", "USER_UPDATED", "USER_DELETE_INITIATED", "USER_DELETED"):
            log_event(f"scim_{status.lower()}", f"user={resolved_user_id}")

        elif status and status.startswith("CREDENTIAL"):
            log_event(f"credential_{status.lower()}", f"user={resolved_user_id}")

        elif status and status.startswith("ENDPOINT"):
            log_event(f"endpoint_{status.lower()}", f"user={resolved_user_id}")

        elif status and status.startswith("INVITATION"):
            log_event(f"invitation_{status.lower()}", f"user={resolved_user_id}")

        else:
            log.warning("Origo callback: unrecognized status %r; event=%s", status, evt)
            if status:
                log_event("callback_unhandled_status", f"status={status} user={resolved_user_id}")

    return jsonify({"status": "ok"})


RECOMMENDED_FILTER_SET = [
    "USER_CREATED", "USER_DELETE_INITIATED", "USER_DELETED", "USER_UPDATED",
    "INVITATION_PENDING", "INVITATION_ACKNOWLEDGED", "INVITATION_CANCEL_INITIATED",
    "INVITATION_CANCELLED", "INVITATION_EXPIRED",
    "ENDPOINT_ACTIVE", "ENDPOINT_DELETE_INITIATED", "ENDPOINT_TERMINATED",
    "CREDENTIAL_ISSUE_INITIATED", "CREDENTIAL_ISSUING", "CREDENTIAL_ISSUED",
    "CREDENTIAL_REVOKING", "CREDENTIAL_REVOKED", "CREDENTIAL_UNBOUND",
    "CREDENTIAL_RESERVED", "CREDENTIAL_CREATING", "CREDENTIAL_CREATION_FAILURE",
    "CREDENTIALCONTAINER_PERSONALIZED",
    "PASS_CREATED", "PASS_ISSUE_INITIATED", "PASS_ISSUING", "PASS_ISSUE_FAILED",
    "PASS_CANCELLED", "PASS_ACTIVE", "PASS_SUSPENDING", "PASS_SUSPENDED",
    "PASS_RESUMING", "PASS_USER_SUSPENDED", "PASS_REVOKING", "PASS_REVOKED",
    "PASS_REVOKE_FAILED", "PASS_USER_REVOKING", "PASS_USER_REVOKED", "PASS_UPDATED",
]


@app.route("/admin/events", methods=["GET"])
@require_admin_key
def admin_events():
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

"""
GUARDIAN -- role-based login.

Three accounts exist: owner, manager and junior. Each signs in with its own password and sees only what its
role allows (see PERMISSIONS). Earlier versions had only an optional shared password that was off unless
configured, so most runs never showed a login screen at all. From this version the login is always on.

Storage: .streamlit/users.json holds, per user, a random 16-byte salt and a PBKDF2-HMAC-SHA256 hash (200,000
iterations). No password is stored in plain text. If the file does not exist, GUARDIAN shows a one-off setup
screen that asks for the three passwords before anything else is reachable.

Limits, stated plainly: sessions live in Streamlit session state, passwords travel over whatever transport
Streamlit is served on (use HTTPS or an SSH tunnel on a shared network) and there is no multi-factor step. Failed
attempts are counted per account in .streamlit/lockout.json, so a restart does not clear a lockout (version 17 kept
them in process memory). Roles are enforced inside the functions that act (require() and the @requires decorator), not
only by hiding widgets; the SQLite file and secrets.toml are not protected from someone with shell access.

GUARDIAN_AUTH_DISABLED=1 skips the login and acts as owner. It exists for the automated test-suite and is ignored
unless pytest is running. The command-line tools call enter_cli_mode(), which can only happen in a process started
from a shell by someone who can already read every file.
"""

import hashlib
import functools
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path

import streamlit as st

USERS_PATH = Path(__file__).resolve().parent.parent / ".streamlit" / "users.json"
LOCKOUT_PATH = USERS_PATH.with_name("lockout.json")
ROLES = ("owner", "manager", "junior")
ITERATIONS = 200_000
MIN_LENGTH = 8
MAX_FAILURES, LOCK_SECONDS = 5, 30

ROLE_BLURB = {
    "owner": "Full access: credentials, scans, hunting, exports, data resets and user passwords.",
    "manager": "Runs scans, threat hunting and exports from saved connections. Cannot enter or change credentials, reset data or manage users.",
    "junior": "Read-only: Overview, Inventory, Scan Results, Threat Intelligence, Threat Hunting results and the Scorecard.",
}

# action -> roles allowed. Anything not listed is denied.
PERMISSIONS = {
    "view_connect": {"owner", "manager"},
    "edit_credentials": {"owner"},
    "run_scan": {"owner", "manager"},
    "reset_data": {"owner"},
    "wipe_credentials": {"owner"},
    "manage_users": {"owner"},
    "export": {"owner", "manager"},
    "load_demo": {"owner", "manager"},
    "refresh_feeds": {"owner", "manager"},
    "lookup_ip": {"owner", "manager"},
    "ingest_logs": {"owner", "manager"},
    "run_hunt": {"owner", "manager"},
    "simulate": {"owner", "manager"},
    "give_feedback": {"owner", "manager"},
}

_cli_mode = False


class PermissionDenied(Exception):
    """The signed-in role may not do this. Raised inside the function that acts, whatever the interface shows."""


def _load_failures():
    """username -> (count, locked_until), from disk, so a lockout survives a restart."""
    try:
        data = json.loads(LOCKOUT_PATH.read_text(encoding="utf-8"))
        return {u: (int(v[0]), float(v[1])) for u, v in data.items() if u in ROLES}
    except (OSError, ValueError, TypeError, IndexError, AttributeError):
        return {}


def _save_failures(failures):
    LOCKOUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = LOCKOUT_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(failures), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, LOCKOUT_PATH)


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return {"salt": salt.hex(), "hash": digest.hex(), "iterations": ITERATIONS}


def _verify(password, record):
    salt = bytes.fromhex(record["salt"])
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(record.get("iterations", ITERATIONS)))
    return hmac.compare_digest(digest.hex(), record["hash"])


def load_users():
    try:
        data = json.loads(USERS_PATH.read_text(encoding="utf-8"))
        return {r: data[r] for r in ROLES if r in data}
    except (FileNotFoundError, ValueError, KeyError):
        return {}


def save_users(users):
    USERS_PATH.parent.mkdir(parents=True, exist_ok=True)
    USERS_PATH.write_text(json.dumps(users, indent=2), encoding="utf-8")
    try:
        os.chmod(USERS_PATH, 0o600)
    except OSError:
        pass


def users_configured():
    return all(r in load_users() for r in ROLES)


def authenticate(username, password):
    """Return True for a correct password. Applies the per-account lockout."""
    failures = _load_failures()
    count, until = failures.get(username, (0, 0.0))
    if until > time.time():
        return False
    record = load_users().get(username)
    ok = bool(record) and _verify(password, record)
    if ok:
        failures.pop(username, None)
        _save_failures(failures)
        return True
    count += 1
    failures[username] = (0, time.time() + LOCK_SECONDS) if count >= MAX_FAILURES else (count, 0.0)
    _save_failures(failures)
    return False


def locked_for(username):
    return max(0, int(_load_failures().get(username, (0, 0.0))[1] - time.time()))


def _auth_bypassed():
    return os.environ.get("GUARDIAN_AUTH_DISABLED") == "1" and "pytest" in sys.modules


def enter_cli_mode():
    """For the tools/ scripts only: this process acts as owner. Nothing in the web app calls this."""
    global _cli_mode
    _cli_mode = True


def current_role():
    if _cli_mode or _auth_bypassed():
        return "owner"
    return st.session_state.get("role")


def can(action):
    return current_role() in PERMISSIONS.get(action, set())


def require(action):
    """Raises PermissionDenied unless the current role may do this. Used inside the functions that act."""
    if not can(action):
        raise PermissionDenied(f"The {current_role() or 'signed-out'} role may not do this ({action}).")


def requires(action):
    """Decorator form of require()."""
    def wrap(fn):
        @functools.wraps(fn)
        def inner(*a, **k):
            require(action)
            return fn(*a, **k)
        return inner
    return wrap


def denied(action_label="This action"):
    st.info(f"{action_label} is not available to the {current_role()} role.")


def _brand(subtitle):
    st.markdown(
        "<div style='max-width:420px;margin:8vh auto 0;text-align:center'>"
        "<span style='font-size:40px'>\U0001F6E1️</span>"
        "<h2 style='letter-spacing:2px;margin-bottom:0'>GUARDIAN</h2>"
        f"<p style='opacity:.7'>{subtitle}</p></div>", unsafe_allow_html=True)


def _setup_screen():
    _brand("First run: set a password for each of the three accounts.")
    _, mid, _ = st.columns([1, 2, 1])
    with mid, st.form("guardian_setup"):
        pws = {r: st.text_input(f"{r.capitalize()} password", type="password", help=ROLE_BLURB[r]) for r in ROLES}
        if st.form_submit_button("Create accounts", use_container_width=True):
            if any(len(p) < MIN_LENGTH for p in pws.values()):
                st.error(f"Each password needs at least {MIN_LENGTH} characters.")
            elif len(set(pws.values())) < len(ROLES):
                st.error("Use a different password for each account.")
            else:
                save_users({r: hash_password(p) for r, p in pws.items()})
                st.success("Accounts created. Sign in with one of them.")
                st.rerun()
    st.stop()


def require_login():
    """Call once, straight after st.set_page_config. Returns only when a role is signed in."""
    if _auth_bypassed() or st.session_state.get("role") in ROLES:
        return
    if not users_configured():
        _setup_screen()
    _brand("Sign in to continue.")
    _, mid, _ = st.columns([1, 2, 1])
    with mid, st.form("guardian_login"):
        user = st.selectbox("Account", ROLES, format_func=str.capitalize)
        pw = st.text_input("Password", type="password")
        st.caption(ROLE_BLURB[user])
        if st.form_submit_button("Sign in", use_container_width=True):
            wait = locked_for(user)
            if wait:
                st.error(f"Too many failed attempts. Try again in {wait} seconds.")
            elif authenticate(user, pw):
                st.session_state["role"] = user
                st.rerun()
            else:
                wait = locked_for(user)
                st.error(f"Too many failed attempts. Locked for {wait} seconds." if wait else "Incorrect password.")
    st.stop()


def logout():
    st.session_state.pop("role", None)


@requires("manage_users")
def change_password(role, new_password):
    if role not in ROLES or len(new_password) < MIN_LENGTH:
        return False
    users = load_users()
    users[role] = hash_password(new_password)
    save_users(users)
    return True

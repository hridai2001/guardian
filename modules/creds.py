"""
GUARDIAN -- credential handling.

Resolution order for every value: (1) typed into the UI this session (kept in
memory only, never written to disk), (2) .streamlit/secrets.toml, (3) environment
variable. The file is parsed fresh on every call, so editing or wiping it takes
effect immediately, with no stale cache.

"Disconnect" hides saved/environment credentials for the rest of the session.
"Wipe" blanks the secrets file on disk.
"""

import os
import tomllib
from pathlib import Path
import streamlit as st

from modules import auth

SECRETS_PATH = Path(__file__).resolve().parent.parent / ".streamlit" / "secrets.toml"

REQUIRED = {
    "aws": ["access_key_id", "secret_access_key"],
    "gcp": ["project_id"],
    "azure": ["tenant_id", "client_id", "client_secret", "subscription_id"],
    "otx": ["api_key"],
    "abuseipdb": ["api_key"],
    "nvd": ["api_key"],
}

ENV_MAP = {
    ("aws", "access_key_id"): "AWS_ACCESS_KEY_ID",
    ("aws", "secret_access_key"): "AWS_SECRET_ACCESS_KEY",
    ("aws", "region"): "AWS_DEFAULT_REGION",
    ("gcp", "project_id"): "GCP_PROJECT_ID",
    ("azure", "tenant_id"): "AZURE_TENANT_ID",
    ("azure", "client_id"): "AZURE_CLIENT_ID",
    ("azure", "client_secret"): "AZURE_CLIENT_SECRET",
    ("azure", "subscription_id"): "AZURE_SUBSCRIPTION_ID",
    ("otx", "api_key"): "OTX_API_KEY",
    ("abuseipdb", "api_key"): "ABUSEIPDB_API_KEY",
    ("nvd", "api_key"): "NVD_API_KEY",
}

TEMPLATE = """# GUARDIAN credentials. Leave a value empty to skip that service.
# Keep this file private (chmod 600). It is excluded from version control.

# Sign-in passwords are not kept here: they are stored as salted hashes in .streamlit/users.json.

[aws]
access_key_id     = ""
secret_access_key = ""
region            = "us-east-1"

[gcp]
project_id        = ""
# No key file needed: GUARDIAN uses Application Default Credentials (gcloud auth application-default login).

[azure]
tenant_id         = ""
client_id         = ""
client_secret     = ""
subscription_id   = ""
# A service principal with the Reader role on the subscription, plus the Graph application permissions
# User.Read.All, Directory.Read.All, Application.Read.All and Policy.Read.All for the Entra ID checks
# (AZ-IAM-02/03/04). Create one with:
#   az ad sp create-for-rbac --role Reader --scopes /subscriptions/<subscription_id>

[otx]
api_key           = ""   # free key from https://otx.alienvault.com

[abuseipdb]
api_key           = ""   # free key from https://www.abuseipdb.com

[nvd]
api_key           = ""   # optional, free from https://nvd.nist.gov/developers/request-an-api-key (makes CVSS lookups about 8x faster)
"""


def _file() -> dict:
    try:
        with open(SECRETS_PATH, "rb") as fh:
            return tomllib.load(fh)
    except (FileNotFoundError, tomllib.TOMLDecodeError):
        return {}


def _session() -> dict:
    return st.session_state.setdefault("creds", {})


def _disabled() -> set:
    return st.session_state.setdefault("creds_disabled", set())


def get(section: str, key: str):
    val = _session().get(section, {}).get(key)
    if val:
        return val
    if section in _disabled():
        return None
    val = _file().get(section, {}).get(key)
    if val:
        return str(val)
    env = ENV_MAP.get((section, key))
    if env and os.environ.get(env):
        return os.environ[env]
    return None


def is_configured(section: str) -> bool:
    return all(get(section, k) for k in REQUIRED[section])


def source_of(section: str):
    """Where the required values currently come from: session, file, environment, or None."""
    if not is_configured(section):
        return None
    req = REQUIRED[section][0]
    if _session().get(section, {}).get(req):
        return "this session (memory only)"
    if _file().get(section, {}).get(req):
        return "saved file"
    return "environment variable"


@auth.requires("edit_credentials")
def set_session(section: str, values: dict) -> None:
    clean = {k: v.strip() for k, v in values.items() if v and v.strip()}
    if clean:
        _session().setdefault(section, {}).update(clean)
        _disabled().discard(section)


@auth.requires("edit_credentials")
def disconnect(section: str) -> None:
    _session().pop(section, None)
    _disabled().add(section)


@auth.requires("wipe_credentials")
def wipe_file() -> None:
    SECRETS_PATH.parent.mkdir(parents=True, exist_ok=True)
    SECRETS_PATH.write_text(TEMPLATE)
    try:
        os.chmod(SECRETS_PATH, 0o600)
    except OSError:
        pass
    st.session_state["creds"] = {}
    st.session_state["creds_disabled"] = set()

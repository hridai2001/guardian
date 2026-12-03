"""
GUARDIAN -- secret scrubbing for everything written to the database, an export or a log.

CloudTrail records carry the caller's access key ID in userIdentity.accessKeyId, so without redaction every exported
event would hold one, and ScoutSuite's results list every user's key IDs. A key ID alone cannot sign a request, but it does
identify a credential and it matches the patterns a secret scanner looks for. Each one is replaced by a stable short
hash, so an analyst can still see that two calls used the same key without the file holding the key ID.
"""

import hashlib
import re
from typing import Any

_KEY_ID = re.compile(r"\b(?:AKIA|ASIA|AGPA|AROA|AIDA|ANPA|ANVA)[A-Z0-9]{16}\b")
# "name": "value" or name=value, for field names that hold a secret
_NAMED = re.compile(r"""(?ix)
    (["']?)(private_key|client_secret|secret_access_key|secretaccesskey|aws_secret_access_key|session_token|sessiontoken|
             access_token|refresh_token|id_token|api_key|apikey|password)\1
    (\s*[:=]\s*)
    (["'])(?!REDACTED)[^"']{1,4096}\4""")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_GOOGLE_TOKEN = re.compile(r"\bya29\.[A-Za-z0-9_\-.]{20,}")

# Patterns a scan of the finished outputs looks for (tools/secret_scan.py and the tests). ScoutSuite-style field NAMES
# with no value beside them are not secrets, so the named patterns need a value.
FINDERS = {"key_id": _KEY_ID, "named_secret": _NAMED, "private_key_pem": _PEM, "bearer": _BEARER, "jwt": _JWT,
           "google_token": _GOOGLE_TOKEN}


def _key_mark(m: re.Match) -> str:
    return "KEYID-" + hashlib.sha256(m.group(0).encode()).hexdigest()[:10]


def scrub(text: str) -> str:
    """text with every secret pattern removed. Text with none comes back unchanged."""
    if not text or not isinstance(text, str):
        return text
    text = _KEY_ID.sub(_key_mark, text)
    text = _NAMED.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}{m.group(4)}REDACTED{m.group(4)}", text)
    text = _PEM.sub("REDACTED-PRIVATE-KEY", text)
    text = _BEARER.sub("Bearer REDACTED", text)
    text = _JWT.sub("REDACTED-JWT", text)
    return _GOOGLE_TOKEN.sub("REDACTED-TOKEN", text)


def scrub_obj(obj: Any) -> Any:
    """A copy of a JSON-like structure with every string scrubbed (dictionary keys included)."""
    if isinstance(obj, str):
        return scrub(obj)
    if isinstance(obj, dict):
        return {scrub(k) if isinstance(k, str) else k: scrub_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub_obj(v) for v in obj]
    return obj


def findings_in(text: str) -> dict:
    """{pattern name: number of matches}, for the patterns present in text. The matched text is never returned."""
    return {name: n for name, rx in FINDERS.items() if (n := len(rx.findall(text or "")))}

"""
GUARDIAN -- Pillar 3 input from files, and the on-disk copy of everything ingested.

load_cloudtrail_folder() reads a folder of CloudTrail log files (.json, .json.gz, or whole .tar / .tar.gz /
.tgz archives, read as a stream and never extracted) and returns events in exactly the shape the live
CloudTrail pull produces, so the same Isolation Forest / LSTM / rules code scores them.

Every ingested event, live or from files, is also written to exports/ingested/<label>.jsonl.gz so that the
complete set can be exported later; the in-memory hunt keeps only what it needs.

Safety: files are only read, never executed or extracted, so a path-traversal name in an archive has nothing to
overwrite; symlinks (on disk and inside archives) are skipped; every file is capped after decompression and every
archive has a total size and member limit, so a decompression bomb cannot exhaust memory or run for ever; bad files are
counted and skipped. The web app may only read folders inside data/ (or GUARDIAN_INGEST_ROOT): see check_allowed().
Secrets in the records (the caller's access key ID sits in every CloudTrail record) are scrubbed before they are
written to the on-disk copy.
"""

import gzip
import io
import json
import os
import re
import tarfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from modules import auth
from modules.log_sources import _valid_ip, console_login_failure
from modules.redact import scrub

BASE_DIR = Path(__file__).resolve().parent.parent
SPOOL_DIR = BASE_DIR / "exports" / "ingested"
MAX_FILE_BYTES = 256 * 1024 * 1024          # per file, after decompression
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024 * 1024  # all members of one archive together, after decompression
MAX_ARCHIVE_MEMBERS = 100_000
DEFAULT_MAX_EVENTS = 300_000
JSON_NAMES = (".json", ".json.gz")
TAR_NAMES = (".tar", ".tar.gz", ".tgz")


class IngestError(Exception):
    pass


# ---------------------------------------------------------------- normalising

def normalize_record(rec):
    """One CloudTrail record -> (event | None, reason). reason is '' when the event is kept."""
    if not isinstance(rec, dict):
        return None, "bad"
    when = rec.get("eventTime")
    if not isinstance(when, str):
        return None, "bad"
    try:
        dt = datetime.fromisoformat(when.replace("Z", "+00:00"))
    except ValueError:
        return None, "bad"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ident = rec.get("userIdentity")
    ident = ident if isinstance(ident, dict) else {}
    if ident.get("type") == "AWSService":
        return None, "service"
    actor = (ident.get("userName") or ident.get("arn") or ident.get("principalId")
             or ident.get("accountId") or ident.get("invokedBy") or "unknown")
    return {
        "time": dt.astimezone(timezone.utc),
        "actor": str(actor)[:200],
        "ip": _valid_ip(rec.get("sourceIPAddress")),
        "region": rec.get("awsRegion") if isinstance(rec.get("awsRegion"), str) else None,
        "name": str(rec.get("eventName") or ""),
        "service": str(rec.get("eventSource") or ""),
        "error": (rec.get("errorCode") if isinstance(rec.get("errorCode"), str) else None) or console_login_failure(rec),
        "root": ident.get("type") == "Root",
        "service_role": ":assumed-role/AWSServiceRoleFor" in str(ident.get("arn") or "") or "/aws-service-role/" in
                        str((((ident.get("sessionContext") or {}).get("sessionIssuer")) or {}).get("arn") or ""),
        "agent": str(rec.get("userAgent") or "")[:300],
        "raw": json.dumps(rec, separators=(",", ":"), default=str),      # compact text keeps memory low
    }, ""


# ---------------------------------------------------------------- reading files

def _decode(data: bytes):
    if data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("file is larger than the safety limit after decompression")
    doc = json.loads(data)
    records = doc.get("Records") if isinstance(doc, dict) else doc
    if not isinstance(records, list):
        raise ValueError("no 'Records' array")
    return records


def _iter_blobs(root: Path, summary: dict):
    """Yields (label, bytes) for every candidate file; problems are counted, not raised."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for fn in sorted(filenames):
            path = Path(dirpath) / fn
            low = fn.lower()
            is_json, is_tar = low.endswith(JSON_NAMES), low.endswith(TAR_NAMES)
            if not (is_json or is_tar) or path.is_symlink():
                continue
            if is_json:
                summary["files_found"] += 1
                try:
                    if path.stat().st_size > MAX_FILE_BYTES:
                        raise ValueError("file is larger than the safety limit")
                    yield str(path.relative_to(root)), path.read_bytes()
                except (OSError, ValueError) as exc:
                    _fail(summary, str(path.relative_to(root)), exc)
                continue
            try:
                with tarfile.open(path, "r|*") as tar:             # streaming: nothing is extracted to disk
                    total, members = 0, 0
                    for member in tar:
                        members += 1
                        total += max(member.size, 0)
                        if members > MAX_ARCHIVE_MEMBERS or total > MAX_ARCHIVE_BYTES:
                            _fail(summary, str(path.relative_to(root)), ValueError("archive is over the safety limit"))
                            break
                        if not member.isfile() or not member.name.lower().endswith(JSON_NAMES):
                            continue
                        summary["files_found"] += 1
                        label = f"{path.relative_to(root)}::{member.name}"
                        if member.size > MAX_FILE_BYTES:
                            _fail(summary, label, ValueError("file is larger than the safety limit"))
                            continue
                        fh = tar.extractfile(member)
                        if fh is not None:
                            yield label, fh.read()
            except (tarfile.TarError, OSError, EOFError) as exc:
                _fail(summary, str(path.relative_to(root)), exc)


def _fail(summary: dict, label: str, exc: Exception) -> None:
    summary["files_failed"] += 1
    if len(summary["failures"]) < 5:
        summary["failures"].append(f"{label}: {type(exc).__name__}")


def check_allowed(folder: str) -> None:
    """Raises IngestError unless folder is inside data/ (or GUARDIAN_INGEST_ROOT), after symlinks and '..' are resolved.
    The web app calls this, so a signed-in user cannot point GUARDIAN at any folder the server can read."""
    allowed = Path(os.environ.get("GUARDIAN_INGEST_ROOT") or BASE_DIR / "data").expanduser().resolve()
    target = Path(str(folder).strip()).expanduser().resolve()
    if target != allowed and allowed not in target.parents:
        raise IngestError(f"Only folders inside {allowed} can be ingested. Copy the logs there, or set "
                          f"GUARDIAN_INGEST_ROOT.")


@auth.requires("ingest_logs")
def load_cloudtrail_folder(folder: str, max_events: int = DEFAULT_MAX_EVENTS, label: str = "AWS-FILES"):
    """Returns (events, summary). Files are read in name order, so a cap keeps the earliest files."""
    root = Path(str(folder).strip()).expanduser()
    if not root.is_dir():
        raise IngestError(f"Folder not found: {root}")
    root = root.resolve()
    summary = {"folder": str(root), "files_found": 0, "files_read": 0, "files_failed": 0, "failures": [],
               "records": 0, "kept": 0, "skipped_service": 0, "skipped_bad": 0, "duplicates": 0,
               "truncated": False, "first_event": None, "last_event": None, "identity_types": {},
               "distinct_actors": 0}
    events, seen_ids, idents, actors = [], set(), Counter(), set()
    with Spool(label) as spool:
        for blob_label, data in _iter_blobs(root, summary):
            try:
                records = _decode(data)
            except (ValueError, OSError, EOFError) as exc:
                _fail(summary, blob_label, exc)
                continue
            summary["files_read"] += 1
            for rec in records:
                summary["records"] += 1
                event, why = normalize_record(rec)
                if event is None:
                    summary["skipped_service" if why == "service" else "skipped_bad"] += 1
                    continue
                eid = rec.get("eventID")
                if isinstance(eid, str):
                    key = hash(eid)
                    if key in seen_ids:
                        summary["duplicates"] += 1
                        continue
                    seen_ids.add(key)
                if len(events) >= max_events:
                    summary["truncated"] = True
                    break
                events.append(event)
                spool.write(event)
                idents[(rec.get("userIdentity") or {}).get("type", "none") if isinstance(rec.get("userIdentity"), dict) else "none"] += 1
                actors.add(event["actor"])
            if summary["truncated"]:
                break
    if summary["files_found"] == 0:
        raise IngestError(f"No CloudTrail files found under {root}. Expected .json or .json.gz files, or .tar / "
                          f".tar.gz archives containing them. If the dataset is still packed in another format "
                          f"(.zip, .7z), unpack it first.")
    if not events:
        raise IngestError(f"{summary['files_found']} files were found under {root} but none held usable CloudTrail "
                          f"records ({summary['files_failed']} failed to parse). First problems: "
                          f"{'; '.join(summary['failures']) or 'none recorded'}.")
    summary["kept"] = len(events)
    summary["first_event"] = min(e["time"] for e in events).strftime("%Y-%m-%d %H:%M UTC")
    summary["last_event"] = max(e["time"] for e in events).strftime("%Y-%m-%d %H:%M UTC")
    summary["identity_types"] = dict(idents.most_common(8))
    summary["distinct_actors"] = len(actors)
    return events, summary


# ---------------------------------------------------------------- on-disk copy of everything ingested

def _safe_label(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", label)[:60] or "events"


def spool_path(label: str) -> Path:
    return SPOOL_DIR / f"{_safe_label(label)}.jsonl.gz"


class Spool:
    """Streams normalised events to a gzip JSON-lines file. The file appears only when complete."""

    def __init__(self, label: str):
        SPOOL_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(SPOOL_DIR, 0o700)
        self.final = spool_path(label)
        self.tmp = self.final.with_suffix(".tmp")
        self.fh = None
        self.count = 0

    def __enter__(self):
        self.tmp.touch(mode=0o600)
        os.chmod(self.tmp, 0o600)
        self.fh = gzip.open(self.tmp, "wt", encoding="utf-8")
        return self

    def write(self, e: dict) -> None:
        raw = scrub(e["raw"] if isinstance(e["raw"], str) else json.dumps(e["raw"], separators=(",", ":"), default=str))
        ident = ""
        if not isinstance(e["raw"], str) and isinstance(e["raw"], dict):
            u = e["raw"].get("userIdentity")
            ident = u.get("type", "") if isinstance(u, dict) else ""
            if not ident and isinstance(e["raw"].get("protoPayload"), dict):      # GCP: user or service account
                subj = ((e["raw"]["protoPayload"].get("authenticationInfo") or {}).get("principalSubject") or "")
                ident = subj.split(":", 1)[0] if ":" in subj else ""
        elif isinstance(e["raw"], str):
            m = re.search(r'"userIdentity":\{[^{}]*?"type":"([^"]*)"', raw)
            ident = m.group(1) if m else ""
        self.fh.write(json.dumps({
            "time": e["time"].isoformat(), "epoch": int(e["time"].timestamp()), "actor": e["actor"], "ip": e["ip"],
            "region": e["region"], "event_name": e["name"], "event_source": e["service"], "error_code": e["error"],
            "root": bool(e["root"]), "identity_type": ident, "user_agent": e.get("agent", ""),
            "raw_json": raw}, default=str) + "\n")
        self.count += 1

    def __exit__(self, exc_type, exc, tb):
        self.fh.close()
        if exc_type is None:
            os.replace(self.tmp, self.final)
        else:
            self.tmp.unlink(missing_ok=True)
        return False


def spool_events(label: str, events) -> int:
    with Spool(label) as sp:
        for e in events:
            sp.write(e)
    return sp.count


def iter_spool(label: str):
    path = spool_path(label)
    if not path.exists():
        return
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            yield json.loads(line)

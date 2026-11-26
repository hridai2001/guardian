"""
GUARDIAN -- persistence (SQLite). Every query is parameterised.

Schema version 6. Older databases from version 3 on are upgraded in place (a backup copy is kept next to them), so
saved scans and expert feedback survive. Anything older is backed up, then replaced. The file and its backups hold
account details, so they are kept private to the owner (mode 600). Every function that changes data checks the
signed-in role itself (see modules/auth.py), and text from cloud logs is scrubbed of secrets before it is stored.
"""

import json
import os
import re
import shutil
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import List, Dict, Any

from modules import auth
from modules.redact import scrub, scrub_obj

DB_PATH = Path(__file__).parent / "guardian.db"
SCHEMA_VERSION = 6


def _private(path: Path) -> None:
    """Owner read/write only."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _backup(path: Path, suffix: str) -> None:
    target = path.with_suffix(suffix)
    shutil.copy(path, target)
    _private(target)


@contextmanager
def conn_ctx():
    new = not Path(DB_PATH).exists()
    conn = sqlite3.connect(DB_PATH)
    if new:
        _private(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _migrate_3_to_4(path: Path) -> None:
    """Additive upgrade: CVSS columns on advisories, rating-time score on feedback."""
    _backup(path, ".v3.bak")
    with sqlite3.connect(path) as c:
        cols = lambda t: {r[1] for r in c.execute(f"PRAGMA table_info({t})")}  # noqa: E731 - fixed table names
        if "cvss" not in cols("advisories"):
            c.execute("ALTER TABLE advisories ADD COLUMN cvss REAL")
            c.execute("ALTER TABLE advisories ADD COLUMN cvss_version TEXT NOT NULL DEFAULT ''")
            for aid, title in c.execute("SELECT advisory_id, title FROM advisories").fetchall():
                m = re.search(r"\(CVSS ([0-9]+(?:\.[0-9])?)\)", title or "")
                if m:                                   # NVD titles already carried the score
                    c.execute("UPDATE advisories SET cvss = ? WHERE advisory_id = ?", (float(m.group(1)), aid))
        if "relevance" not in cols("expert_feedback"):
            c.execute("ALTER TABLE expert_feedback ADD COLUMN relevance REAL")
            c.execute("ALTER TABLE expert_feedback ADD COLUMN rank INTEGER")
            c.execute("ALTER TABLE expert_feedback ADD COLUMN engine TEXT NOT NULL DEFAULT ''")
        c.execute("PRAGMA user_version = 4")


def _migrate_4_to_5(path: Path) -> None:
    """Additive upgrade: vendor and product on advisories. Existing rows (including labelled demo rows) are kept."""
    _backup(path, ".v4.bak")
    with sqlite3.connect(path) as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(advisories)")}
        if "vendor" not in cols:
            c.execute("ALTER TABLE advisories ADD COLUMN vendor TEXT NOT NULL DEFAULT ''")
            c.execute("ALTER TABLE advisories ADD COLUMN product TEXT NOT NULL DEFAULT ''")
        c.execute("PRAGMA user_version = 5")



_EVAL_TABLE = """CREATE TABLE IF NOT EXISTS eval_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, engine TEXT NOT NULL,
            ran_at TEXT NOT NULL DEFAULT (datetime('now')), summary_json TEXT NOT NULL,
            detail_json TEXT NOT NULL DEFAULT '[]')"""


def _migrate_5_to_6(path: Path) -> None:
    """Version 17 adds eval_runs (probe-check and length-check results). Nothing else changes, so the existing
    scans, advisories, alerts and ratings are kept (a copy of the version 5 file is left beside it)."""
    _backup(path, ".v5.bak")
    with sqlite3.connect(path) as c:
        c.execute(_EVAL_TABLE)
        c.execute("PRAGMA user_version = 6")


def init_db() -> None:
    if DB_PATH.exists():
        _private(DB_PATH)
        with sqlite3.connect(DB_PATH) as c:
            version = c.execute("PRAGMA user_version").fetchone()[0]
            has_tables = c.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
        if has_tables and version == 3:
            _migrate_3_to_4(DB_PATH)
            version = 4
        if has_tables and version == 4:
            _migrate_4_to_5(DB_PATH)
            version = 5
        if has_tables and version == 5:
            _migrate_5_to_6(DB_PATH)
            version = 6
        if has_tables and version != SCHEMA_VERSION:
            _backup(DB_PATH, f".v{version}.bak")
            DB_PATH.unlink()
    with conn_ctx() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS scan_runs (
            cloud TEXT PRIMARY KEY, source TEXT NOT NULL, account_label TEXT NOT NULL,
            scanned_at TEXT NOT NULL DEFAULT (datetime('now')), notes_json TEXT NOT NULL DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS scan_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT, cloud TEXT NOT NULL, control_id TEXT NOT NULL,
            description TEXT NOT NULL, domain TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL,
            resource TEXT NOT NULL, remediation TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS advisories (
            advisory_id TEXT PRIMARY KEY, title TEXT NOT NULL, source TEXT NOT NULL,
            mitre_technique TEXT NOT NULL, text TEXT NOT NULL, url TEXT NOT NULL DEFAULT '',
            published TEXT NOT NULL DEFAULT '', fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            cvss REAL, cvss_version TEXT NOT NULL DEFAULT '', vendor TEXT NOT NULL DEFAULT '',
            product TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS feed_runs (
            feed TEXT PRIMARY KEY, ok INTEGER NOT NULL, message TEXT NOT NULL, count INTEGER NOT NULL,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')));
        CREATE TABLE IF NOT EXISTS expert_feedback (
            advisory_id TEXT PRIMARY KEY, title TEXT NOT NULL,
            verdict TEXT NOT NULL CHECK (verdict IN ('agree','disagree')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            relevance REAL, rank INTEGER, engine TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS anomaly_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, cloud TEXT NOT NULL, source TEXT NOT NULL,
            title TEXT NOT NULL, detail TEXT NOT NULL, mitre_technique TEXT NOT NULL,
            anomaly_score REAL NOT NULL, severity TEXT NOT NULL, raw_event_json TEXT NOT NULL,
            src_ip TEXT, actor TEXT NOT NULL DEFAULT '', triggered_by TEXT NOT NULL DEFAULT 'model',
            detected_at TEXT NOT NULL DEFAULT (datetime('now')));
        CREATE TABLE IF NOT EXISTS hunt_runs (
            cloud TEXT PRIMARY KEY, source TEXT NOT NULL, events INTEGER NOT NULL, windows INTEGER NOT NULL,
            seconds REAL NOT NULL, message TEXT NOT NULL, ran_at TEXT NOT NULL DEFAULT (datetime('now')),
            eval_json TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS inventory (
            cloud TEXT PRIMARY KEY, source TEXT NOT NULL, collected_at TEXT NOT NULL DEFAULT (datetime('now')),
            data_json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS ip_reputation (
            ip TEXT PRIMARY KEY, score INTEGER NOT NULL, country TEXT NOT NULL, isp TEXT NOT NULL,
            reports INTEGER NOT NULL, checked_at TEXT NOT NULL DEFAULT (datetime('now')));
        """)
        c.execute(_EVAL_TABLE)
        c.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")


# ---- scans -----------------------------------------------------------------

@auth.requires("run_scan")
def save_scan(cloud: str, findings: List[Any], source: str, account_label: str, notes: dict,
              inventory: dict = None) -> None:
    with conn_ctx() as c:
        c.execute("DELETE FROM scan_findings WHERE cloud = ?", (cloud,))
        c.executemany(
            """INSERT INTO scan_findings (cloud, control_id, description, domain, severity, status,
               resource, remediation, evidence) VALUES (?,?,?,?,?,?,?,?,?)""",
            [(cloud, f.control_id, f.description, f.domain, f.severity, f.status, scrub(f.resource),
              f.remediation, scrub(f.evidence)) for f in findings])
        c.execute("""INSERT INTO scan_runs (cloud, source, account_label, scanned_at, notes_json)
                     VALUES (?,?,?,datetime('now'),?)
                     ON CONFLICT(cloud) DO UPDATE SET source=excluded.source,
                     account_label=excluded.account_label, scanned_at=excluded.scanned_at,
                     notes_json=excluded.notes_json""",
                  (cloud, source, account_label, scrub(json.dumps(notes))))
        if inventory is not None:
            c.execute("""INSERT OR REPLACE INTO inventory (cloud, source, collected_at, data_json)
                         VALUES (?,?,datetime('now'),?)""", (cloud, source, scrub(json.dumps(inventory, default=str))))


def load_all_scans() -> Dict[str, List[Dict[str, Any]]]:
    with conn_ctx() as c:
        rows = c.execute("SELECT * FROM scan_findings ORDER BY cloud, id").fetchall()
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        grouped.setdefault(r["cloud"], []).append(dict(r))
    return grouped


def load_scan_runs() -> Dict[str, Dict[str, Any]]:
    with conn_ctx() as c:
        rows = c.execute("SELECT * FROM scan_runs").fetchall()
    return {r["cloud"]: {**dict(r), "notes": json.loads(r["notes_json"])} for r in rows}


# ---- advisories and feedback -------------------------------------------------

@auth.requires("refresh_feeds")
def save_advisories(items: List[Dict[str, Any]], status: Dict[str, tuple]) -> None:
    with conn_ctx() as c:
        known = {r["advisory_id"]: (r["cvss"], r["cvss_version"])
                 for r in c.execute("SELECT advisory_id, cvss, cvss_version FROM advisories WHERE cvss IS NOT NULL")}
        # Only feeds that answered this time are replaced. A feed that failed or returned nothing (no API key this
        # session, network error) keeps its earlier advisories; version 15 deleted them, which silently dropped
        # every OTX pulse from the ranking when the key had not been entered.
        for feed, (ok, _msg, count) in status.items():
            if ok and count:
                c.execute("DELETE FROM advisories WHERE source = ? AND advisory_id NOT LIKE 'DEMO:%'", (feed,))
        rows = []
        for i in items:
            cvss, ver = i.get("cvss"), i.get("cvss_version", "")
            if cvss is None and i["advisory_id"] in known:      # a refresh must not wipe an earlier lookup
                cvss, ver = known[i["advisory_id"]]
            rows.append((i["advisory_id"], i["title"], i["source"], i["mitre_technique"], i["text"],
                         i.get("url", ""), i.get("published", ""), cvss, ver or "", i.get("vendor", ""), i.get("product", "")))
        c.executemany(
            """INSERT OR REPLACE INTO advisories (advisory_id, title, source, mitre_technique, text, url, published,
               cvss, cvss_version, vendor, product) VALUES (?,?,?,?,?,?,?,?,?,?,?)""", rows)
        for feed, (ok, msg, count) in status.items():
            c.execute("""INSERT OR REPLACE INTO feed_runs (feed, ok, message, count, fetched_at)
                         VALUES (?,?,?,?,datetime('now'))""", (feed, int(ok), msg, count))


@auth.requires("refresh_feeds")
def save_cvss(advisory_id: str, score: float, version: str) -> None:
    with conn_ctx() as c:
        c.execute("UPDATE advisories SET cvss = ?, cvss_version = ? WHERE advisory_id = ?",
                  (float(score), str(version), advisory_id))


def load_advisories() -> List[Dict[str, Any]]:
    with conn_ctx() as c:
        return [dict(r) for r in c.execute("SELECT * FROM advisories").fetchall()]


def feed_holdings() -> Dict[str, Dict[str, Any]]:
    """source -> {"count": stored advisories, "fetched_at": when the newest of them was fetched}."""
    with conn_ctx() as c:
        rows = c.execute("SELECT source, count(*) AS n, max(fetched_at) AS f FROM advisories GROUP BY source").fetchall()
    return {r["source"]: {"count": r["n"], "fetched_at": r["f"]} for r in rows}


def load_feed_runs() -> List[Dict[str, Any]]:
    with conn_ctx() as c:
        return [dict(r) for r in c.execute("SELECT * FROM feed_runs ORDER BY feed").fetchall()]


@auth.requires("give_feedback")
def set_feedback(advisory_id: str, title: str, verdict: str, relevance: float = None,
                 rank: int = None, engine: str = "") -> None:
    """relevance, rank and engine are what GUARDIAN showed the reviewer at the moment of rating."""
    if verdict not in ("agree", "disagree"):
        raise ValueError("verdict must be 'agree' or 'disagree'")
    with conn_ctx() as c:
        c.execute("""INSERT INTO expert_feedback (advisory_id, title, verdict, updated_at, relevance, rank, engine)
                     VALUES (?,?,?,datetime('now'),?,?,?)
                     ON CONFLICT(advisory_id) DO UPDATE SET verdict=excluded.verdict,
                     title=excluded.title, updated_at=excluded.updated_at, relevance=excluded.relevance,
                     rank=excluded.rank, engine=excluded.engine""",
                  (advisory_id, title, verdict, relevance, rank, engine))


def load_feedback_rows() -> List[Dict[str, Any]]:
    with conn_ctx() as c:
        return [dict(r) for r in c.execute("SELECT * FROM expert_feedback ORDER BY updated_at, advisory_id")]


def get_all_feedback() -> Dict[str, str]:
    with conn_ctx() as c:
        return {r["advisory_id"]: r["verdict"] for r in c.execute("SELECT advisory_id, verdict FROM expert_feedback")}


# ---- anomalies and IP reputation ----------------------------------------------

@auth.requires("run_hunt")
def save_anomalies(cloud: str, source: str, events: List[Any], stats: dict, message: str,
                   evaluation: dict = None) -> None:
    with conn_ctx() as c:
        c.execute("DELETE FROM anomaly_events WHERE cloud = ?", (cloud,))
        c.executemany(
            """INSERT INTO anomaly_events (cloud, source, title, detail, mitre_technique, anomaly_score,
               severity, raw_event_json, src_ip, actor, triggered_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            [(cloud, source, e.title, scrub(e.detail), e.mitre_technique, e.anomaly_score, e.severity,
              json.dumps(scrub_obj(e.raw_event), default=str), e.src_ip, e.actor, e.triggered_by) for e in events])
        c.execute("""INSERT OR REPLACE INTO hunt_runs (cloud, source, events, windows, seconds, message, ran_at, eval_json)
                     VALUES (?,?,?,?,?,?,datetime('now'),?)""",
                  (cloud, source, stats.get("events", 0), stats.get("windows", 0), stats.get("seconds", 0.0), message,
                   json.dumps(evaluation, default=str) if evaluation else ""))


@auth.requires("lookup_ip")
def rerate_anomaly(alert_id: int, severity: str, extra_evidence: str) -> None:
    """Lowers or raises one stored alert after later evidence (for example AbuseIPDB's network provider), and
    records why in its evidence list and detail, so the change is visible in every export."""
    if severity not in ("critical", "high", "medium", "low"):
        raise ValueError("bad severity")
    with conn_ctx() as c:
        row = c.execute("SELECT detail, raw_event_json FROM anomaly_events WHERE id = ?", (alert_id,)).fetchone()
        if row is None:
            return
        raw = json.loads(row["raw_event_json"])
        if extra_evidence in raw.get("evidence", []):
            return
        raw.setdefault("evidence", []).append(extra_evidence)
        raw["rerated"] = {"to": severity, "reason": extra_evidence}
        c.execute("UPDATE anomaly_events SET severity = ?, detail = ?, raw_event_json = ? WHERE id = ?",
                  (severity, f"{row['detail']} [re-rated {severity}: {extra_evidence}]", json.dumps(raw, default=str),
                   alert_id))


def load_anomalies() -> List[Dict[str, Any]]:
    with conn_ctx() as c:
        rows = c.execute("""SELECT * FROM anomaly_events ORDER BY
            CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
            anomaly_score""").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["raw_event"] = json.loads(d.pop("raw_event_json"))
        out.append(d)
    return out


def load_hunt_runs() -> Dict[str, Dict[str, Any]]:
    with conn_ctx() as c:
        rows = {r["cloud"]: dict(r) for r in c.execute("SELECT * FROM hunt_runs")}
    for r in rows.values():
        r["evaluation"] = json.loads(r.pop("eval_json")) if r.get("eval_json") else None
    return rows


def load_inventory() -> Dict[str, Dict[str, Any]]:
    with conn_ctx() as c:
        return {r["cloud"]: {"source": r["source"], "collected_at": r["collected_at"],
                             "data": json.loads(r["data_json"])} for r in c.execute("SELECT * FROM inventory")}


@auth.requires("lookup_ip")
def save_ip_reputation(ip: str, rep: dict) -> None:
    with conn_ctx() as c:
        c.execute("""INSERT OR REPLACE INTO ip_reputation (ip, score, country, isp, reports, checked_at)
                     VALUES (?,?,?,?,?,datetime('now'))""",
                  (ip, rep["score"], rep["country"], rep["isp"], rep["reports"]))


def load_ip_reputation() -> Dict[str, Dict[str, Any]]:
    with conn_ctx() as c:
        return {r["ip"]: dict(r) for r in c.execute("SELECT * FROM ip_reputation")}


# ---- resets --------------------------------------------------------------------

@auth.requires("reset_data")
def reset_scan_and_hunt_data() -> None:
    with conn_ctx() as c:
        c.execute("DELETE FROM scan_findings")
        c.execute("DELETE FROM scan_runs")
        c.execute("DELETE FROM anomaly_events")
        c.execute("DELETE FROM hunt_runs")
        c.execute("DELETE FROM ip_reputation")
        c.execute("DELETE FROM inventory")


@auth.requires("reset_data")
def reset_feedback() -> None:
    with conn_ctx() as c:
        c.execute("DELETE FROM expert_feedback")


# ---- evaluation runs (probe check, length check) ------------------------------------------------------------

@auth.requires("refresh_feeds")
def save_eval_run(kind: str, engine: str, summary: Any, detail: Any = None) -> None:
    """Keeps the result of an evaluation (kind 'probe_check' or 'length_check') so it survives the session and
    travels with guardian.db. Version 16 kept probe-check results in the session only."""
    with conn_ctx() as c:
        c.execute("INSERT INTO eval_runs (kind, engine, summary_json, detail_json) VALUES (?,?,?,?)",
                  (kind, engine, json.dumps(summary, default=str), json.dumps(detail or [], default=str)))


def load_eval_runs(kind: str = None) -> List[Dict[str, Any]]:
    """Newest first. Each run: id, kind, engine, ran_at, summary, detail."""
    q = "SELECT id, kind, engine, ran_at, summary_json, detail_json FROM eval_runs"
    args: tuple = ()
    if kind:
        q, args = q + " WHERE kind = ?", (kind,)
    with conn_ctx() as c:
        rows = c.execute(q + " ORDER BY id DESC", args).fetchall()
    return [{"id": r[0], "kind": r[1], "engine": r[2], "ran_at": r[3], "summary": json.loads(r[4]),
             "detail": json.loads(r[5])} for r in rows]

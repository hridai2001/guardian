"""
GUARDIAN -- research exports. Every function builds plain rows from data GUARDIAN already holds and writes a
timestamped file under exports/ (next to app.py). Nothing here talks to the network.

Each export carries a data_source column (live, files, sim, demo, live feed) so that simulated or demo rows can never be
mistaken for real measurements when the files are analysed later.
"""

import csv
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from modules import auth, cis_mapping, ingest
from modules.cis_scanner import check_text
from modules.redact import scrub, scrub_obj
from modules.scoring import control_summary

UA_TAG = "GUARDIAN/"          # same tag as modules.cloud_connectors.UA_TAG (not imported: exports must not pull in cloud SDKs)
LAB_TAG = "guardian-lab-activity/"   # same tag as modules.anomaly_hunt.LAB_UA_TAG

EXPORT_DIR = Path(__file__).resolve().parent.parent / "exports"
PROGRESS_EVERY = 50_000       # rows between progress lines of the all-events export

FINDING_FIELDS = ["provider", "control_id", "cis_benchmark", "cis_version", "cis_section", "cis_other_versions",
                  "cis_confidence", "resource", "severity", "status", "check", "description", "domain", "evidence",
                  "data_source", "account_label", "scanned_at"]
CONTROL_FIELDS = ["provider", "control_id", "cis_benchmark", "cis_version", "cis_section", "cis_other_versions",
                  "cis_confidence", "domain", "severity", "status", "check", "description", "resources_checked",
                  "resources_failed", "resources_unknown", "not_applicable_reason", "failed_resources", "data_source",
                  "account_label", "scanned_at"]
ADVISORY_FIELDS = ["rank", "advisory_id", "source", "cvss", "cvss_version", "advisory_text", "priority", "high_priority",
                   "text_similarity", "text_similarity_raw", "text_score", "applicability", "applicability_reason",
                   "text_status", "subject", "matched_finding", "advisory_length", "engine", "other_engine", "other_engine_rank",
                   "other_engine_priority", "other_engine_text_score", "other_engine_matched_finding",
                   "expert_verdict", "title", "mitre_technique", "mitre_origin", "published", "url", "data_source"]
EVAL_FIELDS = ["run_id", "kind", "engine", "ran_at", "probe_set", "metric", "value"]
FEEDBACK_FIELDS = ["advisory_id", "title", "verdict", "relevance", "relevance_origin", "rank", "engine", "rated_at"]
ALERT_FIELDS = ["alert_id", "provider", "data_source", "window_start_utc", "detected_at", "severity", "title",
                "mitre_technique", "anomaly_score", "triggered_by", "actor", "src_ip", "windows_merged",
                "evidence", "rule_hits", "write_calls", "detail", "run_note", "raw_event_json", "reviewer_label",
                "reviewer_notes"]
EVENT_FIELDS = ["time_utc", "epoch", "actor", "ip", "region", "event_name", "event_source", "error_code", "root",
                "identity_type", "user_agent", "guardian_call", "lab_activity_call", "flagged", "alert_severity", "alert_technique", "alert_title", "raw_json"]

SCORECARD_FIELDS = ["provider", "scope", "domain", "maturity_score", "risk_score", "controls", "evaluated", "passed", "failed",
                    "unknown", "not_applicable", "failing_resources", "data_source", "account_label", "scanned_at"]

_NUMBER = re.compile(r"-?\d+(\.\d+)?([eE][-+]?\d+)?$")


def cell(v):
    """Spreadsheet-safe, secret-free cell: text that Excel or LibreOffice would run as a formula gets a leading
    apostrophe, and secrets are scrubbed. Numbers and None pass through so analysis code reads them back exactly."""
    if isinstance(v, str) and v:
        v = scrub(v)
        if v[0] in "=+@\t\r" or (v[0] == "-" and len(v) > 1 and not _NUMBER.match(v)):
            return "'" + v
    return "" if v is None else v


def _target(name: str, ext: str) -> Path:
    EXPORT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(EXPORT_DIR, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return EXPORT_DIR / f"{re.sub(r'[^A-Za-z0-9_-]', '_', name)}_{stamp}.{ext}"


def _open_private(path: Path, **kw):
    """Exports hold account details: created with owner-only permissions, never world-readable even for a moment."""
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8", **kw)


@auth.requires("export")
def write_csv(name: str, fields, rows) -> Path:
    path = _target(name, "csv")
    with _open_private(path, newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: cell(r.get(k)) for k in fields})
    return path


@auth.requires("export")
def write_json(name: str, obj) -> Path:
    path = _target(name, "json")
    with _open_private(path) as fh:
        fh.write(json.dumps(scrub_obj(json.loads(json.dumps(obj, default=str))), indent=2))
    return path


# ---------------------------------------------------------------- Scan Results

def findings_rows(scans: dict, runs: dict):
    out = []
    for cloud, rows in scans.items():
        run = runs.get(cloud, {})
        for r in rows:
            cis = cis_mapping.lookup(r["control_id"], cloud)
            out.append({"provider": cloud, "control_id": r["control_id"], "cis_benchmark": cis["benchmark"],
                        "cis_version": cis["version"], "cis_section": cis["section"],
                        "cis_other_versions": cis["other_versions"], "cis_confidence": cis["confidence"],
                        "resource": r["resource"],
                        "severity": r["severity"], "status": r["status"], "description": r["description"],
                        "check": check_text(r["control_id"], r["description"]),
                        "domain": r["domain"], "evidence": r["evidence"], "data_source": run.get("source", ""),
                        "account_label": run.get("account_label", ""), "scanned_at": run.get("scanned_at", "")})
    return out


CIS_CONFIDENCE = ("verified", "approximate")


def control_rows(scans: dict, runs: dict, cis_only: bool = True):
    """One row per control (see modules/scoring.py): the unit every score in the app is computed on.

    This is the file for comparing GUARDIAN with other CIS tools such as ScoutSuite, so by default it keeps only
    controls with a CIS section in some benchmark version (confidence verified or approximate). Controls outside
    CIS (GuardDuty, unused security groups, ...) stay in the per-resource findings export."""
    out = []
    for c in control_summary([r for rows in scans.values() for r in rows]):
        cis = cis_mapping.lookup(c["control_id"], c["cloud"])
        if cis_only and cis["confidence"] not in CIS_CONFIDENCE:
            continue
        run = runs.get(c["cloud"], {})
        out.append({"provider": c["cloud"], "control_id": c["control_id"], "cis_benchmark": cis["benchmark"],
                    "cis_version": cis["version"], "cis_section": cis["section"],
                    "cis_other_versions": cis["other_versions"], "cis_confidence": cis["confidence"],
                    "domain": c["domain"], "severity": c["severity"], "status": c["status"], "check": c["check"],
                    "description": c["description"], "resources_checked": c["resources"],
                    "resources_failed": c["failing_resources"], "resources_unknown": c["unknown"],
                    "not_applicable_reason": c.get("na_reason", "") if c["status"] == "na" else "",
                    "failed_resources": "; ".join(c["failing"]), "data_source": run.get("source", ""),
                    "account_label": run.get("account_label", ""), "scanned_at": run.get("scanned_at", "")})
    return out


SECTION_FIELDS = ["provider", "cis_benchmark", "cis_version", "in_reference_version", "cis_section", "cis_title",
                  "status", "guardian_controls", "cis_confidence", "resources_checked", "resources_failed",
                  "resources_unknown", "failed_resources", "data_source", "account_label", "scanned_at"]


def _section_key(sec: str):
    return [int(x) if x.isdigit() else x for x in sec.split(".")]


def section_rows(scans: dict, runs: dict):
    """One row per CIS section, the unit to compare with CIS-based tools such as ScoutSuite.

    Several GUARDIAN controls can sit under one section (users and inline policies under 1.14; directly attached
    AdministratorAccess and any *:* policy under 1.15; bucket-level and account-level Block Public Access under
    2.1.4; default encryption and per-volume encryption under 5.1.1), so counting controls would count those
    sections twice. A section fails if any control under it fails, is unknown if none fails but one could not be
    checked, passes if one passes, and is 'na' when every control under it is. A control covering two sections
    ("5.3 / 5.4") counts toward both. Controls that exist only in a retired benchmark version (password expiry,
    CloudWatch integration) are listed after the current sections with in_reference_version = no."""
    groups = {}
    for c in control_summary([r for rows in scans.values() for r in rows]):
        cis = cis_mapping.lookup(c["control_id"], c["cloud"])
        if cis["confidence"] not in CIS_CONFIDENCE:
            continue
        current = cis["version"] == cis_mapping.REFERENCE_VERSION.get(c["cloud"])
        for sec in [x.strip() for x in cis["section"].split("/")]:
            g = groups.setdefault((c["cloud"], cis["version"], sec), {
                "provider": c["cloud"], "cis_benchmark": cis["benchmark"], "cis_version": cis["version"],
                "in_reference_version": "yes" if current else "no", "cis_section": sec, "titles": [],
                "controls": [], "confidence": [], "statuses": [], "checked": 0, "failed": 0, "unknown": 0, "failing": []})
            g["controls"].append(c["control_id"])
            g["titles"].append(cis["title"])
            g["confidence"].append(cis["confidence"])
            g["statuses"].append(c["status"])
            g["checked"] += c["resources"]
            g["failed"] += c["failing_resources"]
            g["unknown"] += c["unknown"]
            g["failing"] += c["failing"]
    out = []
    for (cloud, _, _), g in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[1]["in_reference_version"] != "yes",
                                                                     kv[0][1], _section_key(kv[0][2]))):
        st_ = g["statuses"]
        status = ("fail" if "fail" in st_ else "unknown" if "unknown" in st_ else "pass" if "pass" in st_ else "na")
        verified = [t for t, conf in zip(g["titles"], g["confidence"]) if conf == "verified"]
        run = runs.get(cloud, {})
        out.append({"provider": cloud, "cis_benchmark": g["cis_benchmark"], "cis_version": g["cis_version"],
                    "in_reference_version": g["in_reference_version"], "cis_section": g["cis_section"],
                    "cis_title": (verified or g["titles"])[0], "status": status,
                    "guardian_controls": "; ".join(g["controls"]),
                    "cis_confidence": "verified" if verified else "approximate", "resources_checked": g["checked"],
                    "resources_failed": g["failed"], "resources_unknown": g["unknown"],
                    "failed_resources": "; ".join(g["failing"]), "data_source": run.get("source", ""),
                    "account_label": run.get("account_label", ""), "scanned_at": run.get("scanned_at", "")})
    return out


# ---------------------------------------------------------------- Threat Intelligence

def advisory_rows(scored, advisories: list, verdicts: dict, engine: str, other=None, other_engine: str = ""):
    """One row per scored advisory, in rank order. scored is the engine's full output, not just what the page shows.
    other (optional) is a second engine's full output for the same advisories; its rank, priority, text score and
    matched finding go into the other_engine_* columns, so one export carries both engines (version 16's export held
    only the engine selected on the page, so a run ranked with TF-IDF left no SecureBERT ranking behind)."""
    from modules.threat_intel import is_high
    by_id = {a["advisory_id"]: a for a in advisories}
    o_by = {s.advisory_id: (i, s) for i, s in enumerate(other or [], start=1)}
    out = []
    for rank, s in enumerate(scored, start=1):
        a = by_id.get(s.advisory_id, {})
        o_rank, o = o_by.get(s.advisory_id, (None, None))
        out.append({"rank": rank, "advisory_id": s.advisory_id, "source": s.source, "cvss": a.get("cvss"),
                    "cvss_version": a.get("cvss_version", ""), "advisory_text": a.get("text", ""),
                    "priority": s.relevance, "high_priority": "yes" if is_high(s) else "no",
                    "other_engine": other_engine if other else "", "other_engine_rank": o_rank,
                    "other_engine_priority": o.relevance if o else None,
                    "other_engine_text_score": o.text_score if o else None,
                    "other_engine_matched_finding": o.extra.get("matched_finding", "") if o else "",
                    "text_similarity": s.similarity,
                    "text_similarity_raw": s.similarity_raw, "text_score": s.text_score,
                    "applicability": s.applicability, "applicability_reason": s.applicability_reason,
                    "text_status": s.extra.get("text_status", "scored"),
                    "subject": s.subject, "matched_finding": s.extra.get("matched_finding", ""),
                    "advisory_length": len(a.get("text", "") or ""), "engine": engine, "expert_verdict": verdicts.get(s.advisory_id, ""),
                    "title": s.title, "mitre_technique": s.mitre_technique, "mitre_origin": s.mitre_origin,
                    "published": s.published, "url": s.url, "data_source": "demo" if s.source == "DEMO" else "live feed"})
    return out


def feedback_rows(feedback: list, current: dict):
    """current maps advisory_id -> (relevance, rank, engine) as scored right now. A rating made before GUARDIAN
    began recording the score at rating time falls back to the current score, and says so in relevance_origin."""
    out = []
    for f in feedback:
        relevance, rank, engine, origin = f.get("relevance"), f.get("rank"), f.get("engine", ""), "recorded_at_rating"
        if relevance is None:
            if f["advisory_id"] in current:
                relevance, rank, engine = current[f["advisory_id"]]
                origin = "recomputed_at_export"
            else:
                origin = "unavailable"
        out.append({"advisory_id": f["advisory_id"], "title": f["title"], "verdict": f["verdict"],
                    "relevance": relevance, "relevance_origin": origin, "rank": rank, "engine": engine,
                    "rated_at": f["updated_at"]})
    return out


# ---------------------------------------------------------------- Threat Hunting

def _hits_text(hits: list) -> str:
    return "; ".join(f"{h['rule']} [{h['technique']}, {h['severity']}] x{h['count']}"
                     + (f" ({h['refused']} refused)" if h.get("refused") else "") for h in hits)


def _writes_text(calls: list) -> str:
    return "; ".join(f"{c['time']} {c['event']} on {c['target'] or 'target not recorded'}"
                     + (f" (failed: {c['error']})" if c.get("error") else "") for c in calls)


def alert_rows(alerts: list, hunt_runs: dict):
    out = []
    for e in alerts:
        raw = e["raw_event"]
        run = hunt_runs.get(e["cloud"], {})
        out.append({"alert_id": e["id"], "provider": e["cloud"], "data_source": e["source"],
                    "window_start_utc": raw.get("window_start_utc", ""), "detected_at": e["detected_at"],
                    "severity": e["severity"], "title": e["title"], "mitre_technique": e["mitre_technique"],
                    "anomaly_score": e["anomaly_score"], "triggered_by": e["triggered_by"], "actor": e["actor"],
                    "src_ip": e["src_ip"], "windows_merged": raw.get("windows_merged", 1),
                    "evidence": "; ".join(raw.get("evidence", [])), "rule_hits": _hits_text(raw.get("rule_hits", [])),
                    "write_calls": _writes_text(raw.get("write_calls", [])), "detail": e["detail"],
                    "run_note": run.get("message", ""),
                    "raw_event_json": json.dumps(raw, default=str), "reviewer_label": "", "reviewer_notes": ""})
    return out


def _flag_index(alerts: list, label: str):
    """(actor, 5-minute slot) -> the most severe alert covering it, for alerts that came from this event set."""
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    idx = {}
    for e in alerts:
        if e["cloud"] != label:
            continue
        for start in e["raw_event"].get("window_starts_epoch", []):
            key = (e["actor"], int(start) // 300)
            if key not in idx or rank[e["severity"]] < rank[idx[key]["severity"]]:
                idx[key] = e
    return idx


@auth.requires("export")
def write_all_events_csv(label: str, alerts: list):
    """Streams every ingested event for `label` into one CSV, marking the events that fall in a flagged window.
    Returns (path, rows_written), or (None, 0) when nothing has been ingested for that label."""
    if not ingest.spool_path(label).exists():
        return None, 0
    flags = _flag_index(alerts, label)
    path = _target(f"all_ingested_events_{label}", "csv")
    n = 0
    with _open_private(path, newline="") as fh:
        w = csv.writer(fh)
        w.writerow(EVENT_FIELDS)
        started = time.perf_counter()
        for ev in ingest.iter_spool(label):
            if n and n % PROGRESS_EVERY == 0:
                print(f"[timing] all-events CSV {label}: {n:,} rows after {time.perf_counter() - started:.1f}s",
                      file=sys.stderr, flush=True)
            hit = flags.get((ev["actor"], ev["epoch"] // 300))
            w.writerow([cell(ev["time"]), ev["epoch"], cell(ev["actor"]), cell(ev["ip"]), cell(ev["region"]),
                        cell(ev["event_name"]), cell(ev["event_source"]), cell(ev["error_code"]), int(ev["root"]),
                        cell(ev["identity_type"]), cell(ev.get("user_agent", "")),
                        int(UA_TAG in (ev.get("user_agent") or "")),
                        int(LAB_TAG in (ev.get("user_agent") or "").lower()), int(hit is not None), hit["severity"] if hit else "",
                        hit["mitre_technique"] if hit else "", cell(hit["title"]) if hit else "",
                        cell(ev["raw_json"])])
            n += 1
    return path, n


def eval_rows(runs: list):
    """Saved evaluation runs (db.load_eval_runs) as long-format rows: one per run, probe set and metric, so every
    probe check and length check ever run can be compared in one file."""
    out = []
    for r in runs:
        summaries = r["summary"] if isinstance(r["summary"], list) else [r["summary"]]
        for sm in summaries:
            for k, v in sm.items():
                if k in ("engine", "probe_set", "scope"):
                    continue
                out.append({"run_id": r["id"], "kind": r["kind"], "engine": r["engine"], "ran_at": r["ran_at"],
                            "probe_set": sm.get("probe_set", ""), "metric": k, "value": v})
    return out


# ---------------------------------------------------------------- Maturity Scorecard

def scorecard_rows(scans: dict, runs: dict, scoring) -> list:
    """The Maturity Scorecard per cloud: one overall row, then one row per domain. Every number is per control, as on
    the Scorecard tab. A domain score is passed / evaluated controls; maturity is 100 minus 10 x the risk score."""
    out = []
    for cloud, rows in scans.items():
        ctrl = control_summary(rows)
        head = scoring.headline(ctrl)
        run = runs.get(cloud, {})
        base = {"provider": cloud, "data_source": run.get("source", ""), "account_label": run.get("account_label", ""),
                "scanned_at": run.get("scanned_at", "")}
        evaluated = head["evaluated"]
        out.append({**base, "scope": "overall", "domain": "", "risk_score": head["risk"],
                    "maturity_score": round(100 - head["risk"] * 10) if evaluated else None,
                    "controls": head["controls"], "evaluated": evaluated, "passed": evaluated - head["failed"],
                    "failed": head["failed"], "unknown": head["unknown"], "not_applicable": head["not_applicable"],
                    "failing_resources": head["failing_resources"]})
        for domain, d in sorted(scoring.domain_scores(ctrl).items()):
            out.append({**base, "scope": "domain", "domain": domain, "maturity_score": d["score"], "evaluated": d["evaluated"],
                        "passed": d["passed"], "failed": d["evaluated"] - d["passed"]})
    return out

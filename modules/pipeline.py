"""
GUARDIAN -- the actions behind the dashboard buttons, as plain functions, so the web app and the command-line thesis
cycle (tools/thesis_cycle.py) run exactly the same code. Roles are enforced inside the functions these call.
"""

from typing import Dict, List, Optional

from modules import db, exports, ingest, probes, scoring, threat_intel as ti
from modules import threat_intel_securebert as sbert
from modules import cloud_connectors as cc
from modules.anomaly_hunt import run_hunt_on_events
from modules.cis_scanner import EVALUATORS
from modules.log_sources import describe_fetch, fetch_aws_events, fetch_azure_events, fetch_gcp_events


def scan_cloud(cloud: str) -> Dict:
    """One live scan, saved. Returns {"cloud", "findings", "unknown", "label"}."""
    facts = cc.FETCHERS[cloud]()
    findings = EVALUATORS[cloud](facts)
    label = facts.get("account_id") or facts.get("project_id") or facts.get("subscription_id") or cloud
    db.save_scan(cloud, findings, "live", str(label), facts.get("errors", {}), inventory=facts.get("inventory"))
    return {"cloud": cloud, "findings": len(findings), "label": str(label),
            "unknown": sum(1 for f in findings if f.status == "unknown")}


def hunt_cloud(cloud: str, hours: int = 72, max_events: int = 3000, use_lstm: bool = False, set_aside: bool = True) -> Dict:
    """Reads one cloud's audit log, spools it, hunts, saves. Returns {"alerts", "note", "stats"}."""
    info: Dict = {}
    own = set()
    if cloud == "AWS":
        events = fetch_aws_events(hours, max_events=max_events, info=info)
        if set_aside:
            arn = cc.aws_identity()["arn"]
            own = {arn, arn.rsplit("/", 1)[-1]}
    elif cloud == "GCP":
        events = fetch_gcp_events(hours, max_events=max_events, info=info)
    elif cloud == "Azure":
        events = fetch_azure_events(hours, max_events=max_events, info=info)
    else:
        raise ValueError(f"unknown cloud {cloud}")
    ingest.spool_events(cloud, events)
    alerts, note, stats = run_hunt_on_events(events, use_lstm=use_lstm, own_actors=own, set_aside_own=set_aside)
    note = f"{note} {describe_fetch(info)}".strip()
    db.save_anomalies(cloud, "live", alerts, stats, note)
    return {"alerts": alerts, "note": note, "stats": stats, "events": events, "fetch": info}


def ingest_and_hunt(folder: str, max_events: int = ingest.DEFAULT_MAX_EVENTS, tz_name: str = "UTC", use_lstm: bool = False,
                    label: str = "AWS-FILES") -> Dict:
    """Runs a folder of saved CloudTrail logs through the same models. Returns {"alerts", "note", "stats", "summary",
    "events"}."""
    events, summ = ingest.load_cloudtrail_folder(folder, int(max_events), label)
    alerts, note, stats = run_hunt_on_events(events, tz_name=tz_name, use_lstm=use_lstm)
    note += (f" Files: {summ['files_read']} read of {summ['files_found']} found ({summ['files_failed']} failed). "
             f"Records: {summ['records']}, kept {summ['kept']}, {summ['skipped_service']} AWS-service calls and "
             f"{summ['skipped_bad']} malformed set aside, {summ['duplicates']} duplicates dropped. Span "
             f"{summ['first_event']} to {summ['last_event']}."
             + (" STOPPED AT THE EVENT LIMIT, so later files were not read." if summ["truncated"] else ""))
    db.save_anomalies(label, "files", alerts, stats, note)
    return {"alerts": alerts, "note": note, "stats": stats, "summary": summ, "events": events}


# ---------------------------------------------------------------- threat intelligence

def stack_for(scans: Dict[str, list], inventory: Dict, cloud: Optional[str] = None):
    """(finding rows, stack) for one cloud, or for all of them when cloud is None."""
    chosen = {cloud: scans.get(cloud, [])} if cloud else scans
    rows = [r for rs in chosen.values() for r in rs]
    inv = {cloud: inventory[cloud]} if cloud and cloud in inventory else inventory
    return rows, ti.build_stack(chosen, inv)


def rank(rows: List[dict], stack: dict, advisories: List[dict], engine: str = "tfidf") -> List[ti.ScoredAdvisory]:
    """A full ranking with one engine: "tfidf", "securebert" or "securebert-csls"."""
    profile = ti.build_stack_profile(rows)
    if engine == "tfidf":
        return ti.prioritise(ti.score_advisories(profile, advisories), advisories, stack)
    variant = "csls" if engine.endswith("csls") else "centred"
    scored = sbert.score_advisories(profile, advisories, stack=stack, parts=ti.profile_parts(rows), variant=variant)
    return ti.prioritise(scored, advisories, stack)


def probe_check(rows: List[dict], stack: dict, real: List[dict], scope: str = "all clouds",
                on_error=None, ablation: bool = False) -> Dict:
    """The probe check on four engines. Returns {"results": [one per engine], "gains": [csls vs securebert]}."""
    built = probes.build_probes(rows)
    every = real + probes.as_advisories(built)
    real_ids = {a["advisory_id"] for a in real}
    profile, parts = ti.build_stack_profile(rows), ti.profile_parts(rows)
    statements = probes.statement_controls(rows)
    engines = [("tfidf", lambda: ti.score_advisories(profile, every)),
               ("tfidf-matched", lambda: ti.score_advisories_matched(parts, every))]
    usable, why_not = sbert.available()
    if usable:
        engines.append((sbert.engine_tag(), lambda: sbert.score_advisories(profile, every, stack=stack, parts=parts)))
        engines.append((sbert.engine_tag("csls"), lambda: sbert.score_advisories(profile, every, stack=stack, parts=parts,
                                                                                 variant="csls")))
        if ablation:          # diagnostic only: which half of the variant changes the result
            for v in ("sepcentre", "csls-sharedcentre"):
                engines.append((sbert.engine_tag(v), lambda v=v: sbert.score_advisories(profile, every, stack=stack,
                                                                                        parts=parts, variant=v)))
    elif on_error:
        on_error("SecureBERT", why_not)
    results = []
    for name, run in engines:
        try:
            scored = ti.prioritise(run(), every, stack)
        except RuntimeError as exc:
            if on_error:
                on_error(name, str(exc))
            continue
        res = probes.evaluate(scored, built, name, statements)
        res["scope"] = scope
        for row in res["rows"] + res["summary"]:
            row["scope"] = scope
        res["length_bias"] = ti.length_bias([x for x in scored if x.advisory_id in real_ids], real)
        db.save_eval_run("probe_check", name, res["summary"], res["rows"])
        db.save_eval_run("length_check", name, res["length_bias"])
        results.append(res)
    by_name = {r["summary"][0]["engine"]: r for r in results}
    gains = []
    base = by_name.get(sbert.engine_tag())
    if base:
        for variant in ("csls", "sepcentre", "csls-sharedcentre"):
            other = by_name.get(sbert.engine_tag(variant))
            for name in probes.SETS if other else ():
                gains.append({"scope": scope, "engine": sbert.engine_tag(variant), "baseline": sbert.engine_tag(),
                              **probes.auc_gain(other["rows"], base["rows"], name)})
    return {"results": results, "gains": gains, "probes": len(built)}


def scorecard_rows(scans: Optional[Dict] = None, runs: Optional[Dict] = None) -> List[dict]:
    """The Maturity Scorecard, per cloud, from the saved scans (or from the scans given, which the thesis cycle limits
    to clouds scanned during the cycle)."""
    return exports.scorecard_rows(db.load_all_scans() if scans is None else scans,
                                  db.load_scan_runs() if runs is None else runs, scoring)

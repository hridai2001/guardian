#!/usr/bin/env python3
"""
The headless steps of a thesis cycle. Everything goes through GUARDIAN's own code (modules/pipeline.py), so these are the
same scans, hunts and exports as the dashboard buttons. Cloud access is read-only. tools/run_thesis_cycle.sh calls this.

  tools/thesis_cycle.py scan | feeds | hunt | stratus FILE | intel | compare DIR | flaws FOLDER | truth [DIR] | scorecard | benchmark

GUARDIAN_CYCLE_START (UTC, "YYYY-MM-DD HH:MM:SS") is set by tools/run_thesis_cycle.sh. With it, every step after the scan
uses only scans and ScoutSuite reports made since that moment: an older one (left by a failed scan or ScoutSuite run) is
refused, named in cycle_results.json, and the step exits non-zero. A step also exits non-zero when any cloud inside it
failed, even if the other clouds worked (version 20; version 19 reported such steps as OK).
"""
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from modules import auth, db, exports, flaws_labels, ground_truth, ingest, pipeline, probes, stratus_labels, threat_map  # noqa: E402
from modules import anomaly_hunt, tool_compare  # noqa: E402
from modules import threat_intel as ti, threat_intel_securebert as sbert  # noqa: E402
from modules import timing  # noqa: E402
from modules.timing import step as timed  # noqa: E402
from modules.cloud_connectors import _clean  # noqa: E402
from modules.scoring import control_summary, headline  # noqa: E402
from modules.threat_feeds import refresh_all  # noqa: E402

CLOUDS = ("AWS", "GCP", "Azure")
RESULTS = ROOT / "exports" / "cycle_results.json"
PROBLEMS: list = []          # why the current step must report failure; main() exits 1 when this is not empty


def cycle_start() -> str:
    return os.environ.get("GUARDIAN_CYCLE_START", "")


def problem(text: str) -> None:
    """Records a failure inside a step. The step carries on with the other clouds, then exits non-zero."""
    PROBLEMS.append(text)
    print("FAILED:", text)


def _utc_text(when) -> str:
    """A timestamp as "YYYY-MM-DD HH:MM:SS" in UTC. Accepts SQLite's UTC text and ScoutSuite's "... +0400" form."""
    text = str(when or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S %z"):
        try:
            return datetime.strptime(text, fmt).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
    return text[:19]


def fresh_scans():
    """(scans, runs, inventory) limited to clouds scanned during this cycle. Every cloud whose newest scan is older than
    the cycle start, or that has no scan, is reported as a problem and left out, so no later step uses stale results."""
    scans, runs, inv = db.load_all_scans(), db.load_scan_runs(), db.load_inventory()
    since = cycle_start()
    if not since:
        return scans, runs, inv
    keep = {}
    for cloud in CLOUDS:
        when = _utc_text(runs.get(cloud, {}).get("scanned_at"))
        if cloud not in scans:
            problem(f"{cloud}: no scan in the database; nothing was evaluated for it")
        elif when < since:
            problem(f"{cloud}: the newest scan ({when} UTC) is older than this cycle (started {since} UTC), so it was "
                    f"not used. The scan in this cycle failed or did not run.")
        else:
            keep[cloud] = scans[cloud]
    return keep, {c: runs[c] for c in keep}, {c: v for c, v in inv.items() if c in keep}


def fresh_reports(base: str) -> dict:
    """{provider: ScoutSuite results file} found under base and run during this cycle. Older or missing reports are
    reported as problems and left out."""
    found = tool_compare.find_reports(base)
    since = cycle_start()
    keep = {}
    for cloud in CLOUDS:
        if cloud not in found:
            problem(f"{cloud}: no ScoutSuite report under {base}")
            continue
        when = _utc_text((tool_compare.read_results(found[cloud]).get("last_run") or {}).get("time"))
        if since and when < since:
            problem(f"{cloud}: the ScoutSuite report ({when} UTC) is older than this cycle (started {since} UTC), so it "
                    f"was not used")
            continue
        keep[cloud] = found[cloud]
    return keep


def record(key, value):
    """Keeps each step's numbers in one file, so the findings can quote what a run really produced."""
    data = json.loads(RESULTS.read_text()) if RESULTS.exists() else {}
    data[key] = value
    RESULTS.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    RESULTS.write_text(json.dumps(data, indent=1, default=str))
    RESULTS.chmod(0o600)


def forget(key):
    """Removes one key from cycle_results.json, if present."""
    if RESULTS.exists():
        data = json.loads(RESULTS.read_text())
        if data.pop(key, None) is not None:
            RESULTS.write_text(json.dumps(data, indent=1, default=str))
            RESULTS.chmod(0o600)


def do_scan():
    """Scans every cloud. Only clouds scanned successfully NOW are exported: a failed scan never re-exports the previous
    scan under a new file name (version 19 did)."""
    out, done = {}, []
    for cloud in CLOUDS:
        try:
            out[cloud] = pipeline.scan_cloud(cloud)
            done.append(cloud)
        except Exception as exc:                       # ConnectorError, or anything else that stopped this cloud's scan
            out[cloud] = {"error": f"{type(exc).__name__}: {_clean(exc)}"}
            problem(f"{cloud}: scan failed: {out[cloud]['error']}")
        print(cloud, out[cloud])
    scans, runs = db.load_all_scans(), db.load_scan_runs()
    for cloud in done:
        rows = scans.get(cloud, [])
        one, ones = {cloud: rows}, {cloud: runs.get(cloud, {})}
        exports.write_csv(f"scan_findings_{cloud}", exports.FINDING_FIELDS, exports.findings_rows(one, ones))
        exports.write_csv(f"scan_controls_cis_{cloud}", exports.CONTROL_FIELDS, exports.control_rows(one, ones))
        exports.write_csv(f"scan_controls_all_{cloud}", exports.CONTROL_FIELDS, exports.control_rows(one, ones, cis_only=False))
        exports.write_csv(f"scan_cis_sections_{cloud}", exports.SECTION_FIELDS, exports.section_rows(one, ones))
        ctrl = control_summary(rows)
        out.setdefault(cloud, {})["headline"] = headline(ctrl)
        out[cloud]["findings_rows"] = len(rows)
        out[cloud]["unknown_controls"] = {c["control_id"]: next((r["evidence"] for r in rows if r["control_id"] == c["control_id"]
                                                                 and r["status"] == "unknown"), "")[:200]
                                          for c in ctrl if c["status"] == "unknown"}
    record("scan", out)


def do_feeds():
    items, status = refresh_all()
    db.save_advisories(items, status)
    print({k: v[:1] + v[2:] for k, v in status.items()})
    for name, (ok, message, *_rest) in status.items():
        if not ok:
            problem(f"feed {name} failed: {message}")
    record("feeds", {k: {"ok": v[0], "message": v[1], "count": v[2]} for k, v in status.items()})


HUNT_HOURS = 72


def do_hunt(hours=HUNT_HOURS, cap=20000):
    out = {}
    for cloud in CLOUDS:
        try:
            done = pipeline.hunt_cloud(cloud, hours, cap, use_lstm=True)
        except Exception as exc:
            out[cloud] = {"error": f"{type(exc).__name__}: {_clean(exc)}"}
            problem(f"{cloud}: hunt failed: {out[cloud]['error']}")
            continue
        out[cloud] = export_hunt(cloud)
        out[cloud].update({"note": done["note"], "stats": done["stats"], "fetched_events": len(done["events"])})
        unread = sorted((done.get("fetch") or {}).get("regions_failed") or {})
        if unread or (done.get("fetch") or {}).get("region_list_error"):
            out[cloud]["regions_failed"] = unread
            problem(f"{cloud}: hunt incomplete: the audit log could not be read in {', '.join(unread) or 'the region list'}")
        print(cloud, done["note"][:300])
    out["expected_administrators"] = expected_admins_record()
    record("hunt", out)


def expected_admins_record():
    """Version 21 (W3): what the hunt treated as expected administrators. The identities themselves are personal data
    (data/ is never committed), so only their number and the file's hash are recorded."""
    import hashlib
    path = anomaly_hunt.EXPECTED_ADMINS_FILE
    entries = anomaly_hunt.load_expected_administrators(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else ""
    return {"file": "data/expected_administrators.txt", "entries": len(entries), "sha256": digest,
            "rules": sorted(anomaly_hunt.EXPECTED_ADMIN_RULES)}


def export_hunt(label):
    every, hunts = db.load_anomalies(), db.load_hunt_runs()
    mine = [e for e in every if e["cloud"] == label]
    with timed(f"{label}: alerts CSV"):
        exports.write_csv(f"threat_hunting_alerts_{label}", exports.ALERT_FIELDS, exports.alert_rows(mine, hunts))
    with timed(f"{label}: alerts JSON"):
        exports.write_json(f"threat_hunting_alerts_{label}", {"run": hunts.get(label), "alerts": mine})
    with timed(f"{label}: all-events CSV"):
        path, count = exports.write_all_events_csv(label, every)
    with timed(f"{label}: threat map"):
        pairs = threat_map.group_alerts(mine)
        exports.write_csv(f"threat_map_{label}", threat_map.PAIR_FIELDS, pairs)
    tally = {}
    for e in mine:
        tally[e["triggered_by"]] = tally.get(e["triggered_by"], 0) + 1
    sev = {}
    for e in mine:
        sev[e["severity"]] = sev.get(e["severity"], 0) + 1
    return {"alerts": len(mine), "triggered_by": tally, "severity": sev, "events_exported": count, "map_rows": len(pairs)}


def do_intel():
    scans, _, inv = fresh_scans()
    real = db.load_advisories()
    out = {}
    if not scans:
        record("intel", out)
        return
    all_gains = []
    for scope in (None,) + tuple(c for c in CLOUDS if c in scans):
        name = scope or "all clouds"
        rows, stack = pipeline.stack_for(scans, inv, scope)
        if not rows:
            continue
        tf = pipeline.rank(rows, stack, real, "tfidf")
        bert = pipeline.rank(rows, stack, real, "securebert")
        tag = sbert.engine_tag()
        safe = name.replace(" ", "_")
        exports.write_csv(f"threat_intel_advisories_{safe}", exports.ADVISORY_FIELDS,
                          exports.advisory_rows(bert, real, {}, tag, tf, "tfidf"))
        checks = pipeline.probe_check(rows, stack, real, name, on_error=lambda e, w: print("could not run", e, w),
                                      ablation=scope is None)
        exports.write_csv(f"probe_check_ranks_{safe}", ["scope"] + probes.PROBE_FIELDS,
                          [r for res in checks["results"] for r in res["rows"]])
        exports.write_csv(f"probe_check_summary_{safe}", ["scope"] + probes.SUMMARY_FIELDS,
                          [s for res in checks["results"] for s in res["summary"]])
        all_gains += checks["gains"]
        out[name] = {"advisories": len(bert), "high_priority_securebert": sum(1 for s in bert if ti.is_high(s)),
                     "high_priority_tfidf": sum(1 for s in tf if ti.is_high(s)),
                     "high_priority_securebert_v18_rule": sum(1 for s in bert if ti.is_high(s, ti.HIGH_APPLICABILITY_V18)),
                     "high_priority_tfidf_v18_rule": sum(1 for s in tf if ti.is_high(s, ti.HIGH_APPLICABILITY_V18)),
                     "high_priority_securebert_list": [(s.title[:90], s.relevance, s.applicability, s.applicability_reason[:90])
                                                       for s in bert if ti.is_high(s, ti.HIGH_APPLICABILITY_V18)],
                     "too_little_text": sum(1 for s in bert if ti.text_status(s) != "scored"),
                     "length_bias": {res["summary"][0]["engine"].split("@")[0]: res["length_bias"] for res in checks["results"]},
                     "summary": [s for res in checks["results"] for s in res["summary"]], "gains": checks["gains"],
                     "top5_securebert": [(s.title[:70], s.relevance) for s in bert[:5]]}
        print(name, "done", len(bert))
    exports.write_csv("probe_check_csls_gain", ["scope"] + probes.GAIN_FIELDS, all_gains)
    since = cycle_start()
    runs = [r for r in db.load_eval_runs() if r["ran_at"] >= since]
    exports.write_csv("evaluation_runs", exports.EVAL_FIELDS, exports.eval_rows(runs))
    record("intel", out)


def do_compare(base):
    scans, runs, _ = fresh_scans()
    found = fresh_reports(base)
    out, every = {}, []
    for prov, path in sorted(found.items()):
        if prov not in scans:
            continue
        rows = tool_compare.compare(prov, scans[prov], tool_compare.read_results(path), path,
                                    str(runs.get(prov, {}).get("scanned_at", "")))
        every += rows
        exports.write_csv(f"tool_comparison_scoutsuite_{prov}", tool_compare.COMPARE_FIELDS, rows)
        out[prov] = tool_compare.summary(rows)[prov]
    db.save_eval_run("tool_comparison", "scoutsuite", out, every)
    print(out, "not compared:", [c for c in CLOUDS if c not in out])
    record("compare", out)


def do_flaws(folder):
    with timed("flaws: ingest and hunt"):
        done = pipeline.ingest_and_hunt(folder, ingest.DEFAULT_MAX_EVENTS, "UTC", use_lstm=True)
    print(done["note"][:400])
    out = export_hunt("AWS-FILES")
    mine = [e for e in db.load_anomalies() if e["cloud"] == "AWS-FILES"]
    with timed("flaws: labels and MTTD"):
        res = flaws_labels.evaluate(done["events"], mine)
    exports.write_csv("flaws_detection_episodes", flaws_labels.EPISODE_FIELDS, res["episodes"])
    exports.write_csv("flaws_detection_summary", flaws_labels.SUMMARY_FIELDS, res["summary"])
    out.update({"note": done["note"], "summary": res["summary"], "alert_classes": res["alert_classes"], "stats": done["stats"],
                "subset": res["subset"], "identity_classes": res["identity_classes"]})
    exports.write_csv("flaws_identity_classes", ["label", "events", "share", "identities", "source"],
                      [{"label": k, **v} for k, v in res["identity_classes"].items()])
    print(json.dumps(res["summary"], indent=1))
    record("flaws", out)


def do_stratus(path):
    """Hunting detection rate and MTTD on the Stratus Red Team runs labelled in `path` (the author's file; never changed here).
    Uses this cycle's hunt: its saved alerts and its spooled audit events. No cloud call. A cloud with no real detonation
    gets no rate. A copy of the labels file goes into exports/ so the package carries its ground truth."""
    import hashlib
    raw = Path(path).read_bytes()
    parsed = stratus_labels.parse(raw.decode("utf-8"))
    for text in parsed["problems"]:
        problem(f"labels file: {text}")
    copy = exports.EXPORT_DIR / "stratus_labels_source.txt"
    copy.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    copy.write_bytes(raw)
    copy.chmod(0o600)
    hunts, since = db.load_hunt_runs(), cycle_start()
    alerts = db.load_anomalies()
    rows = []
    for cloud in sorted({e["cloud"] for e in parsed["episodes"]}):
        ran = str(hunts.get(cloud, {}).get("ran_at", ""))
        if not ran or (since and ran < since):
            problem(f"{cloud}: no hunt in this cycle ({ran or 'none'}), so its {sum(1 for e in parsed['episodes'] if e['cloud'] == cloud)} "
                    f"labelled episode(s) were not scored")
            continue
        when = datetime.strptime(ran, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        events = list(ingest.iter_spool(cloud))
        capped = "event limit" in str(hunts.get(cloud, {}).get("message", ""))
        rows += stratus_labels.evaluate([e for e in parsed["episodes"] if e["cloud"] == cloud], events,
                                        [a for a in alerts if a["cloud"] == cloud], when, HUNT_HOURS, capped)
    clouds = sorted({e["cloud"] for e in parsed["episodes"]} | {n["cloud"] for n in parsed["not_run"]})
    summ = [stratus_labels.summary(c, rows, parsed["not_run"]) for c in clouds]
    exports.write_csv("stratus_detection_episodes", stratus_labels.EPISODE_FIELDS, rows)
    exports.write_csv("stratus_not_run", stratus_labels.NOT_RUN_FIELDS,
                      [{**n, "source": stratus_labels.SOURCE} for n in parsed["not_run"]])
    exports.write_csv("stratus_detection_summary", stratus_labels.SUMMARY_FIELDS, summ)
    out = {"source": stratus_labels.SOURCE, "labels_sha256": hashlib.sha256(raw).hexdigest(), "summary": summ,
           "episodes": rows, "not_run": parsed["not_run"], "problems": parsed["problems"]}
    print(json.dumps(summ, indent=1, default=str))
    record("stratus", out)


def do_truth(scout_dir="./scoutsuite_run"):
    scans, runs, inv = fresh_scans()
    found = fresh_reports(scout_dir)
    out, rows = {}, []
    for cloud in CLOUDS:
        if cloud not in scans:
            continue
        independent = tool_compare.flagged_objects(tool_compare.read_results(found[cloud])) if cloud in found else None
        res = ground_truth.evaluate(cloud, scans.get(cloud, []), inv.get(cloud, {}),
                                    str(runs.get(cloud, {}).get("account_label", "")), independent)
        rows += res["rows"]
        out[cloud] = {k: v for k, v in res.items() if k != "rows"}
        out[cloud]["items"] = [(r["planted"], r["result"], r["verified_by"]) for r in res["rows"]]
    exports.write_csv("misconfiguration_detection_rate", ground_truth.FIELDS, rows)
    print(json.dumps(out, indent=1))
    record("truth", out)


def do_scorecard():
    scans, runs, _ = fresh_scans()
    rows = pipeline.scorecard_rows(scans, runs)
    for cloud in scans:
        exports.write_csv(f"maturity_scorecard_{cloud}", exports.SCORECARD_FIELDS, [r for r in rows if r["provider"] == cloud])
    record("scorecard", rows)
    print(len(rows), "scorecard rows")


def do_benchmark(label="start"):
    """A fixed CPU workload, timed at the start and end of each cycle, so a slower machine is visible in the results
    (version 20: the v19 cycle 2 slowdown could only be inferred afterwards)."""
    res = timing.cpu_benchmark(timing.BENCHMARK_ROUNDS, timing.BENCHMARK_REPEATS)
    print(f"cpu benchmark ({label}): median {res['seconds']} s over {res['repeats']} repeats "
          f"(min {res['min_seconds']}, max {res['max_seconds']}) for a fixed workload")
    if res["digest"] == "MISMATCH":
        problem("cpu benchmark: the repeats did not do the same work")
    data = json.loads(RESULTS.read_text()) if RESULTS.exists() else {}
    bench = data.get("benchmark", {}) if label != "start" else {}
    bench[label] = res
    if "start" in bench and "end" in bench and bench["start"]["seconds"]:
        bench["end_vs_start"] = round(bench["end"]["seconds"] / bench["start"]["seconds"], 2)
        print(f"end vs start: {bench['end_vs_start']}x")
        if bench["end_vs_start"] >= timing.BENCHMARK_SLOWER_WARN:
            print(f"WARNING: the machine was {bench['end_vs_start']}x slower at the end of the cycle than at the start; "
                  f"step durations are not comparable with other cycles")
    record("benchmark", bench)


def main(argv):
    auth.enter_cli_mode()
    db.init_db()
    step, rest = (argv[0] if argv else ""), argv[1:]
    PROBLEMS.clear()
    steps = {"scan": do_scan, "feeds": do_feeds, "hunt": do_hunt, "intel": do_intel, "scorecard": do_scorecard}
    if step in steps:
        steps[step]()
    elif step == "truth":
        do_truth(*rest[:1])
    elif step == "compare" and rest:
        do_compare(rest[0])
    elif step == "flaws" and rest:
        do_flaws(rest[0])
    elif step == "stratus" and rest:
        do_stratus(rest[0])
    elif step == "benchmark":
        do_benchmark(*rest[:1])
    else:
        raise SystemExit(__doc__)
    if PROBLEMS:
        record(f"problems_{step}", list(PROBLEMS))
        print(f"STEP FAILED: {len(PROBLEMS)} problem(s) in '{step}':", *PROBLEMS, sep="\n  ")
        return 1
    forget(f"problems_{step}")          # a step that now passes must not keep an older run's problems
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

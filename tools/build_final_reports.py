"""
GUARDIAN -- builds final_reports/ from ONE clean cycle (version 21). No cloud call; it only copies and summarises.

    venv/bin/python tools/build_final_reports.py logs/cycle_<STAMP>.log [--out <trial folder>]

It refuses unless the cycle log says "Failed steps: none". Every file comes from that cycle: the newest export of each
kind whose UTC time stamp lies between the cycle's first and last log line, and the ScoutSuite folder the log names.
Files are copied, never moved; exports/ is not changed. final_reports/ must not exist yet (it is never overwritten).

Layout (CLAUDE.md, "Final reports"):
  final_reports/INDEX.md               what each file is, where it came from, and its sha256
  final_reports/<AWS|GCP|Azure>/       ScoutSuite report and comparison, advisory ranking and probe check, scan exports,
                                       live hunt alerts and events, threat map, labelled-attack results, SUMMARY.md
  final_reports/all_clouds/            the all-clouds advisory ranking and probe check, cycle_results.json
"""

import csv
import gzip
import hashlib
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXPORTS = ROOT / "exports"
OUT = ROOT / "final_reports"
CLOUDS = ("AWS", "GCP", "Azure")
STAMP = re.compile(r"^(?P<kind>.+)_(?P<stamp>\d{8}_\d{6})\.(?P<ext>csv|json)$")

# (export kind with {c} for the cloud, description). Required unless marked optional.
PER_CLOUD = [
    ("tool_comparison_scoutsuite_{c}", "ScoutSuite comparison: each topic, GUARDIAN's result against ScoutSuite's"),
    ("threat_intel_advisories_{c}", "SecureBERT advisory ranking for this cloud (priority, text score, applicability)"),
    ("probe_check_summary_{c}", "Probe check summary: own-control accuracy with chance level, relevant-vs-decoy AUC, "
                                "median decoy rank, bootstrap CIs"),
    ("probe_check_ranks_{c}", "Probe check: every probe's rank per engine"),
    ("scan_findings_{c}", "Misconfiguration scan: one row per failing resource"),
    ("scan_controls_all_{c}", "Misconfiguration scan: every control with resources checked / failed / unknown"),
    ("scan_controls_cis_{c}", "Misconfiguration scan: CIS-mapped controls with the mapping confidence grade"),
    ("scan_cis_sections_{c}", "Misconfiguration scan: results per CIS benchmark section"),
    ("maturity_scorecard_{c}", "Maturity Scorecard per domain"),
    ("threat_hunting_alerts_{c}", "Live threat-hunting alerts (CSV and JSON)"),
    ("all_ingested_events_{c}", "Every audit event the live hunt read, with its alert, if any"),
    ("threat_map_{c}", "Threat Map: alerts grouped by technique and source"),
]
AWS_FLAWS = [
    ("flaws_detection_summary", "flaws.cloud: detection rate and MTTD per labelled level (labels cite the Summit Route "
                                "post; author-derived)"),
    ("flaws_detection_episodes", "flaws.cloud: every labelled episode, detected or missed, with its alert"),
    ("flaws_identity_classes", "flaws.cloud: identities and their label classes"),
    ("threat_hunting_alerts_AWS-FILES", "flaws.cloud hunt alerts (300,000 events)"),
    ("threat_map_AWS-FILES", "flaws.cloud Threat Map"),
    ("all_ingested_events_AWS-FILES", "flaws.cloud: the 300,000 events read, with their alert (gzip-compressed)"),
]
STRATUS = [("stratus_detection_summary", "Stratus Red Team: detection rate and MTTD (rows for this cloud)"),
           ("stratus_detection_episodes", "Stratus Red Team: each labelled episode and the alert that covered it"),
           ("stratus_not_run", "Stratus Red Team: techniques that did not run, with the author's reason (never scored)")]
ALL_CLOUDS = [
    ("threat_intel_advisories_all_clouds", "SecureBERT advisory ranking over all clouds"),
    ("probe_check_summary_all_clouds", "Probe check summary over all clouds"),
    ("probe_check_ranks_all_clouds", "Probe check ranks over all clouds"),
    ("probe_check_csls_gain", "Probe check: AUC gain of each engine over the baseline, with CIs"),
    ("evaluation_runs", "Every evaluation metric recorded in this cycle"),
]


class Refused(Exception):
    pass


def cycle_bounds(log: Path):
    text = log.read_text(encoding="utf-8", errors="replace")
    times = re.findall(r"^=== (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) uptime", text, re.M)
    fin = re.search(r"^=== cycle finished (\S+)\. ScoutSuite reports: (\S+)\. Failed steps: (.*)$", text, re.M)
    if not times or not fin:
        raise Refused(f"{log}: not a complete cycle log")
    if fin.group(3).strip() != "none":
        raise Refused(f"{log}: failed steps: {fin.group(3).strip()}; final reports come only from a clean cycle")
    to_stamp = lambda s: datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").strftime("%Y%m%d_%H%M%S")  # noqa: E731
    return to_stamp(times[0]), to_stamp(fin.group(1)), (ROOT / fin.group(2)).resolve()


def newest(kind: str, ext: str, start: str, end: str):
    best = None
    for p in EXPORTS.glob(f"{kind}_*.{ext}"):
        m = STAMP.match(p.name)
        if m and m["kind"] == kind and start <= m["stamp"] <= end and (best is None or m["stamp"] > best[0]):
            best = (m["stamp"], p)
    return best[1] if best else None


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_rows(path: Path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def write_rows(path: Path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


class Builder:
    def __init__(self, start, end, out: Path):
        self.start, self.end, self.out, self.index, self.missing = start, end, out, [], []

    def add(self, folder: str, src: Path, desc: str, compress=False, rows_filter=None):
        dest_dir = self.out / folder
        dest_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dest = dest_dir / (src.name + (".gz" if compress else ""))
        if rows_filter:
            rows = read_rows(src)
            fields = list(rows[0]) if rows else next(csv.reader(open(src, encoding="utf-8")))
            write_rows(dest, [r for r in rows if rows_filter(r)], fields)
        elif compress:
            with open(src, "rb") as fi, gzip.open(dest, "wb", compresslevel=6) as fo:
                shutil.copyfileobj(fi, fo, 1 << 20)
        else:
            shutil.copy2(src, dest)
        dest.chmod(0o600)
        self.index.append((dest.relative_to(self.out).as_posix(), desc, src.relative_to(ROOT).as_posix(), sha256(dest)))

    def export(self, folder, kind, desc, exts=("csv",), required=True, **kw):
        found = False
        for ext in exts:
            src = newest(kind, ext, self.start, self.end)
            if src:
                self.add(folder, src, desc, **kw)
                found = True
        if not found and required:
            self.missing.append(f"{folder}: {kind} (no export from this cycle)")
        return found


# Wording from modules/ground_truth.py for results that carry no reason of their own.
NO_REASON = {"not present": "the lab resource does not exist now; the cycle never runs the seeding scripts"}


def summary_md(cloud: str, results: dict, b: Builder) -> str:
    scan = (results.get("scan") or {}).get(cloud, {})
    head = scan.get("headline", {})
    truth = (results.get("truth") or {}).get(cloud, {})
    lines = [f"# {cloud}: summary of the final cycle", "",
             f"Cycle: exports stamped {b.start} to {b.end} UTC. Every number below is copied from this cycle's exports and "
             f"cycle_results.json; nothing is estimated.", ""]
    lines += ["## Misconfiguration detection rate (planted lab weaknesses; ground truth written by the author)", ""]
    if truth:
        lines.append(f"- {truth.get('detected')} of {truth.get('verified')} verified planted weaknesses detected "
                     f"(rate {truth.get('rate')}); {truth.get('planted')} planted in all.")
        for item in truth.get("items", []):
            why = item[2] if len(item) > 2 and item[2] else NO_REASON.get(item[1], "")
            lines.append(f"  - {item[0]}: {item[1]}" + (f" ({why})" if why else ""))
    else:
        lines.append("- not available in this cycle")
    lines += ["", "## Per-control and per-resource counts", ""]
    if head:
        lines += [f"- Controls: {head.get('controls')} in all, {head.get('evaluated')} evaluated, {head.get('failed')} failed, "
                  f"{head.get('unknown')} unknown, {head.get('not_applicable')} not applicable.",
                  f"- Resources: {head.get('failing_resources')} failing resources across the failed controls; "
                  f"{scan.get('findings_rows')} finding rows.",
                  f"- Risk score {head.get('risk')}; {head.get('critical')} critical failures."]
        for cid, why in (scan.get("unknown_controls") or {}).items():
            lines.append(f"- Unknown: {cid}: {why}")
    lines += ["", "## Hunting: detection rate and MTTD against labelled attacks", ""]
    if cloud == "AWS":
        fl = results.get("flaws") or {}
        lines.append(f"- flaws.cloud run: {fl.get('events_exported')} events read, {fl.get('alerts')} alerts.")
        for r in fl.get("summary", []):
            lines.append(f"- flaws.cloud {r.get('level')}: {r.get('episodes_detected')} of {r.get('episodes')} episodes "
                         f"detected (rate {r.get('detection_rate')}), MTTD median {r.get('mttd_median_seconds')} s, "
                         f"mean {r.get('mttd_mean_seconds')} s.")
        lines.append("- Labels are derived by the author from the flaws.cloud level write-ups (stated as author-derived).")
    st = [s for s in (results.get("stratus") or {}).get("summary", []) if s.get("cloud") == cloud]
    for s in st:
        lines.append(f"- Stratus Red Team: {s.get('detected')} of {s.get('episodes')} episodes detected "
                     f"(rate {s.get('detection_rate')}), MTTD median {s.get('mttd_median_seconds')} s. Note: {s.get('note')}.")
    eps = [e for e in (results.get("stratus") or {}).get("episodes", []) if e.get("cloud") == cloud]
    for e in eps:
        lines.append(f"  - {e.get('technique')}: {e.get('result')}; alert \"{e.get('alert_title')}\" "
                     f"({e.get('alert_severity')}) on {e.get('alert_actor')}, MTTD {e.get('mttd_seconds')} s")
    if cloud == "Azure" and not any(s.get("episodes") for s in st):
        lines.append("- No detection rate or MTTD: no labelled attack could run. The Azure for Students subscription's "
                     "region policy blocked all three Stratus techniques before any resource existed (a documented "
                     "subscription limitation, not a GUARDIAN failure).")
    admin_eps = [e for e in eps if str(e.get("alert_title", "")).endswith("(expected administrator)")]
    if admin_eps:
        lines.append(f"- {len(admin_eps)} of {len(eps)} episode(s) were run under an identity on the expected-administrator "
                     f"list (W3), so the covering alert is labelled \"(expected administrator)\" one severity step lower. "
                     f"Detection and MTTD do not depend on the list. An identity allowlist cannot tell the administrator "
                     f"from someone using the administrator's own credentials.")
    hunt = (results.get("hunt") or {}).get(cloud, {})
    if hunt:
        lines += ["", "## Live threat hunting in this cycle", "",
                  f"- {hunt.get('alerts')} alerts from {hunt.get('fetched_events')} events; by trigger "
                  f"{json.dumps(hunt.get('triggered_by'), sort_keys=True)}; by severity "
                  f"{json.dumps(hunt.get('severity'), sort_keys=True)}."]
    lines += ["", "## CIS-mapping confidence grades", ""]
    cis = next((Path(b.out / cloud / i[0].split('/', 1)[1]) for i in b.index
                if i[0].startswith(f"{cloud}/scan_controls_cis_")), None)
    if cis and cis.exists():
        grades = {}
        for r in read_rows(cis):
            grades[r.get("cis_confidence") or "(none)"] = grades.get(r.get("cis_confidence") or "(none)", 0) + 1
        for g, n in sorted(grades.items()):
            lines.append(f"- {g}: {n} control(s)")
    lines += ["", "## Maturity Scorecard", ""]
    msc = next((Path(b.out / cloud / i[0].split('/', 1)[1]) for i in b.index
                if i[0].startswith(f"{cloud}/maturity_scorecard_")), None)
    if msc and msc.exists():
        lines += ["| Scope | Domain | Maturity | Risk | Evaluated | Passed | Failed | Unknown | Failing resources |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for r in read_rows(msc):
            lines.append("| " + " | ".join(str(r.get(k, "")) for k in ("scope", "domain", "maturity_score", "risk_score",
                                                                      "evaluated", "passed", "failed", "unknown",
                                                                      "failing_resources")) + " |")
    return "\n".join(lines) + "\n"


def build(log: Path, out: Path = OUT) -> Builder:
    if out.exists():
        raise Refused(f"{out} already exists; it is never overwritten")
    start, end, scout = cycle_bounds(log)
    results_path = EXPORTS / "cycle_results.json"
    results = json.loads(results_path.read_text(encoding="utf-8"))
    tmp = out.with_name(out.name + ".partial")
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(mode=0o700)
    try:
        return _fill(tmp, out, start, end, scout, log, results, results_path)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def _fill(tmp, out, start, end, scout, log, results, results_path) -> Builder:
    b = Builder(start, end, tmp)
    for cloud in CLOUDS:
        sub = scout / cloud.lower()
        if not any(sub.glob("*.html")):
            b.missing.append(f"{cloud}: ScoutSuite report in {scout}")
        else:
            dest = tmp / cloud / "scoutsuite"
            shutil.copytree(sub, dest)
            for p in dest.rglob("*"):
                p.chmod(0o700 if p.is_dir() else 0o600)
            for p in sorted(dest.glob("*.html")):
                b.index.append((p.relative_to(tmp).as_posix(), "ScoutSuite HTML report (open in a browser; its scoutsuite-"
                                "results/ and inc-* folders are next to it)", str(sub.relative_to(ROOT)), sha256(p)))
        for kind, desc in PER_CLOUD:
            exts = ("csv", "json") if kind.startswith("threat_hunting_alerts") else ("csv",)
            b.export(cloud, kind.format(c=cloud), desc, exts)
        b.export(cloud, "misconfiguration_detection_rate", "Misconfiguration detection rate: each planted weakness "
                 "(rows for this cloud)", rows_filter=lambda r, c=cloud: r.get("provider") == c)
        for kind, desc in (STRATUS if cloud != "AWS" else []):
            b.export(cloud, kind, desc, rows_filter=lambda r, c=cloud: r.get("cloud") == c)
        if cloud == "AWS":
            for kind, desc in AWS_FLAWS:
                b.export(cloud, kind, desc, exts=("csv", "json") if "alerts" in kind else ("csv",),
                         compress=kind.startswith("all_ingested_events"))
    for kind, desc in ALL_CLOUDS:
        b.export("all_clouds", kind, desc)
    if (EXPORTS / "stratus_labels_source.txt").exists():
        b.add("all_clouds", EXPORTS / "stratus_labels_source.txt", "Ground truth for Stratus: the author's labels file, copied "
              "unchanged by the cycle")
    b.add("all_clouds", results_path, "cycle_results.json of this cycle: every step's numbers")
    if b.missing:
        raise Refused("missing from this cycle: " + "; ".join(b.missing))
    for cloud in CLOUDS:
        p = tmp / cloud / "SUMMARY.md"
        p.write_text(summary_md(cloud, results, b), encoding="utf-8")
        p.chmod(0o600)
        b.index.append((f"{cloud}/SUMMARY.md", "Plain list: misconfiguration detection rate, per-control vs per-resource "
                        "counts, MTTD, CIS-mapping confidence grades, Maturity Scorecard", "written by this tool",
                        sha256(p)))
    write_index(b, log, scout)
    tmp.rename(out)
    return b


def write_index(b: Builder, log: Path, scout: Path):
    lines = ["# GUARDIAN final reports", "",
             f"Built by `tools/build_final_reports.py` on {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} from one clean "
             f"cycle: `{log.relative_to(ROOT)}` (exports stamped {b.start} to {b.end} UTC; ScoutSuite folder "
             f"`{scout.relative_to(ROOT)}`). Files were copied; nothing was recalculated or edited, except that the "
             f"all-cloud CSVs for detection rate and Stratus were filtered to each cloud's rows, and the 300,000-event "
             f"flaws.cloud CSV was gzip-compressed.", "",
             "Known limitations, stated in each SUMMARY.md: Azure has no labelled attack data (the subscription's region "
             "policy blocked Stratus); GCP rests on two Stratus episodes run under the expected administrator's own login; "
             "flaws.cloud labels are author-derived; AZ-IAM-01 is unknown (needs Entra ID P2).", "",
             "| File | What it is | Source | sha256 |", "|---|---|---|---|"]
    for rel, desc, src, digest in sorted(b.index):
        lines.append(f"| `{rel}` | {desc} | `{src}` | `{digest[:16]}…` |")
    p = b.out / "INDEX.md"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    p.chmod(0o600)
    (b.out / "SHA256SUMS").write_text("".join(f"{d}  {r}\n" for r, _, _, d in sorted(b.index)), encoding="utf-8")
    (b.out / "SHA256SUMS").chmod(0o600)
    for d in [b.out, *(q for q in b.out.rglob("*") if q.is_dir())]:     # every folder private, not only the top one
        d.chmod(0o700)


def main(argv):
    out = OUT
    if len(argv) == 3 and argv[1] == "--out":        # a trial build elsewhere; the real one always goes to final_reports/
        out = Path(argv[2]).resolve()
    elif len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        b = build(Path(argv[0]).resolve(), out)
    except Refused as exc:
        print(f"final reports not built: {exc}", file=sys.stderr)
        return 1
    print(f"{out} written: {len(b.index)} files from exports stamped {b.start} to {b.end}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

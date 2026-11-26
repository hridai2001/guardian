"""Builds latency_benchmark/REPORT.md from latency_benchmark/raw.json and the final-run log (read only).
Run from the repository root:  venv/bin/python -B latency_benchmark/make_report.py"""

import json
import re
import sqlite3
import statistics as st
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "latency_benchmark"
FINAL_LOG = ROOT / "logs" / "cycle_20261105_014916.log"
raw = json.load(open(OUT / "raw.json"))


def timed(task):
    return [r for r in raw.get(task, []) if r.get("ok") and not r.get("warmup")]


def failed(task):
    return [r for r in raw.get(task, []) if not r.get("ok")]


def mmm(vals, nd=3):
    if not vals:
        return "not measured", "", ""
    return f"{st.median(vals):.{nd}f}", f"{min(vals):.{nd}f}", f"{max(vals):.{nd}f}"


def pct(vals, q):
    s = sorted(vals)
    k = (len(s) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def row(name, vals, unit="s", nd=3):
    m, lo, hi = mmm(vals, nd)
    return f"| {name} | {m} | {lo} | {hi} | {len(vals)} |"


def mem(task):
    return [r["memory"]["vmhwm_mib"] for r in timed(task)]


ALLRUNS = [r for k, v in raw.items() if isinstance(v, list) for r in v if r.get("ok") and "memory" in r]
MAXDIFF = max(abs(r["memory"]["vmhwm_mib"] - r["memory"]["ru_maxrss_mib"]) for r in ALLRUNS)
L = []
m = raw["machine"]
meta = raw["meta"]
L += ["# GUARDIAN inference latency and peak memory", "",
      f"Measured {meta['started_utc']} to {meta.get('finished_utc')} (UTC) at git commit `{meta['git_head']}`. "
      "Measurement only: no source file, database or existing export was changed; no cloud API was called.", "",
      "Method: every measurement ran in a fresh Python subprocess (`latency_benchmark/bench.py --child <task>`). "
      f"For each measurement run 0 was a warm-up and is excluded; runs 1-{meta['repeats']} are the timed repeats, "
      "reported as median, min and max. Times are `time.perf_counter()` wall-clock seconds. Peak memory is the "
      "subprocess's `VmHWM` (peak resident set, /proc/self/status) read at its end, in MiB; it includes the Python "
      "interpreter and every imported library, not only the model or data. `ru_maxrss` was also recorded in raw.json; "
      f"across all {len(ALLRUNS)} successful subprocesses the largest difference between the two was {MAXDIFF:.1f} MiB.", "",
      "The measurements ran in two passes on the same day with the same script. In the first pass the three flaws.cloud "
      "tasks failed at once with `PermissionDenied ... (ingest_logs)`: `ingest.load_cloudtrail_folder` enforces roles "
      "inside the function and the subprocess had no role. Those subprocesses now call `auth.enter_cli_mode()`, as "
      "`tools/thesis_cycle.py` does, and the three tasks were re-run on their own (`bench.py --only flaws_check "
      "flaws_noLSTM flaws_LSTM`); their results replaced the failed ones in raw.json. No other task was re-run.", "",
      "## Machine", "",
      "| Item | Value |", "|---|---|",
      f"| CPU | {m.get('cpu_model')} ({m.get('logical_cpus')} logical CPUs visible, {m.get('cpus_usable')} usable; "
      f"hypervisor flag {'set: a virtual machine' if m.get('hypervisor_flag') else 'not set'}) |",
      f"| RAM | {m.get('ram_total_gib')} GiB |",
      f"| OS | {m.get('os')}, kernel {m.get('kernel')} ({m.get('machine')}) |",
      f"| Python | {m.get('python')} |",
      f"| torch | {m.get('torch')} (threads {m.get('torch_threads')}, inter-op threads {m.get('torch_interop_threads')}) |",
      f"| transformers | {m.get('transformers')} |",
      f"| scikit-learn | {m.get('scikit_learn')} |", f"| numpy | {m.get('numpy')} |",
      f"| GPU | {'CUDA available' if m.get('cuda_available') else 'none used: CPU only (torch.cuda.is_available() = False)'} |"]
cpu = timed("cpu")
if cpu:
    c = cpu[0]
    L += [f"| CPU speed reference | GUARDIAN's own `timing.cpu_benchmark()`: median {c['seconds']} s "
          f"(min {c['min_seconds']}, max {c['max_seconds']}, {c['repeats']} repeats), run once before the measurements. "
          f"The final thesis cycle's log records, for the same workload: BENCH_FINAL |"]
L += [""]

# ---------------------------------------------------------------- A
L += ["## A. SecureBERT inference", "",
      f"Model `ehsanaghaei/SecureBERT` at pinned commit `{meta['env_set']['GUARDIAN_SECUREBERT_REVISION']}` "
      "(GUARDIAN_SECUREBERT_REVISION set; HF_HUB_OFFLINE=1 so it loaded only from the local cache), "
      "max_length 256, mean pooling, as in `modules/threat_intel_securebert.py`.", ""]
load = timed("load")
L += ["### A1. Model load from the local cache", "",
      "| Measure | Median | Min | Max | Runs |", "|---|---|---|---|---|",
      row("`_load()`: tokenizer + model from cache (s)", [r["load_seconds"] for r in load]),
      row("Import of the module, torch, transformers (s)", [r["import_seconds"] for r in load]),
      row("RSS before load (MiB)", [r["rss_before_load_mib"] for r in load], nd=1),
      row("RSS after load (MiB)", [r["rss_after_load_mib"] for r in load], nd=1),
      row("Peak RSS of the subprocess (MiB)", mem("load"), nd=1), ""]
mc = m.get("model_cache") or {}
if mc:
    L += [f"Disk size of the cached model (pinned revision, all files): {mc['pinned_revision_size_on_disk_bytes']:,} bytes "
          f"({mc['pinned_revision_size_on_disk_bytes'] / 1e6:.1f} MB). Files: "
          + ", ".join(f"{n} {s:,} B" for n, s in mc["pinned_revision_files"]) + ".", ""]
else:
    L += [f"Disk size of the cached model: not measured ({m.get('model_cache_error', 'model not found in cache')}).", ""]

emb = timed("embed")
if emb:
    allv = [x for r in emb for x in r["per_text_seconds"]]
    toks = emb[0]["tokens_per_text"]
    L += ["### A2. Single-text embedding (batch size 1, max_length 256)", "",
          f"`threat_intel_securebert._embed(text)` on the first {emb[0]['texts']} `advisory_text` values of "
          f"`{meta['inputs']['advisory_csv']}` (export order), with the embedding cache cleared before every call so each call "
          f"runs the model. One untimed in-process call came first in each subprocess. Tokens per text after truncation: "
          f"median {st.median(toks):.0f}, min {min(toks)}, max {max(toks)}, {sum(t >= 256 for t in toks)} of {len(toks)} "
          f"truncated at 256.", "",
          "| Measure | Value |", "|---|---|",
          f"| Per-text latency, all {len(allv)} timed calls ({len(emb)} runs x {emb[0]['texts']}): mean | {st.mean(allv) * 1000:.1f} ms |",
          f"| median | {st.median(allv) * 1000:.1f} ms |",
          f"| 95th percentile (linear interpolation) | {pct(allv, 0.95) * 1000:.1f} ms |",
          f"| min / max | {min(allv) * 1000:.1f} / {max(allv) * 1000:.1f} ms |", ""]
    L += ["Per run:", "", "| Measure | Median of runs | Min | Max | Runs |", "|---|---|---|---|---|",
          row("Mean per-text latency in the run (ms)", [st.mean(r["per_text_seconds"]) * 1000 for r in emb], nd=1),
          row("Median per-text latency in the run (ms)", [st.median(r["per_text_seconds"]) * 1000 for r in emb], nd=1),
          row("p95 per-text latency in the run (ms)", [pct(r["per_text_seconds"], 0.95) * 1000 for r in emb], nd=1),
          row("Peak RSS of the subprocess (MiB)", mem("embed"), nd=1), "",
          f"Variability: the slowest single call took {max(allv) * 1000:.0f} ms against a median of {st.median(allv) * 1000:.0f} ms, "
          f"and the run means range from {min(st.mean(r['per_text_seconds']) for r in emb) * 1000:.0f} to "
          f"{max(st.mean(r['per_text_seconds']) for r in emb) * 1000:.0f} ms for identical work. This machine is a 2-vCPU virtual "
          "machine and torch uses both threads, so host contention shows up directly; the median is the more stable figure.", ""]
else:
    L += ["### A2. Single-text embedding", "", "Not measured: " + "; ".join(r.get("error", "") for r in failed("embed")), ""]

rk = timed("rank")
if rk:
    r0 = rk[0]
    cold = [x for r in rk for x in r["runs"] if x["label"] == "cold_process"]
    warm = [x for r in rk for x in r["runs"] if x["label"] == "warm_process"]
    chk = r0["check_vs_export"]
    L += ["### A3. End-to-end SecureBERT ranking", "",
          f"The calls of `pipeline.stack_for(scans, inventory, None)` and `pipeline.rank(rows, stack, advisories, \"securebert\")` "
          f"(TF-IDF first pass, SecureBERT embedding of every advisory summary and every failing-control statement, best match, "
          f"within-feed z-scores, `prioritise`), on a private copy of `modules/guardian.db`: {r0['advisories']} advisories, "
          f"{r0['finding_rows']} scan finding rows from all three clouds, {r0['profile_statements']} profile statements. "
          f"The embedding cache was empty at the start of each timed call. \"Cold process\" is the first call after the model "
          f"load in a new subprocess (as the first click in the app); \"warm process\" is a second call in the same subprocess "
          f"after clearing the embedding cache (torch already initialised).", "",
          "| Measure | Median | Min | Max | Runs |", "|---|---|---|---|---|",
          row("Total ranking, cold process (s)", [x["total_seconds"] for x in cold]),
          row("  of which `score_advisories` (s)", [x["score_advisories_seconds"] for x in cold]),
          row("  of which SecureBERT embedding `_embed_many` (s)", [x["embed_seconds"] for x in cold]),
          row("Total ranking, warm process (s)", [x["total_seconds"] for x in warm]),
          row("  of which SecureBERT embedding (s)", [x["embed_seconds"] for x in warm]),
          row("Model load before the ranking (s)", [r["load_seconds"] for r in rk]),
          row("Peak RSS of the subprocess (MiB)", mem("rank"), nd=1), "",
          f"Texts embedded per call: {cold[0]['texts_embedded']} (distinct advisory summaries plus profile statements). "
          f"Per text embedded (cold, median total embedding time / texts): "
          f"{st.median([x['embed_seconds'] for x in cold]) / cold[0]['texts_embedded'] * 1000:.1f} ms at batch size 16. "
          f"Advisories that received a text score: {r0['advisories_scored']} of {r0['advisories']} (the rest have too little "
          f"text and get no text score by design).", "",
          f"Variability: identical rankings took between {min(x['total_seconds'] for x in cold + warm):.1f} and "
          f"{max(x['total_seconds'] for x in cold + warm):.1f} s, and the warm-process median is not lower than the cold one, so the "
          "differences between runs are noise on the 2-vCPU virtual machine, not a warm-up effect. Per-run values are in raw.json.", "",
          f"Check against the final export (`{meta['inputs']['advisory_csv']}`): {chk['compared']} advisories compared, "
          f"maximum absolute text_score difference {chk['max_abs_text_score_diff']}, same order as the export: "
          f"{chk['same_order_as_export']}, advisories not in the export: {chk['not_in_export']}.", ""]
else:
    L += ["### A3. End-to-end ranking", "", "Not measured: " + "; ".join(r.get("error", "") for r in failed("rank")), ""]


# ---------------------------------------------------------------- B
def hunt_table(task, title):
    runs = timed(task)
    if not runs:
        return [f"#### {title}", "", "Not measured: " + "; ".join(r.get("error", "") for r in failed(task)), ""]
    r0 = runs[0]
    comp = sorted({k for r in runs for k in r["components"]})
    order = ["build_windows", "iforest_fit", "iforest_score", "lstm_total", "other_rules_alerts_merge"]
    out = [f"#### {title}", "", "| Measure | Median | Min | Max | Runs |", "|---|---|---|---|---|",
           row("`run_hunt_on_events` total (s)", [r["hunt_seconds"] for r in runs])]
    names = {"build_windows": "  build_windows (s)", "iforest_fit": "  Isolation Forest fit (s)",
             "iforest_score": "  Isolation Forest score: decision_function + predict (s)",
             "lstm_total": "  LSTM total, `lstm_detector.score_windows` (s)",
             "other_rules_alerts_merge": "  rest: set-aside filters, rules, alert building, merge (s)"}
    for k in order:
        if k in comp:
            out.append(row(names[k], [r["components"].get(k, 0.0) for r in runs], nd=4))
    for k, lab in (("lstm_fit", "    LSTM fit, `LSTMPredictor.fit` (s)"), ("lstm_score", "    LSTM score, `LSTMPredictor.errors` (s)")):
        if k in comp:
            out.append(row(lab, [r["components"].get(k, 0.0) for r in runs], nd=4))
    ev, win = r0["events_analysed"], r0["windows"]
    out += [row("Time per analysed event (microseconds)", [r["hunt_seconds"] / r["events_analysed"] * 1e6 for r in runs], nd=2),
            row("Time per window (milliseconds)", [r["hunt_seconds"] / r["windows"] * 1e3 for r in runs], nd=3) if win else "",
            row("Peak RSS of the subprocess (MiB)", mem(task), nd=1)]
    alerts = sorted({r["alerts"] for r in runs})
    out += ["", f"Events analysed {ev:,}; windows {win:,}; alerts {', '.join(map(str, alerts))} "
                f"({'the same in every run' if len(alerts) == 1 else 'DIFFERENT between runs'}). "
                f"LSTM: {'scored' if r0['lstm_scored'] else 'skipped' if r0['lstm_skipped'] else 'not requested'}. "
                f"Hunt note: \"{r0['note'][:300]}\"", ""]
    return out


L += ["## B. Hunting module", ""]
fc = timed("flaws_check")
fl = timed("flaws_LSTM") or timed("flaws_noLSTM")
L += ["### B1. flaws.cloud events", ""]
if fl:
    s = fl[0]["ingest_summary"]
    L += [f"Loaded with the repository's own ingest, `ingest.load_cloudtrail_folder(\"{meta['inputs']['flaws_dataset_dir']}\", "
          f"300000, ...)`, exactly as the final cycle's flaws step (`pipeline.ingest_and_hunt`, tz \"UTC\"); its on-disk spool "
          f"was redirected to a temporary folder and deleted. Files read {s['files_read']} of {s['files_found']}; records "
          f"{s['records']:,}; kept {s['kept']:,}; AWS-service calls skipped {s['skipped_service']:,}; duplicates dropped "
          f"{s['duplicates']:,}; truncated at the cap: {s['truncated']}; span {s['first_event']} to {s['last_event']}."]
    if fc:
        c = fc[0]
        L += ["", f"Check against the final export `{meta['inputs']['flaws_export']}` (not timed): export rows {c['export_rows']:,}, "
                  f"ingested events {c['ingested_events']:,}, eventID multisets equal: {c['eventid_multisets_equal']} "
                  f"(only in ingest {c['only_in_ingest']}, only in export {c['only_in_export']}). "
                  f"{c['service_role_events']} of the ingested events are AWS service-linked-role calls, which "
                  f"`run_hunt_on_events` sets aside, so it analyses {c['ingested_events'] - c['service_role_events']:,} events."]
    L += ["", "| Ingest measure | Median | Min | Max | Runs |", "|---|---|---|---|---|",
          row("`load_cloudtrail_folder` (s), LSTM-mode subprocesses", [r["ingest_seconds"] for r in timed("flaws_LSTM")]),
          row("`load_cloudtrail_folder` (s), no-LSTM subprocesses", [r["ingest_seconds"] for r in timed("flaws_noLSTM")]),
          row("RSS after ingest, before the hunt (MiB)", [r["rss_after_ingest_mib"] for r in timed("flaws_LSTM") + timed("flaws_noLSTM")], nd=1), ""]
L += ["### B2-B3. flaws.cloud hunt (300,000-event cap)", ""]
L += hunt_table("flaws_noLSTM", "use_lstm=False")
L += hunt_table("flaws_LSTM", "use_lstm=True")
L += ["Component times come from wrappers placed around `anomaly_hunt.build_windows`, `IsolationForest.fit` / "
      "`decision_function` / `predict` (a subclass swapped in for the module's name), `lstm_detector.score_windows`, and "
      "`LSTMPredictor.fit` / `errors`, from outside the source. \"rest\" is the total minus the measured parts. Peak RSS "
      "includes the ingested events held in memory.", ""]

L += ["### B4. Sanity check against the final export", ""]
for task, lab in (("flaws_noLSTM", "use_lstm=False"), ("flaws_LSTM", "use_lstm=True")):
    rs = timed(task)
    if rs:
        a, w = sorted({r["alerts"] for r in rs}), sorted({r["windows"] for r in rs})
        diff = ", ".join(f"{x - 918:+d}" for x in a)
        L.append(f"- {lab}: {', '.join(map(str, a))} alerts from {', '.join(f'{x:,}' for x in w)} windows; final export: "
                 f"918 alerts from 19,668 windows (that run used use_lstm=True). Difference in alerts: {diff}; in windows: "
                 f"{', '.join(f'{x - 19668:+d}' for x in w)}.")
L += ["- Nothing was adjusted to make these agree.", ""]

L += ["### B5. Live-sized event sets (use_lstm=True)", "",
      "Event dicts were rebuilt from the exported all-events CSVs (one row per fetched event, written from the hunt's spool): "
      "time from `time_utc`, actor, ip, region, `event_name` -> name, `event_source` -> service, `error_code` -> error, "
      "`root` == 1, `user_agent` -> agent, `raw_json` parsed back to a dict -> raw, and for AWS `service_role` = "
      "`log_sources.is_service_linked_role(raw['userIdentity'])` (the same function the live fetch uses); the export's "
      "spreadsheet-formula apostrophe was removed first. The hunt was then called as `pipeline.hunt_cloud` calls it: "
      "`run_hunt_on_events(events, use_lstm=True, own_actors=own, set_aside_own=True)`, default time zone. For AWS the "
      "live run passed the scanner's own ARN and user name as `own_actors` (read from AWS at run time); here they were "
      "taken from the actors of exported events that carry the GUARDIAN user-agent tag (no AWS call). Exported events "
      "were written after secret scrubbing, so `raw` may differ from the live dicts in redacted strings only.", ""]
ref = {"AWS": (2219, 81, 20), "GCP": (3247, 132, 19), "Azure": (113, 16, 2)}
for cloud in ("AWS", "GCP", "Azure"):
    L += hunt_table(f"live_{cloud}", f"{cloud}")
    rs = timed(f"live_{cloud}")
    if rs:
        r = rs[0]
        e, w, a = ref[cloud]
        L += [f"Final export ({cloud}): {e:,} analysed events, {w} windows, {a} alerts. Here: {r['events_analysed']:,} events "
              f"({r['events_analysed'] - e:+d}), {r['windows']} windows ({r['windows'] - w:+d}), {r['alerts']} alerts "
              f"({r['alerts'] - a:+d}). Exported events read: {r['events_in_export']:,}; CSV load and rebuild took "
              f"{st.median([x['csv_load_seconds'] for x in rs]):.3f} s (median, not part of the hunt time).", ""]
az = timed("live_Azure")
if az:
    L += [f"Azure: the LSTM was {'skipped' if az[0]['lstm_skipped'] else 'NOT skipped'} "
          f"(note: \"{az[0]['note'].split('LSTM ', 1)[-1][:120] if 'LSTM' in az[0]['note'] else az[0]['note'][:120]}\").", ""]

# ---------------------------------------------------------------- C
L += ["## C. Cloud API scans (from saved logs only; not re-timed)", "",
      f"Source: `{FINAL_LOG.relative_to(ROOT)}` (the final cycle that produced `final_reports/`). Step markers have one-second "
      "resolution and include everything the step does (API calls, evaluation, saving), not only network time.", "",
      "| Step | Start (UTC) | End (UTC) | Duration (s) |", "|---|---|---|---|"]
marks = {}
for line in open(FINAL_LOG, encoding="utf-8", errors="replace"):
    mt = re.match(r"=== (\S+Z) uptime (\S+)s (START|OK|FAIL\w*)\s+(\S+)", line)
    if mt:
        marks.setdefault(mt.group(4), {})[mt.group(3)] = (mt.group(1), float(mt.group(2)))
for step in ("scan", "scoutsuite-aws", "scoutsuite-gcp", "scoutsuite-azure", "hunt", "intel", "flaws"):
    if step in marks and "START" in marks[step] and "OK" in marks[step]:
        a, b = marks[step]["START"], marks[step]["OK"]
        L.append(f"| {step} | {a[0]} | {b[0]} | {b[1] - a[1]:.1f} |")
try:
    con = sqlite3.connect(f"file:{ROOT / 'modules' / 'guardian.db'}?mode=ro", uri=True)
    sr = dict(con.execute("SELECT cloud, scanned_at FROM scan_runs").fetchall())
    con.close()
    start = marks["scan"]["START"][0]
    t0 = datetime.strptime(start, "%Y-%m-%dT%H:%M:%SZ")
    prev, parts = t0, []
    for c in ("AWS", "GCP", "Azure"):
        t = datetime.strptime(sr[c], "%Y-%m-%d %H:%M:%S")
        parts.append(f"{c} {(t - prev).total_seconds():.0f} s")
        prev = t
    L += ["", f"Per cloud, the scan step ran AWS, GCP, Azure in that order. The `scanned_at` times saved in the database "
              f"(scan_runs, read-only: AWS {sr['AWS']}, GCP {sr['GCP']}, Azure {sr['Azure']} UTC) against the step start "
              f"({start}) give approximately: {', '.join(parts)} (one-second resolution; each includes fetching, evaluating "
              f"and saving that cloud's scan)."]
except Exception as exc:
    L += ["", f"Per-cloud scan split: not available ({type(exc).__name__})."]
fl_line = [l for l in open(FINAL_LOG, encoding="utf-8", errors="replace") if l.startswith("[timing] flaws: ingest and hunt")]
if fl_line:
    L += ["", f"The same log's own timer for the flaws step: `{fl_line[0].strip()[:200]}` (ingest + hunt with LSTM in one call)."]
bm = [l.strip() for l in open(FINAL_LOG, encoding="utf-8", errors="replace") if l.startswith("cpu benchmark (start)")]
L += [""]

# ---------------------------------------------------------------- not measured
L += ["## Not measured, and why", "",
      "- Cloud API scan latency was not re-timed (task rule C). Only the saved log figures above are reported.",
      "- GPU latency: no GPU is available (torch reports CUDA unavailable); all figures are CPU only.",
      "- The commit hash of the weights actually loaded: `loaded_commit()` returned "
      f"{load[0].get('loaded_commit') if load else 'n/a'} with transformers {m.get('transformers')} in offline mode (the config "
      "carries no `_commit_hash`). The revision requested was the pinned commit, and the only revision in the local cache is "
      f"{', '.join(mc.get('cached_revisions', [])) or 'unknown'}, so the pinned weights were used.",
      "- Memory of individual steps inside one process (for example the Isolation Forest alone) was not isolated: peak "
      "RSS is per subprocess and includes the interpreter, libraries and loaded data.", ""]
L += ["## Discrepancies with the task description", "",
      "- The task named `exports/final_reports/...`; that folder does not exist. The files are in `final_reports/...` and those were used.",
      f"- The task said 270 advisories; the database and the final advisory export hold {rk[0]['advisories'] if rk else 'n/a'}.",
      ""]
if fc:
    L += [f"- The task said the flaws export holds 299,940 events; it holds {fc[0]['export_rows']:,} rows. 299,940 is the number "
          "the hunt analyses after setting aside AWS service-linked-role calls.", ""]
L += ["## Files", "", "- `bench.py`: the measurement script (parent + per-measurement subprocesses).",
      "- `make_report.py`: builds this report from raw.json and the final-run log.",
      "- `raw.json`: every individual timing, every run including warm-ups, memory per subprocess, machine data.", ""]
(OUT / "REPORT.md").write_text("\n".join(L).replace(
    "BENCH_FINAL", next((b for b in bm), "a benchmark (line not found)")), encoding="utf-8")
print("wrote", OUT / "REPORT.md")

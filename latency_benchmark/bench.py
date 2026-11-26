"""
GUARDIAN latency and peak-memory benchmark (measurement only; changes no source file, database or export).

Run from the repository root:   venv/bin/python latency_benchmark/bench.py
Every measurement runs in a fresh subprocess (this file with --child ...). The parent imports nothing heavy.
Each measurement: run 0 is the warm-up (kept in raw.json, excluded from statistics), runs 1-5 are the timed repeats.

Peak memory: VmHWM from /proc/self/status (high-water resident set of this process image, reset at exec) and
resource.getrusage(RUSAGE_SELF).ru_maxrss; both are reported by the child at its end, in MiB.

No cloud API is called. HF_HUB_OFFLINE=1 and TRANSFORMERS_OFFLINE=1 make the model load from the local cache only.
"""

import argparse
import csv
import glob
import gzip
import json
import os
import platform
import resource
import shutil
import subprocess  # nosec B404 - runs this same script with fixed arguments, no shell
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "latency_benchmark"
PINNED = "3a47918dd874e5c769efd152b51c5756a953fb67"
REPEATS = 5
SCRATCH = Path(os.environ.get("BENCH_SCRATCH", "/tmp/guardian_bench"))   # DB copy and ingest spool live here
FINAL = ROOT / "final_reports"
ADVISORY_CSV = sorted(glob.glob(str(FINAL / "all_clouds" / "threat_intel_advisories_all_clouds_*.csv")))[-1]
FLAWS_EXPORT = sorted(glob.glob(str(FINAL / "AWS" / "all_ingested_events_AWS-FILES_*.csv.gz")))[-1]
FLAWS_DIR = ROOT / "data" / "flaws_dataset"
LIVE_EXPORTS = {c: sorted(glob.glob(str(FINAL / c / f"all_ingested_events_{c}_2*.csv")))[-1] for c in ("AWS", "GCP", "Azure")}

csv.field_size_limit(1 << 30)


# ------------------------------------------------------------------ helpers used in the child

def peak_mem():
    hwm = rss = None
    with open("/proc/self/status") as fh:
        for line in fh:
            if line.startswith("VmHWM:"):
                hwm = int(line.split()[1]) / 1024
            elif line.startswith("VmRSS:"):
                rss = int(line.split()[1]) / 1024
    return {"vmhwm_mib": round(hwm, 1), "vmrss_now_mib": round(rss, 1),
            "ru_maxrss_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)}


def rss_now():
    with open("/proc/self/status") as fh:
        for line in fh:
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024, 1)


def uncell(v):
    """Undo exports.cell()'s formula guard (a leading apostrophe before = + @ - tab CR)."""
    if isinstance(v, str) and len(v) > 1 and v[0] == "'" and v[1] in "=+@-\t\r":
        return v[1:]
    return v


class Timers:
    """Accumulates wall time per label; nested calls of the same group are counted once (outermost only)."""

    def __init__(self):
        self.t, self.n, self.depth = {}, {}, {}

    def wrap(self, label, fn, group=None):
        group = group or label
        timers = self

        def inner(*a, **k):
            outer = timers.depth.get(group, 0) == 0
            timers.depth[group] = timers.depth.get(group, 0) + 1
            t0 = time.perf_counter()
            try:
                return fn(*a, **k)
            finally:
                timers.depth[group] -= 1
                if outer:
                    timers.t[label] = timers.t.get(label, 0.0) + time.perf_counter() - t0
                    timers.n[label] = timers.n.get(label, 0) + 1
        return inner


def instrument_hunt(timers):
    """Wraps build_windows, IsolationForest fit/score and the LSTM fit/score from outside (no source edit)."""
    from modules import anomaly_hunt, lstm_detector
    from sklearn.ensemble import IsolationForest

    anomaly_hunt.build_windows = timers.wrap("build_windows", anomaly_hunt.build_windows)

    class TimedIF(IsolationForest):
        def fit(self, X, y=None, sample_weight=None):
            return timers.wrap("iforest_fit", super().fit, "if")(X, y, sample_weight)

        def decision_function(self, X):
            return timers.wrap("iforest_score", super().decision_function, "if")(X)

        def predict(self, X):
            return timers.wrap("iforest_score", super().predict, "if")(X)

    anomaly_hunt.IsolationForest = TimedIF

    base = lstm_detector.LSTMPredictor

    class TimedLSTM(base):
        def fit(self, *a, **k):
            return timers.wrap("lstm_fit", super().fit, "lstm")(*a, **k)

        def errors(self, *a, **k):
            return timers.wrap("lstm_score", super().errors, "lstm")(*a, **k)

    lstm_detector.LSTMPredictor = TimedLSTM
    lstm_detector.score_windows = timers.wrap("lstm_total", lstm_detector.score_windows)


def hunt_result(alerts, note, stats, timers, total):
    comp = {k: round(v, 4) for k, v in timers.t.items()}
    known = sum(timers.t.get(k, 0.0) for k in ("build_windows", "iforest_fit", "iforest_score", "lstm_total"))
    comp["other_rules_alerts_merge"] = round(total - known, 4)
    return {"hunt_seconds": round(total, 4), "components": comp, "calls": dict(timers.n),
            "alerts": len(alerts), "events_analysed": stats["events"], "windows": stats["windows"],
            "models_ran": stats.get("models_ran"), "lstm_skipped": "LSTM skipped" in note,
            "lstm_scored": "LSTM scored" in note, "note": note[:600], "stats": stats}


# ------------------------------------------------------------------ child tasks

def child_load():
    t0 = time.perf_counter()
    from modules import threat_intel_securebert as sbert
    import torch
    imp = time.perf_counter() - t0
    r0 = rss_now()
    t1 = time.perf_counter()
    sbert._load()
    load = time.perf_counter() - t1
    return {"import_seconds": round(imp, 4), "load_seconds": round(load, 4), "rss_before_load_mib": r0,
            "rss_after_load_mib": rss_now(), "loaded_commit": sbert.loaded_commit(), "engine_tag": sbert.engine_tag(),
            "torch_threads": torch.get_num_threads()}


def child_embed():
    from modules import threat_intel_securebert as sbert
    import numpy as np
    rows = list(csv.DictReader(open(ADVISORY_CSV, newline="", encoding="utf-8")))
    texts = [uncell(r["advisory_text"]) for r in rows[:100]]
    t1 = time.perf_counter()
    tok, _ = sbert._load()
    load = time.perf_counter() - t1
    r_load = rss_now()
    sbert._cache.clear()
    sbert._embed(texts[0])                     # in-process warm-up call (one-off torch initialisation), not timed
    lat = []
    for t in texts:
        sbert._cache.clear()                   # so every call really runs the model
        s = time.perf_counter()
        v = sbert._embed(t)
        lat.append(time.perf_counter() - s)
    ntok = [len(tok(t, truncation=True, max_length=256)["input_ids"]) for t in texts]
    return {"load_seconds": round(load, 4), "rss_after_load_mib": r_load, "per_text_seconds": lat,
            "tokens_per_text": ntok, "embedding_dim": int(np.asarray(v).shape[0]), "texts": len(texts),
            "loaded_commit": sbert.loaded_commit()}


def child_rank():
    from modules import db, threat_intel as ti, threat_intel_securebert as sbert
    import torch
    db.DB_PATH = SCRATCH / "guardian_copy.db"          # a private copy of modules/guardian.db; the original is not opened
    timers = Timers()
    sbert.score_advisories = timers.wrap("score_advisories", sbert.score_advisories)
    sbert._embed_many = timers.wrap("embed_many", sbert._embed_many)
    t1 = time.perf_counter()
    sbert._load()
    load = time.perf_counter() - t1
    r_load = rss_now()
    scans, inv, real = db.load_all_scans(), db.load_inventory(), db.load_advisories()

    def rank_once():
        # Same calls as pipeline.stack_for(scans, inv, None) + pipeline.rank(rows, stack, real, "securebert"), written out
        # here so that importing pipeline (and every cloud SDK it imports) does not inflate the memory figure.
        rows = [r for rs in scans.values() for r in rs]
        stack = ti.build_stack(scans, inv)
        profile = ti.build_stack_profile(rows)
        scored = sbert.score_advisories(profile, real, stack=stack, parts=ti.profile_parts(rows), variant="centred")
        return ti.prioritise(scored, real, stack), rows

    runs = []
    for label in ("cold_process", "warm_process"):
        sbert._cache.clear()
        timers.t.clear()
        s = time.perf_counter()
        ranked, rows = rank_once()
        total = time.perf_counter() - s
        runs.append({"label": label, "total_seconds": round(total, 4),
                     "score_advisories_seconds": round(timers.t.get("score_advisories", 0), 4),
                     "embed_seconds": round(timers.t.get("embed_many", 0), 4),
                     "texts_embedded": len(sbert._cache)})
    exp = {uncell(r["advisory_id"]): r for r in csv.DictReader(open(ADVISORY_CSV, newline="", encoding="utf-8"))}
    diffs, missing = [], 0
    for s in ranked:
        e = exp.get(s.advisory_id)
        if e is None:
            missing += 1
        elif e["text_score"] not in ("", None) and s.text_score is not None:
            diffs.append(abs(float(e["text_score"]) - s.text_score))
    order_same = [s.advisory_id for s in ranked] == [uncell(r["advisory_id"]) for r in
                                                     csv.DictReader(open(ADVISORY_CSV, newline="", encoding="utf-8"))]
    return {"load_seconds": round(load, 4), "rss_after_load_mib": r_load, "runs": runs, "advisories": len(real),
            "advisories_scored": sum(1 for s in ranked if s.text_score is not None), "finding_rows": len(rows),
            "profile_statements": len(ti.profile_parts(rows)), "torch_threads": torch.get_num_threads(),
            "check_vs_export": {"advisories_in_export": len(exp), "not_in_export": missing, "compared": len(diffs),
                                "max_abs_text_score_diff": round(max(diffs), 6) if diffs else None,
                                "same_order_as_export": order_same}}


def child_flaws(use_lstm):
    from modules import auth, ingest
    import modules.anomaly_hunt as ah
    auth.enter_cli_mode()      # as tools/thesis_cycle.py: ingest_logs is role-checked inside load_cloudtrail_folder
    ingest.SPOOL_DIR = SCRATCH / "spool"               # the repo's own spool, redirected out of exports/
    timers = Timers()
    instrument_hunt(timers)
    r0 = rss_now()
    s = time.perf_counter()
    events, summ = ingest.load_cloudtrail_folder(str(FLAWS_DIR), ingest.DEFAULT_MAX_EVENTS, "BENCH-FLAWS")
    ingest_s = time.perf_counter() - s
    r_ingest = rss_now()
    s = time.perf_counter()
    alerts, note, stats = ah.run_hunt_on_events(events, tz_name="UTC", use_lstm=use_lstm)   # as pipeline.ingest_and_hunt
    total = time.perf_counter() - s
    out = hunt_result(alerts, note, stats, timers, total)
    out.update({"ingest_seconds": round(ingest_s, 4), "rss_before_ingest_mib": r0, "rss_after_ingest_mib": r_ingest,
                "events_loaded": len(events),
                "ingest_summary": {k: summ[k] for k in ("files_found", "files_read", "records", "kept", "skipped_service",
                                                        "skipped_bad", "duplicates", "truncated", "first_event", "last_event")}})
    shutil.rmtree(SCRATCH / "spool", ignore_errors=True)
    return out


def live_events(cloud):
    """Event dicts rebuilt from the exported all-events CSV (one row per fetched event, written from the spool)."""
    from datetime import datetime
    from modules.log_sources import is_service_linked_role
    from modules.anomaly_hunt import GUARDIAN_UA_TAG
    events, own = [], set()
    with open(LIVE_EXPORTS[cloud], newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            r = {k: uncell(v) for k, v in r.items()}
            raw = json.loads(r["raw_json"]) if r["raw_json"] else {}
            ident = raw.get("userIdentity") if isinstance(raw, dict) else None
            e = {"time": datetime.fromisoformat(r["time_utc"]), "actor": r["actor"], "ip": r["ip"] or None,
                 "region": r["region"] or None, "name": r["event_name"], "service": r["event_source"],
                 "error": r["error_code"] or None, "root": r["root"] == "1",
                 "service_role": cloud == "AWS" and is_service_linked_role(ident if isinstance(ident, dict) else {}),
                 "agent": r["user_agent"], "raw": raw}
            events.append(e)
            if cloud == "AWS" and GUARDIAN_UA_TAG in (e["agent"] or ""):
                own.add(e["actor"])
    return events, own


def child_live(cloud):
    import modules.anomaly_hunt as ah
    timers = Timers()
    instrument_hunt(timers)
    s = time.perf_counter()
    events, own = live_events(cloud)
    load_s = time.perf_counter() - s
    if cloud == "AWS":
        own = own | {a.rsplit("/", 1)[-1] for a in own}
    s = time.perf_counter()
    # as pipeline.hunt_cloud: own_actors for AWS, set_aside_own=True, use_lstm=True, default tz
    alerts, note, stats = ah.run_hunt_on_events(events, use_lstm=True, own_actors=own, set_aside_own=True)
    total = time.perf_counter() - s
    out = hunt_result(alerts, note, stats, timers, total)
    out.update({"csv_load_seconds": round(load_s, 4), "events_in_export": len(events),
                "own_actors_derived": len(own)})
    return out


def child_flaws_export_check():
    """Not timed: does the ingest reproduce the events in the final export? Compares eventID multisets."""
    from collections import Counter
    from modules import auth, ingest
    auth.enter_cli_mode()
    ingest.SPOOL_DIR = SCRATCH / "spool"
    events, summ = ingest.load_cloudtrail_folder(str(FLAWS_DIR), ingest.DEFAULT_MAX_EVENTS, "BENCH-CHECK")
    shutil.rmtree(SCRATCH / "spool", ignore_errors=True)
    mine = Counter(json.loads(e["raw"]).get("eventID") for e in events)
    theirs, rows, sr = Counter(), 0, 0
    with gzip.open(FLAWS_EXPORT, "rt", newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            rows += 1
            theirs[json.loads(uncell(r["raw_json"])).get("eventID")] += 1
    return {"export_rows": rows, "ingested_events": len(events), "eventid_multisets_equal": mine == theirs,
            "only_in_ingest": sum((mine - theirs).values()), "only_in_export": sum((theirs - mine).values()),
            "service_role_events": sum(1 for e in events if e.get("service_role"))}


def child_cpu():
    from modules import timing
    return timing.cpu_benchmark(timing.BENCHMARK_ROUNDS, timing.BENCHMARK_REPEATS)


def child_machine():
    import numpy, sklearn, torch, transformers
    info = {"python": sys.version.split()[0], "numpy": numpy.__version__, "scikit_learn": sklearn.__version__,
            "torch": torch.__version__, "transformers": transformers.__version__,
            "cuda_available": torch.cuda.is_available(), "torch_threads": torch.get_num_threads(),
            "torch_interop_threads": torch.get_num_interop_threads()}
    try:
        from huggingface_hub import scan_cache_dir
        import huggingface_hub
        info["huggingface_hub"] = huggingface_hub.__version__
        for repo in scan_cache_dir().repos:
            if repo.repo_id == "ehsanaghaei/SecureBERT":
                revs = {r.commit_hash: r for r in repo.revisions}
                rev = revs.get(PINNED)
                info["model_cache"] = {
                    "repo_size_on_disk_bytes": repo.size_on_disk,
                    "cached_revisions": sorted(revs),
                    "pinned_revision_cached": rev is not None,
                    "pinned_revision_size_on_disk_bytes": rev.size_on_disk if rev else None,
                    "pinned_revision_files": sorted((f.file_name, f.size_on_disk) for f in rev.files) if rev else None}
    except Exception as exc:    # report, never guess
        info["model_cache_error"] = f"{type(exc).__name__}: {exc}"
    return info


TASKS = {"load": child_load, "embed": child_embed, "rank": child_rank, "flaws_noLSTM": lambda: child_flaws(False),
         "flaws_LSTM": lambda: child_flaws(True), "live_AWS": lambda: child_live("AWS"),
         "live_GCP": lambda: child_live("GCP"), "live_Azure": lambda: child_live("Azure"),
         "flaws_check": child_flaws_export_check, "cpu": child_cpu, "machine": child_machine}


def run_child(task):
    sys.path.insert(0, str(ROOT))
    t0 = time.perf_counter()
    try:
        res = {"ok": True, **TASKS[task]()}
    except Exception as exc:
        import traceback
        res = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "traceback": traceback.format_exc()[-3000:]}
    res["child_wall_seconds"] = round(time.perf_counter() - t0, 3)
    res["memory"] = peak_mem()
    print("@@RESULT@@" + json.dumps(res, default=str))


# ------------------------------------------------------------------ parent

def spawn(task, env):
    p = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--child", task],  # nosec B603
                       cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=3600)
    for line in p.stdout.splitlines():
        if line.startswith("@@RESULT@@"):
            return json.loads(line[len("@@RESULT@@"):])
    return {"ok": False, "error": f"no result (exit {p.returncode})", "stderr_tail": p.stderr[-3000:]}


def machine_text():
    out = {"platform": platform.platform(), "kernel": platform.release(), "machine": platform.machine()}
    try:
        for line in open("/etc/os-release"):
            if line.startswith("PRETTY_NAME="):
                out["os"] = line.split("=", 1)[1].strip().strip('"')
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                out["cpu_model"] = line.split(":", 1)[1].strip()
                break
        out["logical_cpus"] = os.cpu_count()
        out["cpus_usable"] = len(os.sched_getaffinity(0))
        for line in open("/proc/meminfo"):
            if line.startswith("MemTotal:"):
                out["ram_total_gib"] = round(int(line.split()[1]) / 1024 / 1024, 2)
        flags = open("/proc/cpuinfo").read()
        out["hypervisor_flag"] = " hypervisor" in flags
    except OSError as exc:
        out["error"] = str(exc)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--child")
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    if a.child:
        run_child(a.child)
        return
    SCRATCH.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(SCRATCH, 0o700)
    shutil.copy2(ROOT / "modules" / "guardian.db", SCRATCH / "guardian_copy.db")
    os.chmod(SCRATCH / "guardian_copy.db", 0o600)
    env = dict(os.environ, GUARDIAN_SECUREBERT_REVISION=PINNED, HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1",
               PYTHONDONTWRITEBYTECODE="1", TOKENIZERS_PARALLELISM="false", BENCH_SCRATCH=str(SCRATCH))
    raw_path = OUT / "raw.json"
    raw = json.load(open(raw_path)) if raw_path.exists() and a.only else {}
    raw.setdefault("meta", {}).update({
        "started_utc": raw.get("meta", {}).get("started_utc") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_head": subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(ROOT), capture_output=True,  # nosec B603 B607
                                   text=True).stdout.strip(),
        "inputs": {"advisory_csv": os.path.relpath(ADVISORY_CSV, ROOT), "flaws_export": os.path.relpath(FLAWS_EXPORT, ROOT),
                   "flaws_dataset_dir": os.path.relpath(FLAWS_DIR, ROOT),
                   "live_exports": {c: os.path.relpath(p, ROOT) for c, p in LIVE_EXPORTS.items()}},
        "env_set": {"GUARDIAN_SECUREBERT_REVISION": PINNED, "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1"},
        "repeats": REPEATS, "warmup_runs": 1})
    raw["machine"] = {**machine_text(), **{k: v for k, v in spawn("machine", env).items()}}
    plan = ["cpu", "load", "embed", "rank", "flaws_check", "flaws_noLSTM", "flaws_LSTM", "live_AWS", "live_GCP", "live_Azure"]
    for task in (a.only or plan):
        n = 1 if task in ("cpu", "flaws_check") else REPEATS + 1
        runs = []
        for i in range(n):
            t0 = time.time()
            res = spawn(task, env)
            res["run_index"], res["warmup"] = i, (n > 1 and i == 0)
            runs.append(res)
            print(f"{task} run {i}{' (warm-up)' if res['warmup'] else ''}: ok={res.get('ok')} "
                  f"{time.time() - t0:.1f}s peak {res.get('memory', {}).get('vmhwm_mib')} MiB"
                  + ("" if res.get("ok") else f" ERROR {res.get('error')}"), flush=True)
        raw[task] = runs
        raw["meta"]["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with open(raw_path, "w") as fh:
            json.dump(raw, fh, indent=1, default=str)
    shutil.rmtree(SCRATCH, ignore_errors=True)


if __name__ == "__main__":
    main()

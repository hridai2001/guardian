# GUARDIAN inference latency and peak memory

Measured 2026-11-24T18:42:19Z to 2026-11-24T19:16:44Z (UTC) at git commit `b2f0af8513bd95d5cc2ced34edf5de75a8297e2e`. Measurement only: no source file, database or existing export was changed; no cloud API was called.

Method: every measurement ran in a fresh Python subprocess (`latency_benchmark/bench.py --child <task>`). For each measurement run 0 was a warm-up and is excluded; runs 1-5 are the timed repeats, reported as median, min and max. Times are `time.perf_counter()` wall-clock seconds. Peak memory is the subprocess's `VmHWM` (peak resident set, /proc/self/status) read at its end, in MiB; it includes the Python interpreter and every imported library, not only the model or data. `ru_maxrss` was also recorded in raw.json; across all 50 successful subprocesses the largest difference between the two was 0.4 MiB.

The measurements ran in two passes on the same day with the same script. In the first pass the three flaws.cloud tasks failed at once with `PermissionDenied ... (ingest_logs)`: `ingest.load_cloudtrail_folder` enforces roles inside the function and the subprocess had no role. Those subprocesses now call `auth.enter_cli_mode()`, as `tools/thesis_cycle.py` does, and the three tasks were re-run on their own (`bench.py --only flaws_check flaws_noLSTM flaws_LSTM`); their results replaced the failed ones in raw.json. No other task was re-run.

## Machine

| Item | Value |
|---|---|
| CPU | Intel(R) Core(TM) Ultra 9 285H (2 logical CPUs visible, 2 usable; hypervisor flag set: a virtual machine) |
| RAM | 9.48 GiB |
| OS | Kali GNU/Linux Rolling, kernel 7.2.15+kali-amd64 (x86_64) |
| Python | 3.14.10 |
| torch | 2.14.1+cpu (threads 2, inter-op threads 2) |
| transformers | 5.20.2 |
| scikit-learn | 1.9.1 |
| numpy | 2.5.4 |
| GPU | none used: CPU only (torch.cuda.is_available() = False) |
| CPU speed reference | GUARDIAN's own `timing.cpu_benchmark()`: median 0.592 s (min 0.59, max 0.619, 5 repeats), run once before the measurements. The final thesis cycle's log records, for the same workload: cpu benchmark (start): median 0.604 s over 5 repeats (min 0.603, max 0.616) for a fixed workload |

## A. SecureBERT inference

Model `ehsanaghaei/SecureBERT` at pinned commit `3a47918dd874e5c769efd152b51c5756a953fb67` (GUARDIAN_SECUREBERT_REVISION set; HF_HUB_OFFLINE=1 so it loaded only from the local cache), max_length 256, mean pooling, as in `modules/threat_intel_securebert.py`.

### A1. Model load from the local cache

| Measure | Median | Min | Max | Runs |
|---|---|---|---|---|
| `_load()`: tokenizer + model from cache (s) | 1.394 | 1.378 | 1.405 | 5 |
| Import of the module, torch, transformers (s) | 1.030 | 1.017 | 1.076 | 5 |
| RSS before load (MiB) | 388.2 | 387.5 | 388.3 | 5 |
| RSS after load (MiB) | 553.4 | 552.9 | 553.8 | 5 |
| Peak RSS of the subprocess (MiB) | 553.4 | 552.9 | 553.8 | 5 |

Disk size of the cached model (pinned revision, all files): 501,558,927 bytes (501.6 MB). Files: config.json 707 B, merges.txt 472,764 B, pytorch_model.bin 498,880,594 B, special_tokens_map.json 772 B, tokenizer.json 1,388,414 B, tokenizer_config.json 1,145 B, vocab.json 814,531 B.

### A2. Single-text embedding (batch size 1, max_length 256)

`threat_intel_securebert._embed(text)` on the first 100 `advisory_text` values of `final_reports/all_clouds/threat_intel_advisories_all_clouds_20261104_221524.csv` (export order), with the embedding cache cleared before every call so each call runs the model. One untimed in-process call came first in each subprocess. Tokens per text after truncation: median 136, min 19, max 256, 6 of 100 truncated at 256.

| Measure | Value |
|---|---|
| Per-text latency, all 500 timed calls (5 runs x 100): mean | 256.5 ms |
| median | 170.9 ms |
| 95th percentile (linear interpolation) | 441.4 ms |
| min / max | 31.7 / 2962.7 ms |

Per run:

| Measure | Median of runs | Min | Max | Runs |
|---|---|---|---|---|
| Mean per-text latency in the run (ms) | 220.9 | 164.6 | 495.5 | 5 |
| Median per-text latency in the run (ms) | 170.3 | 148.6 | 194.9 | 5 |
| p95 per-text latency in the run (ms) | 335.6 | 320.4 | 2733.4 | 5 |
| Peak RSS of the subprocess (MiB) | 997.2 | 996.1 | 997.5 | 5 |

Variability: the slowest single call took 2963 ms against a median of 171 ms, and the run means range from 165 to 496 ms for identical work. This machine is a 2-vCPU virtual machine and torch uses both threads, so host contention shows up directly; the median is the more stable figure.

### A3. End-to-end SecureBERT ranking

The calls of `pipeline.stack_for(scans, inventory, None)` and `pipeline.rank(rows, stack, advisories, "securebert")` (TF-IDF first pass, SecureBERT embedding of every advisory summary and every failing-control statement, best match, within-feed z-scores, `prioritise`), on a private copy of `modules/guardian.db`: 269 advisories, 224 scan finding rows from all three clouds, 51 profile statements. The embedding cache was empty at the start of each timed call. "Cold process" is the first call after the model load in a new subprocess (as the first click in the app); "warm process" is a second call in the same subprocess after clearing the embedding cache (torch already initialised).

| Measure | Median | Min | Max | Runs |
|---|---|---|---|---|
| Total ranking, cold process (s) | 37.028 | 26.408 | 64.134 | 5 |
|   of which `score_advisories` (s) | 37.010 | 26.392 | 64.121 | 5 |
|   of which SecureBERT embedding `_embed_many` (s) | 36.874 | 26.301 | 64.022 | 5 |
| Total ranking, warm process (s) | 47.204 | 26.386 | 64.927 | 5 |
|   of which SecureBERT embedding (s) | 47.048 | 26.288 | 64.770 | 5 |
| Model load before the ranking (s) | 1.776 | 1.448 | 2.129 | 5 |
| Peak RSS of the subprocess (MiB) | 1185.8 | 1185.7 | 1202.4 | 5 |

Texts embedded per call: 313 (distinct advisory summaries plus profile statements). Per text embedded (cold, median total embedding time / texts): 117.8 ms at batch size 16. Advisories that received a text score: 262 of 269 (the rest have too little text and get no text score by design).

Variability: identical rankings took between 26.4 and 64.9 s, and the warm-process median is not lower than the cold one, so the differences between runs are noise on the 2-vCPU virtual machine, not a warm-up effect. Per-run values are in raw.json.

Check against the final export (`final_reports/all_clouds/threat_intel_advisories_all_clouds_20261104_221524.csv`): 262 advisories compared, maximum absolute text_score difference 0.0, same order as the export: True, advisories not in the export: 0.

## B. Hunting module

### B1. flaws.cloud events

Loaded with the repository's own ingest, `ingest.load_cloudtrail_folder("data/flaws_dataset", 300000, ...)`, exactly as the final cycle's flaws step (`pipeline.ingest_and_hunt`, tz "UTC"); its on-disk spool was redirected to a temporary folder and deleted. Files read 5 of 5; records 452,367; kept 300,000; AWS-service calls skipped 35,287; duplicates dropped 117,079; truncated at the cap: True; span 2017-02-12 19:57 UTC to 2019-08-21 09:39 UTC.

Check against the final export `final_reports/AWS/all_ingested_events_AWS-FILES_20261104_221630.csv.gz` (not timed): export rows 300,000, ingested events 300,000, eventID multisets equal: True (only in ingest 0, only in export 0). 60 of the ingested events are AWS service-linked-role calls, which `run_hunt_on_events` sets aside, so it analyses 299,940 events.

| Ingest measure | Median | Min | Max | Runs |
|---|---|---|---|---|
| `load_cloudtrail_folder` (s), LSTM-mode subprocesses | 77.604 | 72.375 | 82.126 | 5 |
| `load_cloudtrail_folder` (s), no-LSTM subprocesses | 80.687 | 53.652 | 93.961 | 5 |
| RSS after ingest, before the hunt (MiB) | 1343.0 | 1342.3 | 1343.6 | 10 |

### B2-B3. flaws.cloud hunt (300,000-event cap)

#### use_lstm=False

| Measure | Median | Min | Max | Runs |
|---|---|---|---|---|
| `run_hunt_on_events` total (s) | 4.180 | 2.871 | 5.158 | 5 |
|   build_windows (s) | 1.9819 | 1.2965 | 2.6878 | 5 |
|   Isolation Forest fit (s) | 0.3547 | 0.2327 | 0.3920 | 5 |
|   Isolation Forest score: decision_function + predict (s) | 0.2689 | 0.1951 | 0.2888 | 5 |
|   rest: set-aside filters, rules, alert building, merge (s) | 1.5745 | 1.1468 | 1.7895 | 5 |
| Time per analysed event (microseconds) | 13.94 | 9.57 | 17.20 | 5 |
| Time per window (milliseconds) | 0.213 | 0.146 | 0.262 | 5 |
| Peak RSS of the subprocess (MiB) | 1776.1 | 1775.8 | 1777.6 | 5 |

Events analysed 299,940; windows 19,668; alerts 902 (the same in every run). LSTM: not requested. Hunt note: "902 alerts from 19668 windows (Isolation Forest, evidence-confirmed). 60 calls by AWS service-linked roles (AWS's own automation) were set aside."

#### use_lstm=True

| Measure | Median | Min | Max | Runs |
|---|---|---|---|---|
| `run_hunt_on_events` total (s) | 29.282 | 24.744 | 31.119 | 5 |
|   build_windows (s) | 1.9749 | 1.7376 | 2.0572 | 5 |
|   Isolation Forest fit (s) | 0.3436 | 0.3238 | 0.3650 | 5 |
|   Isolation Forest score: decision_function + predict (s) | 0.2664 | 0.2430 | 0.2800 | 5 |
|   LSTM total, `lstm_detector.score_windows` (s) | 25.0671 | 20.7629 | 27.0900 | 5 |
|   rest: set-aside filters, rules, alert building, merge (s) | 1.6167 | 1.4922 | 1.6769 | 5 |
|     LSTM fit, `LSTMPredictor.fit` (s) | 24.8330 | 20.5557 | 26.8710 | 5 |
|     LSTM score, `LSTMPredictor.errors` (s) | 0.0675 | 0.0564 | 0.0700 | 5 |
| Time per analysed event (microseconds) | 97.63 | 82.50 | 103.75 | 5 |
| Time per window (milliseconds) | 1.489 | 1.258 | 1.582 | 5 |
| Peak RSS of the subprocess (MiB) | 1777.1 | 1776.5 | 1779.5 | 5 |

Events analysed 299,940; windows 19,668; alerts 918 (the same in every run). LSTM: scored. Hunt note: "918 alerts from 19668 windows (Isolation Forest + LSTM, evidence-confirmed). LSTM scored. 60 calls by AWS service-linked roles (AWS's own automation) were set aside."

Component times come from wrappers placed around `anomaly_hunt.build_windows`, `IsolationForest.fit` / `decision_function` / `predict` (a subclass swapped in for the module's name), `lstm_detector.score_windows`, and `LSTMPredictor.fit` / `errors`, from outside the source. "rest" is the total minus the measured parts. Peak RSS includes the ingested events held in memory.

### B4. Sanity check against the final export

- use_lstm=False: 902 alerts from 19,668 windows; final export: 918 alerts from 19,668 windows (that run used use_lstm=True). Difference in alerts: -16; in windows: +0.
- use_lstm=True: 918 alerts from 19,668 windows; final export: 918 alerts from 19,668 windows (that run used use_lstm=True). Difference in alerts: +0; in windows: +0.
- Nothing was adjusted to make these agree.

### B5. Live-sized event sets (use_lstm=True)

Event dicts were rebuilt from the exported all-events CSVs (one row per fetched event, written from the hunt's spool): time from `time_utc`, actor, ip, region, `event_name` -> name, `event_source` -> service, `error_code` -> error, `root` == 1, `user_agent` -> agent, `raw_json` parsed back to a dict -> raw, and for AWS `service_role` = `log_sources.is_service_linked_role(raw['userIdentity'])` (the same function the live fetch uses); the export's spreadsheet-formula apostrophe was removed first. The hunt was then called as `pipeline.hunt_cloud` calls it: `run_hunt_on_events(events, use_lstm=True, own_actors=own, set_aside_own=True)`, default time zone. For AWS the live run passed the scanner's own ARN and user name as `own_actors` (read from AWS at run time); here they were taken from the actors of exported events that carry the GUARDIAN user-agent tag (no AWS call). Exported events were written after secret scrubbing, so `raw` may differ from the live dicts in redacted strings only.

#### AWS

| Measure | Median | Min | Max | Runs |
|---|---|---|---|---|
| `run_hunt_on_events` total (s) | 0.372 | 0.356 | 0.455 | 5 |
|   build_windows (s) | 0.0095 | 0.0061 | 0.0104 | 5 |
|   Isolation Forest fit (s) | 0.1240 | 0.1145 | 0.1361 | 5 |
|   Isolation Forest score: decision_function + predict (s) | 0.0150 | 0.0143 | 0.0165 | 5 |
|   LSTM total, `lstm_detector.score_windows` (s) | 0.0879 | 0.0838 | 0.1526 | 5 |
|   rest: set-aside filters, rules, alert building, merge (s) | 0.1369 | 0.1352 | 0.1408 | 5 |
|     LSTM fit, `LSTMPredictor.fit` (s) | 0.0865 | 0.0824 | 0.1511 | 5 |
|     LSTM score, `LSTMPredictor.errors` (s) | 0.0003 | 0.0003 | 0.0004 | 5 |
| Time per analysed event (microseconds) | 167.51 | 160.34 | 205.14 | 5 |
| Time per window (milliseconds) | 4.589 | 4.393 | 5.620 | 5 |
| Peak RSS of the subprocess (MiB) | 379.9 | 379.7 | 380.2 | 5 |

Events analysed 2,219; windows 81; alerts 20 (the same in every run). LSTM: scored. Hunt note: "20 alerts from 81 windows (Isolation Forest + LSTM, evidence-confirmed). LSTM scored. 9574 read-only calls made by GUARDIAN's own scanner were set aside. 13052 read-only calls made by ScoutSuite were set aside. 290 calls by AWS service-linked roles (AWS's own automation) were set aside. 2012 calls b"

Final export (AWS): 2,219 analysed events, 81 windows, 20 alerts. Here: 2,219 events (+0), 81 windows (+0), 20 alerts (+0). Exported events read: 25,135; CSV load and rebuild took 0.702 s (median, not part of the hunt time).

#### GCP

| Measure | Median | Min | Max | Runs |
|---|---|---|---|---|
| `run_hunt_on_events` total (s) | 0.187 | 0.183 | 0.201 | 5 |
|   build_windows (s) | 0.0073 | 0.0072 | 0.0075 | 5 |
|   Isolation Forest fit (s) | 0.0902 | 0.0871 | 0.0908 | 5 |
|   Isolation Forest score: decision_function + predict (s) | 0.0113 | 0.0110 | 0.0120 | 5 |
|   LSTM total, `lstm_detector.score_windows` (s) | 0.0650 | 0.0626 | 0.0757 | 5 |
|   rest: set-aside filters, rules, alert building, merge (s) | 0.0152 | 0.0151 | 0.0160 | 5 |
|     LSTM fit, `LSTMPredictor.fit` (s) | 0.0639 | 0.0617 | 0.0745 | 5 |
|     LSTM score, `LSTMPredictor.errors` (s) | 0.0002 | 0.0002 | 0.0002 | 5 |
| Time per analysed event (microseconds) | 57.71 | 56.42 | 61.93 | 5 |
| Time per window (milliseconds) | 1.420 | 1.388 | 1.523 | 5 |
| Peak RSS of the subprocess (MiB) | 266.5 | 266.4 | 266.8 | 5 |

Events analysed 3,247; windows 132; alerts 19 (the same in every run). LSTM: scored. Hunt note: "19 alerts from 132 windows (Isolation Forest + LSTM, evidence-confirmed). LSTM scored. 257 read-only calls made by GUARDIAN's own scanner were set aside. 350 read-only calls made by ScoutSuite were set aside, including 84 unlabelled gRPC calls made during its runs. 2275 calls by the lab activity scr"

Final export (GCP): 3,247 analysed events, 132 windows, 19 alerts. Here: 3,247 events (+0), 132 windows (+0), 19 alerts (+0). Exported events read: 3,854; CSV load and rebuild took 0.160 s (median, not part of the hunt time).

#### Azure

| Measure | Median | Min | Max | Runs |
|---|---|---|---|---|
| `run_hunt_on_events` total (s) | 0.098 | 0.092 | 0.106 | 5 |
|   build_windows (s) | 0.0008 | 0.0008 | 0.0008 | 5 |
|   Isolation Forest fit (s) | 0.0854 | 0.0804 | 0.0927 | 5 |
|   Isolation Forest score: decision_function + predict (s) | 0.0101 | 0.0097 | 0.0107 | 5 |
|   LSTM total, `lstm_detector.score_windows` (s) | 0.0000 | 0.0000 | 0.0000 | 5 |
|   rest: set-aside filters, rules, alert building, merge (s) | 0.0012 | 0.0011 | 0.0015 | 5 |
| Time per analysed event (microseconds) | 863.72 | 814.16 | 934.51 | 5 |
| Time per window (milliseconds) | 6.100 | 5.750 | 6.600 | 5 |
| Peak RSS of the subprocess (MiB) | 232.1 | 231.9 | 232.3 | 5 |

Events analysed 113; windows 16; alerts 2 (the same in every run). LSTM: skipped. Hunt note: "2 alerts from 16 windows (Isolation Forest, evidence-confirmed). LSTM skipped: needs at least 30 windows, found 16."

Final export (Azure): 113 analysed events, 16 windows, 2 alerts. Here: 113 events (+0), 16 windows (+0), 2 alerts (+0). Exported events read: 113; CSV load and rebuild took 0.096 s (median, not part of the hunt time).

Azure: the LSTM was skipped (note: "skipped: needs at least 30 windows, found 16.").

## C. Cloud API scans (from saved logs only; not re-timed)

Source: `logs/cycle_20261105_014916.log` (the final cycle that produced `final_reports/`). Step markers have one-second resolution and include everything the step does (API calls, evaluation, saving), not only network time.

| Step | Start (UTC) | End (UTC) | Duration (s) |
|---|---|---|---|
| scan | 2026-11-04T21:50:38Z | 2026-11-04T21:52:14Z | 96.7 |
| scoutsuite-aws | 2026-11-04T21:52:14Z | 2026-11-04T21:53:41Z | 86.1 |
| scoutsuite-gcp | 2026-11-04T21:53:41Z | 2026-11-04T21:54:10Z | 29.1 |
| scoutsuite-azure | 2026-11-04T21:54:10Z | 2026-11-04T21:54:30Z | 20.4 |
| hunt | 2026-11-04T22:12:04Z | 2026-11-04T22:13:43Z | 99.2 |
| intel | 2026-11-04T22:14:42Z | 2026-11-04T22:15:32Z | 50.0 |
| flaws | 2026-11-04T22:15:33Z | 2026-11-04T22:17:04Z | 91.1 |

Per cloud, the scan step ran AWS, GCP, Azure in that order. The `scanned_at` times saved in the database (scan_runs, read-only: AWS 2026-11-04 21:51:32, GCP 2026-11-04 21:51:45, Azure 2026-11-04 21:52:14 UTC) against the step start (2026-11-04T21:50:38Z) give approximately: AWS 54 s, GCP 13 s, Azure 29 s (one-second resolution; each includes fetching, evaluating and saving that cloud's scan).

The same log's own timer for the flaws step: `[timing] flaws: ingest and hunt: wall 53.2s, cpu 63.4s, wall clock 53.2s, gc 297 runs (2 full) 3.5s, rss 233->1360 MB, tracked objects 196,394, pid 36425` (ingest + hunt with LSTM in one call).

## Not measured, and why

- Cloud API scan latency was not re-timed (task rule C). Only the saved log figures above are reported.
- GPU latency: no GPU is available (torch reports CUDA unavailable); all figures are CPU only.
- The commit hash of the weights actually loaded: `loaded_commit()` returned None with transformers 5.20.2 in offline mode (the config carries no `_commit_hash`). The revision requested was the pinned commit, and the only revision in the local cache is 3a47918dd874e5c769efd152b51c5756a953fb67, so the pinned weights were used.
- Memory of individual steps inside one process (for example the Isolation Forest alone) was not isolated: peak RSS is per subprocess and includes the interpreter, libraries and loaded data.

## Discrepancies with the task description

- The task named `exports/final_reports/...`; that folder does not exist. The files are in `final_reports/...` and those were used.
- The task said 270 advisories; the database and the final advisory export hold 269.

- The task said the flaws export holds 299,940 events; it holds 300,000 rows. 299,940 is the number the hunt analyses after setting aside AWS service-linked-role calls.

## Files

- `bench.py`: the measurement script (parent + per-measurement subprocesses).
- `make_report.py`: builds this report from raw.json and the final-run log.
- `raw.json`: every individual timing, every run including warm-ups, memory per subprocess, machine data.

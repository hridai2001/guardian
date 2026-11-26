# Research exports and historical log ingestion

Everything below is saved under the `exports/` folder next to `app.py` (created on first use, not committed to git).
Each file name ends in a UTC timestamp, so earlier exports are never overwritten.

## What each Export button writes

| Tab | Button | File(s) |
|---|---|---|
| Scan Results | Export for research | `scan_findings_<time>.csv` (one row per resource, every control), `scan_controls_cis_<time>.csv` (one row per CIS-mapped control) and `scan_cis_sections_<time>.csv` (one row per CIS section) |
| Threat Intelligence | Export advisories | `threat_intel_advisories_<time>.csv` |
| Threat Intelligence | Export expert feedback | `expert_feedback_<time>.csv` |
| Scan Results | Compare and export (Compare with ScoutSuite) | `tool_comparison_scoutsuite_<time>.csv` |
| Threat Intelligence | Export probe check | `probe_check_ranks_<time>.csv` and `probe_check_summary_<time>.csv` |
| Threat Intelligence | Export every saved evaluation run | `evaluation_runs_<time>.csv` |
| Threat Hunting | Export Threat Map | `threat_map_<dataset>_<time>.csv` |
| Threat Hunting | Export alerts and all ingested events | `threat_hunting_alerts_<dataset>_<time>.csv` and `.json`, and `all_ingested_events_<dataset>_<time>.csv` |

Every file has a `data_source` column (`live`, `files`, `sim`, `demo`, or `live feed`). Filter on it before you
analyse, so simulated or demo rows never reach a result you report.

## Columns

**scan_findings**: provider, control_id, resource, severity, status (`pass`, `fail`, `unknown` = the check could not run, or `na` = nothing of that kind exists, such as no buckets), check (what passing means, e.g. "Root account has MFA enabled"), description (the problem a failure means), domain, evidence (why this resource passed or failed: the value GUARDIAN read), data_source, account_label, scanned_at. Every control is included, CIS or not. From version 14 there is one row per real resource (every security group, VPC, key, bucket); earlier versions folded passing regions into one "16 of 17 regions compliant" row.

CIS columns (both files): `cis_version` is the benchmark version the `cis_section` number belongs to (AWS v5.0.0, GCP v4.0, Azure v2.0.0 by default; a control that only exists in an older version is cited against that version); `cis_other_versions` lists the same control's number in other versions (for example `v3.0.0 1.7; v1.4.0 1.7`). Section numbers change between versions, so always cite the version with the number.

**scan_controls_cis**: one row per control that has a CIS section (`cis_confidence` verified or approximate), the unit every score in the dashboard uses. Controls outside CIS (GuardDuty, S3 versioning, unused security groups, empty IAM groups, ...) are left out so the file lines up with CIS-based tools such as ScoutSuite; they remain in scan_findings. AWS Security Hub stays in, because it is CIS AWS 4.16. status is `fail` if any resource failed, `unknown` if none failed but some could not be checked, `pass` if every resource passed, and `na` when no resource of that kind exists (`not_applicable_reason` says so); `na` controls are never scored. resources_checked, resources_failed, resources_unknown and failed_resources (the list) show how many real resources stand behind it.

**scan_cis_sections**: one row per CIS section, the unit to compare with CIS-based tools such as ScoutSuite. Several GUARDIAN controls can sit under one section (in CIS AWS v5.0.0: 1.14 users and inline policies, 1.15 AdministratorAccess on users and any attached `*:*` policy, 2.1.4 bucket-level and account-level Block Public Access, 5.1.1 default and per-volume EBS encryption), so counting controls would count those sections twice. `guardian_controls` lists the controls behind each section; a section fails if any of them fails. A control covering two sections (NET-01: 5.3 and 5.4; LOG-06: 3.8 and 3.9) counts toward both. Rows with `in_reference_version = no` come last: controls that exist only in a retired benchmark version (password expiry, v1.2.0 1.11; CloudWatch integration, v1.4.0 3.4). Compare tools on this file.

**threat_intel_advisories**: one row per advisory the engine scored, in rank order.
- `priority` is the score shown on the dashboard and the ranking key: 0.5 x `text_score` + 0.5 x `applicability`.
- `text_similarity` is the similarity the ranking uses: the TF-IDF cosine, or for SecureBERT the cosine after centring (the mean advisory vector is subtracted from every advisory and from the stack profile, from version 15). `text_similarity_raw` is SecureBERT's uncentred cosine (the same as text_similarity for TF-IDF); raw SecureBERT cosines bunch together (0.81 to 0.96 in the version 14 run), which is why the centred value is used. `text_score` rescales text_similarity to 0-1 within the run (TF-IDF: divided by the best match; SecureBERT: min-max across every stored advisory; version 13 and earlier scored only a 60-advisory shortlist).
- `applicability` (1.0, 0.8, 0.6, 0.4, 0.35, 0.2 or 0.15), `applicability_reason` and `subject` say whether the advisory is about something the scanned stack contains; the scale is in `modules/threat_intel.py`.
- `matched_finding` (SecureBERT, from version 16) is the failing control the advisory matched best: each advisory is compared with every failing control separately, using a summary of the advisory (title plus first sentence) so every advisory is compared at about the same length, and the similarity is normalised within its own feed. `advisory_length` is the length of the full advisory text in characters, so the length check on the dashboard can be reproduced (version 15's SecureBERT score correlated 0.90 with length within NVD).
- `mitre_origin` is `feed` (OTX gave it) or `inferred` (keyword rules over the text; `-` when no rule matched).
- `engine` records which scorer produced the row. Never mix engines in one analysis.
- `other_engine`, `other_engine_rank`, `other_engine_priority`, `other_engine_text_score`, `other_engine_matched_finding` (version 17): the same advisory as ranked by the second engine. When the page shows TF-IDF and SecureBERT is installed, the export also scores with SecureBERT; when the page shows SecureBERT, TF-IDF is added. Blank when no second engine could run. Each export also saves a length check for both engines as an evaluation run.
- `high_priority` (version 17): `yes` when priority is at least 0.6 AND applicability is at least 0.6, i.e. the advisory concerns something the stack contains or a cloud it uses. In version 16 every high-priority advisory concerned a product the lab did not run, because the text score is rescaled so the best match is always 1.0.
- `cvss` / `cvss_version`: from NVD. NVD advisories carry it when fetched. For CISA KEV advisories use **Look up missing CVSS scores from NVD** (about 6.5 s per CVE without an NVD key, 0.7 s with one; put a free key in `.streamlit/secrets.toml` under `[nvd]`). OTX pulses have no CVSS and stay blank, as do CVEs NVD has not scored yet. The version is recorded because v3.1, v4.0 and v2.0 scores are not directly comparable.
- `expert_verdict`: the current Agree/Disagree, blank if unrated.

**expert_feedback**: advisory_id, title, verdict, relevance, relevance_origin, rank, engine, rated_at. From version 13, `relevance` holds the priority shown when the rating was made.
- `relevance_origin = recorded_at_rating`: the score the reviewer actually saw. Ratings made from this version on are recorded this way.
- `recomputed_at_export`: the rating predates score recording, so the score is today's score for that advisory under the engine selected at export time. Treat it as approximate.
- `unavailable`: the advisory is no longer in the feed or no scan is loaded.

**threat_hunting_alerts**: one row per alert. `anomaly_score` is the Isolation Forest decision value (lower is more anomalous). When the run note says only rules ran (too few windows), no model was fitted and the score is 0.0 and meaningless. `triggered_by` lists rule / isolation forest / lstm. `raw_event_json` holds the window features, the evidence, the top event names and up to three sanitised raw log records (`responseElements` and `additionalEventData` removed). `reviewer_label` and `reviewer_notes` are blank for you to fill in.

**all_ingested_events**: every event ingested for that data set, with `flagged = 1` when the event falls inside a five-minute window that produced an alert, plus that alert's severity, technique and title. `raw_json` is the complete original record, except that from version 18 access key IDs and other secret patterns are replaced by a short stable hash (`KEYID-...`): for AWS the CloudTrail record, for GCP (from version 14) the whole Cloud Logging entry with insertId, timestamp, logName, resource and protoPayload. `user_agent` is the caller's user agent and `guardian_call = 1` marks requests GUARDIAN itself made (they carry the tag `GUARDIAN/14`, `GUARDIAN/15`, `GUARDIAN/16`, `GUARDIAN/17` or `GUARDIAN/19`). `lab_activity_call = 1` (version 17) marks calls made by `tools/generate_lab_activity.py`, which tags its user agent `guardian-lab-activity/19`; the hunt analyses them like any other activity. `time_utc` is in UTC for both clouds (version 14 wrote AWS times in the computer's own time zone). Events the hunt set aside (GUARDIAN's and ScoutSuite's read-only calls, AWS service-linked roles) are still listed here.

## Running a folder of saved CloudTrail logs

1. Threat Hunting > **Historical CloudTrail files**. Enter the folder (default `~/flaws_dataset`). Sub-folders are searched. Files can be `.json`, `.json.gz`, or whole `.tar` / `.tar.gz` / `.tgz` archives, which are read in place without being unpacked.
2. Set **Max events** to what your memory allows. Measured on synthetic logs: 300,000 events peaked at about 0.8 GB with the Isolation Forest and about 1.4 GB with the LSTM too (about 12 s to read, 8 s for the forest, under 2 minutes for the LSTM); memory grows roughly in proportion. Files are read in name order and the run stops at the limit; the result note says so when it happens.
3. Set **Timezone** (used only for the office-hours feature). For a public dataset UTC is the neutral choice.
4. **Ingest folder and hunt**. The same Isolation Forest, optional LSTM and rules used for live logs run on the events. Above 100,000 activity sequences the LSTM is trained on a seeded random sample of 100,000 and then scores every window; the run note states this.

Events from AWS-internal services (`userIdentity.type = AWSService`) are set aside, duplicate `eventID`s are dropped, and unreadable files are counted and reported, never silently skipped. The summary table shows files read, events kept, distinct actors, the time span and the identity types present.

## What the numbers can and cannot support

A public log set has no attack labels. Running it gives alert volume, alerts per MITRE technique, which actors and windows were flagged, and run time. It does **not** give recall, false-negative rate or precision by itself. For precision, review a sample of alerts by hand and fill in `reviewer_label`. For recall you need ground truth, either from the dataset's documentation or from events you label yourself in `all_ingested_events`. State this limit when you report results. The Simulation lab's numbers are a regression check on attacks written alongside the rules, not accuracy on real attackers.

## Threat Map export

One row per actor and technique, for the alerts currently selected in the map (data set and the Live / Historical files / Simulated filter): `actor`, `technique`, `technique_name`, `tactic`, `alerts`, `windows` (five-minute windows merged into those alerts), `critical`, `high`, `medium`, `low`, `worst_severity`, `actor_total`, `technique_total`, `first_window_utc`, `last_window_utc`, `datasets`, `data_sources`. The on-screen map and this file come from the same grouping, so the numbers always agree. The summing of `alerts` across all rows equals the number of alerts in view.

## Reproducibility: pin the SecureBERT revision

`modules/threat_intel_securebert.py` loads the model from Hugging Face. While `MODEL_REVISION` is `"main"`, the weights can change upstream. To lock them:

1. Run SecureBERT once so the model downloads (select it on the Threat Intelligence tab).
2. Read the commit hash: `cat ~/.cache/huggingface/hub/models--ehsanaghaei--SecureBERT/refs/main`
3. Either set `MODEL_REVISION = "<that 40-character hash>"` in the file, or run GUARDIAN with `export GUARDIAN_SECUREBERT_REVISION=<hash>`.

Until then the tab shows a warning naming the commit that was loaded, and the `engine` column in advisory and feedback exports reads `securebert@main(unpinned,loaded=<hash>)`. After pinning it reads `securebert@<hash>`. Exports made before you pin still identify their weights when they were produced by this version, but ratings recorded earlier have an empty or `tfidf` engine and cannot be attributed.

## Probe check

The probe check measures the advisory ranking without expert ratings. For every failing control that has one
(`modules/probes.py`), GUARDIAN writes a probe advisory in two versions:

- **lexical**: written with the control's own words ("S3 bucket", "console password"). Word matching alone can rank it.
- **paraphrased**: the same weakness described with NO content word of the control's check text, failing description
  or cloud prefix (no shared five-letter word stem; `probes.vocabulary_problems()` checks this and a test enforces it).
  This is the fair test of an engine that claims to match meaning, such as SecureBERT.

Ten decoys about consumer gadgets and unrelated software share no word stem with any control or with the profile
vocabulary (version 16's WordPress decoy shared "SQL" with the Cloud SQL monitoring control). Probes and decoys are
scored together with the stored advisories by three engines: `tfidf` (as ranked on the page), `tfidf-matched` (TF-IDF
through SecureBERT's pipeline: short advisory summaries, compared with each failing control separately, normalised
within each feed) and SecureBERT when installed. Comparing `tfidf-matched` with SecureBERT shows the effect of the model;
comparing `tfidf` with `tfidf-matched` shows the effect of the pipeline. Each probe's rank is 1 + the number of REAL
advisories scoring above it, so probes never push each other down and every rank is out of (real advisories + 1).
Probes are never stored as advisories; every run is saved as an evaluation run.

**probe_check_ranks**: engine, probe_set (`lexical`, `paraphrased` or `decoy`), probe, kind, control_id, title,
text_rank (by the engine's final text score), raw_text_rank (by its raw similarity before per-feed normalisation; the
same order for plain TF-IDF), priority_rank (after applicability is added), out_of, matched_finding (the failing
control the probe matched, for the per-control engines).

**probe_check_summary**: one row per engine and probe set: relevant_probes, decoys, out_of, text_mrr, text_recall_at_10,
median_relevant_text_rank, raw_text_mrr, raw_text_recall_at_10, priority_recall_at_10, best_decoy_text_rank,
median_decoy_text_rank, best_decoy_raw_text_rank and relevant_above_all_decoys (share of relevant probes ranked above the
best-placed decoy; 1.0 means every one). A good engine has high MRR and recall, a high (poor) best decoy rank, and
relevant_above_all_decoys near 1.0, on the PARAPHRASED set as well as the lexical one.

**evaluation_runs**: every saved probe check, length check and ScoutSuite comparison, one row per run, probe set and
metric (run_id, kind, engine, ran_at, probe_set, metric, value), so results from different days and engines can be put
side by side. The same runs are kept in the `eval_runs` table of `guardian.db` (schema 6), so the database carries them.

The probes were written by GUARDIAN's author, so the check shows whether an engine separates topics at all; it does
not prove the engine ranks real advisories well. With about 13 to 17 relevant probes per set, differences of a few
hundredths in MRR are within noise; the decoy ranks and the paraphrased-versus-lexical gap are the robust signals.
Report it as a sanity check alongside expert ratings when those exist.

## ScoutSuite comparison

**tool_comparison_scoutsuite** (Scan Results, Compare with ScoutSuite): one row per topic, for each cloud that has both a
GUARDIAN scan and a ScoutSuite report under the chosen folder (the newest report per cloud). GUARDIAN controls are paired
with the ScoutSuite rules that check the same thing through the fixed table `SCOUTSUITE_MAP` in
`modules/tool_compare.py`; `match` says whether the pair asks the same question (`equivalent`) or overlapping ones
(`partial`, with the difference in `note`). Columns: provider, topic, guardian_controls, guardian_cis (reference
benchmark version and section), guardian_status, guardian_checked, guardian_failed, scoutsuite_rules, scoutsuite_cis
(ScoutSuite's own CIS references, from older benchmark versions), scoutsuite_checked, scoutsuite_flagged (flagged
items reduced to the resource they belong to, so several attributes of one bucket count once), agreement, match, note,
guardian_scanned_at, scoutsuite_run_time, scoutsuite_report.

`agreement` is decided on whether each tool flagged anything, not on equal counts, because the units often differ
(ScoutSuite counts subnets where GUARDIAN counts VPCs, and a log metric and its alert separately): `both flag`,
`both clean`, `GUARDIAN only flags`, `ScoutSuite only flags`, `nothing to check` (nothing of that kind exists),
`GUARDIAN unknown`, `not checked by ScoutSuite` (GUARDIAN-only controls such as GuardDuty) and `not checked by
GUARDIAN` (ScoutSuite rules with no GUARDIAN pair that checked at least one item; `note` names an overlapping GUARDIAN
control where there is one). Use this file for the GUARDIAN-versus-ScoutSuite hypothesis; `scan_cis_sections` remains
the per-section view.

## Added in version 18

**threat_hunting_alerts**: `rule_hits` lists every rule that hit in the alert's windows, with technique, severity and count; `write_calls` lists every write call with its time, target and any error. `triggered_by` can now say `evidence rule`: a volume burst (at least 100 calls and 10x the actor's normal), a failed-call burst (at least 10 failed calls, at least half of the window), or a new identity whose first activity is a burst (at least 30 calls). These alert without a model flag.

**threat_intel_advisories**: `text_status` is `scored` or `too little text`; the latter has a blank `text_score`.

**probe_check_summary**: `own_control_accuracy`, `chance_level`, `auc_relevant_vs_decoy`, `median_decoy_text_rank` and 95% bootstrap intervals (`auc_ci_*`, `own_control_ci_*`), seed fixed. **probe_check_csls_gain**: the SecureBERT variant against SecureBERT, a paired bootstrap of the AUC difference; `clear_gain` is true only when the interval lies wholly above zero. Precision@K is not reported.

**tool_comparison_scoutsuite**: `not checked by GUARDIAN` is split into `ScoutSuite flagged` and `ScoutSuite found nothing`. Azure is covered.

**maturity_scorecard_<cloud>**: one `overall` row and one row per domain; every number is per control.

**misconfiguration_detection_rate**: one row per weakness planted by the seeding scripts: `detected`, `missed`, `unknown`, `unconfirmed` (a seeding step that is allowed to fail did not show up, so it may never have been planted) or `not present`. Author-written ground truth; only present items count; detection only, no false-positive rate.

**flaws_detection_summary / flaws_detection_episodes**: detection rate and MTTD per level, on author-derived labels (`modules/flaws_labels.py`). An episode is a run of events from one labelled identity and IP with no gap over an hour. MTTD is log time from the episode's first event to the end of the first alerted window, with models fitted on the whole data set, so it is retrospective and has a floor set by the 5-minute window.

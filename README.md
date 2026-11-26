# GUARDIAN

**Multi-cloud security posture, threat-intelligence prioritisation and behavioural threat hunting in one dashboard.**

GUARDIAN connects read-only to AWS, Google Cloud and Microsoft Azure accounts, checks them against security
best practice, ranks current public threat advisories by how relevant they are to what was actually found,
and hunts through the accounts' audit logs for unusual behaviour. It was built as the research
prototype for a Master of Applied Cybersecurity thesis (MACS 999, University of Wollongong in Dubai).

| Pillar | What it does | Data source |
|---|---|---|
| 1. Misconfiguration detection | About 40 check types across IAM/Entra ID, storage, logging, network and compute, scanning every AWS region; failed, passed and *not evaluated* checks are kept distinct. An inventory shows what exists and which native security services are on. Every check cites the matching CIS Foundations Benchmark section, graded "verified", "approximate" or "not mapped" (`modules/cis_mapping.py`) | AWS, GCP and Azure APIs (read-only); Entra ID checks via Microsoft Graph |
| 2. Threat-intelligence prioritisation | Ranks advisories against the detected stack; a probe check measures the ranking objectively (own-control match, relevant-versus-decoy AUC, median decoy rank, bootstrap intervals) | CISA KEV, NVD, AlienVault OTX; AbuseIPDB for IP reputation |
| 3. Behavioural threat hunting | Isolation Forest, an LSTM sequence model and high-confidence rules, confirmed by interpretable evidence and mapped to MITRE ATT&CK, with a threat map and a labelled simulation lab that measures detection | AWS CloudTrail, GCP Cloud Audit Logs, Azure Activity Log |

## Quick start (Linux or macOS)

You need Python 3.11 or newer and about 2 GB of free disk space.

1. Unzip the project and open a terminal in the unzipped `guardian` folder.
   (Linux: press `Ctrl+Alt+T`, then type `cd` followed by a space, drag the folder into the terminal, press Enter.)
2. Install:

   ```bash
   ./install.sh
   ```

   Add `--gcp` for Google Cloud support, `--azure` for Microsoft Azure support. Add `--securebert` for the
   optional SecureBERT engine (see *Optional components*). Example: `./install.sh --gcp --azure`.
3. Start:

   ```bash
   ./run.sh
   ```

   Open <http://localhost:8501> in a browser if it does not open by itself. Stop with `Ctrl+C`.

If `./install.sh` is reported as "permission denied", run `chmod +x install.sh run.sh` once.

**Windows** (not tested by the author; the commands are the standard equivalents):

```bat
py -3 -m venv venv
venv\Scripts\python -m pip install -r requirements.txt
venv\Scripts\streamlit run app.py
```

## Demo data inside the app

For a presentation without cloud access, **Connect** has "Load demo data instead", **Threat Intelligence** has "Load demo
advisories" and **Threat Hunting** has "Load quick demo alerts". Everything they load is labelled DEMO, is excluded from
research results by the `data_source` column, and is replaced by the real thing the moment a live scan or feed refresh runs.
Version 13 no longer ships the separate stand-alone demo page (`demo/`); the demo lives only inside the running app.

## Connecting real accounts

GUARDIAN only ever reads. Step-by-step guides, written for readers with no cloud experience:

- [AWS setup](docs/CLOUD_SETUP_AWS.md)
- [Google Cloud setup](docs/CLOUD_SETUP_GCP.md)
- [Microsoft Azure setup](docs/CLOUD_SETUP_AZURE.md)
- [Free threat-feed API keys (AlienVault OTX, AbuseIPDB)](docs/THREAT_FEED_KEYS.md)
- [Lab resources, simulation and how to read the results](docs/LAB_AND_SIMULATION.md)

Credentials can be typed into the Connect tab (kept in memory for that session only), placed in
`.streamlit/secrets.toml` (permissions 600, excluded from version control), or provided as environment
variables. Google Cloud uses Application Default Credentials with an explicit scope, so it also works when they impersonate a read-only service account, and no key file is ever created. Azure uses a
service principal (tenant ID, client ID, client secret, subscription ID); its four Entra ID identity checks
also need Microsoft Graph application permissions, see the setup guide.
**Disconnect** hides saved credentials for the session; **Disconnect all and wipe saved credentials**
blanks `secrets.toml` on disk.

## Using the dashboard

- **Overview**: controls by domain and by cloud, the ATT&CK threat map, the most urgent failed controls, the most relevant advisories (the same ranking as the Threat Intelligence tab) and each cloud's security services, laid out in equal-height rows.
- **Connect**: add credentials, *Test*, *Scan*. Each cloud shows when it was last scanned.
- **Inventory**: counts and tables of what exists in each account (users, buckets, instances, trails, service accounts, enabled APIs; for Azure: storage accounts, NSGs, VMs, Key Vaults), a **Hardware** table (size, vCPUs, memory, attached disk and location for every EC2 instance, Compute Engine VM and Azure VM), the status and cost of the cloud's own security services, and a Native findings table of what those services (GuardDuty, Security Hub, Access Analyzer, Microsoft Defender for Cloud) have actually found.
- **Scan Results**: one line per control, named by what passing means (a failed control also shows the problem), with severity and status (*pass*, *fail*, or *unknown* when a check could not run, with the reason and a plain-English fix) and the matching CIS Foundations Benchmark citation. Export to CSV (a download, or a saved research file) for comparison with other tools. **Compare with ScoutSuite** reads ScoutSuite's own results file and writes a side-by-side comparison (one row per topic, with both tools' counts and whether they agree), using a fixed, citable table of which ScoutSuite rule matches which GUARDIAN control.
- **Threat Intelligence**: refresh the live feeds and rank by priority. Priority is 0.5 x text similarity (TF-IDF or SecureBERT) + 0.5 x applicability (is the advisory about something the scanned stack contains?); both parts and the reason are shown for every advisory, and an ATT&CK technique is inferred from the text when the feed gives none. An advisory that says almost nothing beyond its title is marked "too little text": it has no text score, is left out of the length check and cannot be high priority. Exports list every scored advisory with both components. SecureBERT compares each advisory with each failing control (and shows which one matched), at equal length, normalised within each feed; a length check shows whether the text score still follows advisory length. The **Probe check** measures the ranking without expert ratings: probes written about your failing controls (once in the controls' own words, once paraphrased with none of them, the fair test of a meaning-based engine), and ten decoys about nothing in your stack, are ranked against the real feed by TF-IDF, by TF-IDF run through SecureBERT's pipeline, by SecureBERT, and by a SecureBERT variant (each side centred on its own mean, plus a CSLS hub correction), so model and pipeline effects can be separated. It reports own-control match accuracy beside chance, relevant-versus-decoy AUC, median decoy rank and 95% bootstrap intervals; the default ranking changes only if the variant's AUC gain has an interval wholly above zero. Every probe check and length check is saved in the database. An advisory is marked high priority only when it concerns a service your scanned inventory contains (applicability at least 0.8); from version 19, merely naming a cloud you use (0.6) is not enough. The advisory export carries a second engine's ranking alongside the one shown. A feed that fails on refresh (for example OTX without its key) keeps its earlier advisories and is flagged.
- **Threat Hunting**: read recent CloudTrail events (from every enabled region), Cloud Audit Log events or the Azure Activity Log, score behaviour, view the MITRE ATT&CK threat map and alert timeline, inspect the raw event behind each alert, and check source IPs against AbuseIPDB. Every call GUARDIAN makes to AWS or Google Cloud carries the tag `GUARDIAN/19` in its user agent (Google Cloud is called over plain REST so the tag reaches the audit log), so the hunt can set GUARDIAN's own read-only scan calls aside on both clouds without hiding anyone else's activity. ScoutSuite's read calls are set aside the same way, by its own user agent, and calls by AWS service-linked roles (AWS's own automation, such as IAM Access Analyzer) always are; each group is counted in the run note. The **Historical CloudTrail files** panel runs a folder of saved CloudTrail logs (`.json`, `.json.gz`, or `.tar`/`.tar.gz` archives) through the same models. CloudTrail is read in two passes per region: every write event first, then read-only events up to a limit, so a scanner's read calls can never push account changes out of the look-back; where a region reaches the read-only limit (adjustable up to 20,000), the run note says how far back its history goes. Untagged calls made with the scanner's keys after GUARDIAN's first tagged call are analysed, not set aside, and calls by `tools/generate_lab_activity.py` carry their own tag and are counted in the note. The **Simulation lab** generates labelled activity with known attacks and reports detection results. Alerts can be shown as a **Threat Map** (techniques and actors ranked, plus an actor-by-technique grid; it opens by default above 20 alerts) or as a list. Every data set can be exported, including all ingested events and the map's grouped counts.
- **Maturity Scorecard**: domain scores from evaluated controls as bars (with the number of controls behind each) and as a radar (spider) chart, control and alert counts, and a CSV export per cloud.

Every count and score is per **control**: a setting that is off in all 17 AWS regions is one failed control affecting
17 resources, not 17 failures. A control fails if any resource fails it, and is "unknown" (excluded from scores) if
nothing failed but something could not be checked. The research export writes both the per-resource rows and a
per-control file.

## Sign-in and roles

GUARDIAN always opens on a login screen. On the very first run it asks you to choose a password for each of the
three accounts; after that you pick an account and enter its password. Passwords are stored only as salted
PBKDF2-HMAC-SHA256 hashes in `.streamlit/users.json`, which is never committed or packaged, so every installation must choose its own. Five wrong passwords lock that account for 30 seconds, and the lockout survives a restart.

| Action | Owner | Manager | Junior |
|---|:-:|:-:|:-:|
| View Overview, Inventory, Scan Results, Threat Intelligence, Threat Hunting results, Scorecard | yes | yes | yes |
| Open the Connect tab, run Test and Scan on saved connections | yes | yes | no |
| Run threat hunts, ingest log folders, run the simulator, refresh feeds, look up IPs, record Agree/Disagree | yes | yes | no |
| Export findings, advisories, alerts and feedback | yes | yes | no |
| Enter or disconnect credentials and API keys, wipe saved credentials | yes | no | no |
| Reset scan, hunt or feedback data; change user passwords | yes | no | no |

Roles are enforced inside the functions that act, not only by hiding buttons. Anyone with shell access to the machine as its
owner can still read the SQLite file and `secrets.toml`; both are owner-only (mode 600). `GUARDIAN_AUTH_DISABLED=1` is honoured only
while the automated tests are running. To reset forgotten passwords, delete
`.streamlit/users.json` and start GUARDIAN again.

## Optional components

| Component | Install | Notes |
|---|---|---|
| Google Cloud support | `./install.sh --gcp` | Needed only for GCP scans and hunts |
| Microsoft Azure support | `./install.sh --azure` | Needed only for Azure scans; identity checks also need Graph permissions, see the setup guide |
| SecureBERT relevance engine | `./install.sh --securebert` | About 3 GB of disk for PyTorch (CPU) and about 500 MB of model download on first use. Choose "SecureBERT" on the Threat Intelligence tab. TF-IDF remains the default |
| LSTM sequence model | none | Built in (NumPy). Tick the checkbox on the Threat Hunting tab; it needs at least 30 activity windows |
| AlienVault OTX and AbuseIPDB | free API keys | Optional; CISA KEV and NVD need no key |

## Data handling and security

- Cloud access is read-only. The least-privilege AWS policy is in `tools/aws_guardian_policy.json`.
- Credentials typed into the interface are never written to disk. The database, exports and logs are owner-only and are scrubbed of
  key IDs and other secret patterns before they are written; `tools/secret_scan.py` checks them.
- Results are stored locally in `modules/guardian.db` (SQLite, parameterised queries only). It contains
  findings, advisories, expert feedback and sanitised audit-log samples, which include account IDs and IP
  addresses. Use **Reset scan and hunt data**, or delete the file, to remove them.
- Text from threat feeds and cloud logs is treated as untrusted and HTML-escaped before display.
- The server binds to `127.0.0.1` only. The login screen is always on (see *Sign-in and roles*); do not expose
  GUARDIAN on a shared network relying on it alone, and use TLS in front of it.
- Network calls are limited to the cloud providers' APIs (including Microsoft Graph for the four Entra ID
  checks), CISA, NVD, AlienVault OTX, AbuseIPDB and, if SecureBERT is enabled, Hugging Face.

## Verification performed

`venv/bin/python -m pytest tests -q` runs about 360 automated tests (a handful need the optional Google or
Azure SDKs installed and are skipped otherwise), including: the AWS scanner and the lab-seeding script against
a simulated AWS account, the CloudTrail reader against a schema-validated response, GCP parsing against the
real Google client objects, the Azure evaluator's pass/fail/unknown logic and its CIS citation export, GuardDuty/
Security Hub/Access Analyzer/Defender for Cloud native-finding parsing against hand-built service responses, the
role-based login (first-run setup, wrong password, lockout, what each role can see and do), a detection regression on simulated attacks, numerical gradient checks of
the hand-written LSTM, feed parsing with hostile input, SQL-injection and HTML-injection attempts, and the
interface flows. `bandit -q -r app.py modules tools`, `pyflakes` and `pip-audit --local` report nothing (PyTorch's CPU build is not on PyPI, so pip-audit cannot check it). Install the test
tools first with `venv/bin/pip install -r requirements-dev.txt`.

## Troubleshooting

See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). The most common cases:

- *Credentials found but the scan fails*: use **Test**; the message says whether the key was rejected or a permission is missing.
- *Checks showing "could not evaluate"*: expand **Details**; GUARDIAN states the cause and the fix (for example an API that must be enabled).
- *Hunt reports too few activity windows*: generate activity with `tools/generate_lab_activity.py` and wait 5 to 15 minutes for CloudTrail.

## Scope and limitations

- Control IDs are GUARDIAN-internal; `modules/cis_mapping.py` maps each one to an official CIS Foundations
  Benchmark section, always with the benchmark version it belongs to (AWS v5.0.0, GCP v4.0, Azure v2.0.0 by
  default), where a reliable secondary source confirms it ("verified"), to the closest related section
  where none matches exactly ("approximate"), or leaves it blank rather than guess ("not mapped"). The mapping
  itself was not checked by a second reviewer; confirm a "verified" entry against the CIS PDF itself before
  relying on it in submitted work.
- Text similarity uses TF-IDF by default. SecureBERT scores every stored advisory and rescales across them, so the
  scores are relative to that set of advisories.
  Applicability is rule-based (vendor and product from the feed or from the advisory's first sentence, matched
  against the scanned inventory); its scale and the 0.5/0.5 weights are design choices stated in
  `modules/threat_intel.py`, and the inferred ATT&CK techniques come from keyword rules, so treat both as
  transparent heuristics rather than learned results.
  The model is pinned to a specific commit hash (`modules/threat_intel_securebert.py`) so a run is reproducible;
  that pin was read from Hugging Face's model API, not verified by loading the weights in this environment.
- The LSTM is a small next-window predictor trained on each account's own recent history. With little data it is
  a second opinion, not a standalone detector.
- The simulation lab's detection scores are a regression check on attacks the authors defined, not a measure of
  accuracy against real attackers. Detection rate and MTTD on the flaws.cloud dataset use labels derived by the author
  (`modules/flaws_labels.py`), are measured in log time on models fitted to the whole data set, and cover AWS only; GCP and
  Azure have no labelled attack data yet (see `NEEDS_APPROVAL.md`).
- The Azure Activity Log records writes and actions, not plain reads, and no user agent. A read-only scanner or lab script
  therefore leaves nothing in it to hunt, and Azure hunting needs real write activity to test its rules.
- GUARDIAN reads Security Hub, GuardDuty, IAM Access Analyzer and Microsoft Defender for Cloud's own active
  findings, not just whether each service is switched on; they appear on the Inventory tab under each cloud's
  "Native findings" table, bounded to the most recent 25 per service so one noisy account does not flood the
  page. Defender's findings are its security assessments, read once across every enabled plan rather than
  per plan, since the assessments API does not separate them that way.
- Four Azure identity checks (`AZ-IAM-01` to `AZ-IAM-04`) read Microsoft Graph rather than the Resource Manager
  APIs the rest of the Azure scanner uses, so they need extra application permissions (see the Azure setup
  guide); `AZ-IAM-01` (MFA enforced for every privileged role) is always reported "could not evaluate" because
  verifying it needs Entra ID Premium P2 licensing this version does not assume. NSG flow-log status
  (`AZ-NET-03`) is always reported "could not evaluate" for a similar reason: confirming it needs a per-NSG
  Network Watcher call this version does not make.
- The login (`modules/auth.py`) has three fixed roles (owner, manager, junior), not a multi-user account system,
  and is enforced inside the app's functions; it is meant to separate who can change what during a presentation or
  shared use, not to withstand a determined attacker with shell access to the machine.
- Tested on Ubuntu 24.04 and Kali Linux. Windows and macOS are untested.

## Project structure

```
app.py                          the dashboard
install.sh, run.sh              installer and launcher
modules/cloud_connectors.py     live AWS, GCP and Azure checks (Azure identity checks via Microsoft Graph)
modules/cis_scanner.py          Pillar 1 rule engine
modules/cis_mapping.py          internal control ID -> official CIS Foundations Benchmark section, with confidence
modules/threat_feeds.py         CISA KEV, NVD, OTX, AbuseIPDB
modules/threat_intel.py         Pillar 2 text similarity (TF-IDF), applicability, priority, inferred ATT&CK
modules/scoring.py              control-level counts, risk score and domain scores
modules/threat_intel_securebert.py   optional SecureBERT re-ranking, pinned to a fixed model commit
modules/log_sources.py          CloudTrail, Cloud Audit Log and Azure Activity Log readers
modules/pipeline.py             the actions behind the buttons, shared with the command-line cycle
modules/redact.py               removes secrets from everything stored or exported
modules/ground_truth.py         misconfiguration detection rate against the seeded lab resources
modules/flaws_labels.py         author-derived attack labels, detection rate and MTTD for flaws.cloud
modules/ingest.py               CloudTrail folder ingestion and the on-disk copy of ingested events
modules/exports.py              research exports (CSV and JSON), including the CIS citation columns
modules/threat_map.py           alert grouping by technique and actor, and the Threat Map view
modules/anomaly_hunt.py         Pillar 3 Isolation Forest, evidence gating, rules, MITRE mapping
modules/simulator.py            labelled activity simulator and detection evaluation
modules/views.py, mitre.py      dashboard components and the ATT&CK reference
modules/lstm_detector.py        LSTM sequence model (NumPy)
modules/auth.py                 role-based login: owner, manager, junior (hashed passwords, lockout, permission map)
modules/db.py, creds.py, hints.py
tools/                          least-privilege AWS policy, lab seeding and activity scripts, ScoutSuite run scripts for all three clouds, preflight.py, run_thesis_cycle.sh, package_results.sh, secret_scan.py
tests/                          automated tests
docs/                           setup guides, SCOUTSUITE_BASELINE.md, RESEARCH_EXPORTS.md (export columns and how to read them)
```

## Academic notice

This software is a research prototype provided for assessment. Use it only on cloud accounts you own or are
authorised to assess, and delete any deliberately misconfigured test resources when finished.

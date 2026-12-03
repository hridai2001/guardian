# GUARDIAN

**An AI-powered platform for multi-cloud security visibility: misconfiguration detection, threat-intelligence prioritisation and behavioural threat hunting in one dashboard.**

GUARDIAN connects read-only to Amazon Web Services (AWS), Google Cloud Platform (GCP) and Microsoft Azure. It checks each account against the CIS Foundations Benchmarks, ranks current public threat advisories by how relevant they are to what the scan found, and hunts through the accounts' audit logs for unusual behaviour. It is the research artefact of a Master of Applied Cybersecurity thesis (MACS999, University of Wollongong in Dubai), *GUARDIAN: An AI-Powered Platform for Multi-Cloud Security Visibility*, supervised by Dr Manoj Kumar.

| Pillar | What it does | Data source |
|---|---|---|
| 1. Misconfiguration detection | 76 controls (AWS 39, GCP 20, Azure 17) across identity, storage, logging, network, compute and detection services. Each control ends as *pass*, *fail*, *unknown* (the evidence could not be read) or *not applicable*. 63 controls cite a CIS Foundations Benchmark section, graded "verified" (52) or "approximate" (11) | AWS, GCP and Azure APIs (read-only); Entra ID checks through Microsoft Graph |
| 2. Threat-intelligence prioritisation | Ranks advisories against the scanned environment: priority = 0.5 x text similarity (TF-IDF or SecureBERT) + 0.5 x applicability to the scanned inventory. A built-in probe check measures ranking quality | CISA KEV, NVD, AlienVault OTX; AbuseIPDB for IP reputation |
| 3. Behavioural threat hunting | Groups audit events into 5-minute windows per identity, describes each with 12 behavioural features and scores them with rules, an Isolation Forest and a small LSTM. A model flag becomes an alert only when interpretable evidence confirms it. Alerts are mapped to MITRE ATT&CK | AWS CloudTrail, GCP Cloud Audit Logs, Azure Activity Log |

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [First run and sign-in](#first-run-and-sign-in)
- [Connecting cloud accounts](#connecting-cloud-accounts)
- [Using the dashboard](#using-the-dashboard)
- [Optional components](#optional-components)
- [Reproducing the evaluation](#reproducing-the-evaluation)
- [Testing and quality checks](#testing-and-quality-checks)
- [Data handling and security](#data-handling-and-security)
- [Scope and limitations](#scope-and-limitations)
- [Project structure](#project-structure)
- [Academic notice](#academic-notice)

## Requirements

| Item | Requirement |
|---|---|
| Operating system | Linux (tested on Kali Linux and Ubuntu 24.04). macOS should work but is untested. Windows: see the note under *Installation* |
| Python | 3.11 or newer (the evaluation ran on Python 3.14.10) |
| Disk space | About 2 GB; 3 GB with GCP or Azure support; 5 GB with SecureBERT |
| Memory | The full evaluation ran on a virtual machine with 2 vCPUs and 9.5 GiB of RAM, without a GPU |
| Cloud accounts | Optional. The dashboard runs without them, using its built-in demo data |

## Installation

1. Download or clone this repository and open a terminal in its folder:

   ```bash
   git clone <repository URL>
   cd <repository folder>
   ```

2. Install. The installer creates a virtual environment in `venv/` and installs the pinned packages:

   ```bash
   ./install.sh
   ```

   Options can be combined:

   | Option | Adds |
   |---|---|
   | `--gcp` | Google Cloud support |
   | `--azure` | Microsoft Azure support |
   | `--securebert` | PyTorch (CPU) 2.14.1 and Transformers 5.20.2 for the SecureBERT engine |

   Example: `./install.sh --gcp --azure --securebert`

3. Start GUARDIAN:

   ```bash
   ./run.sh
   ```

   Open <http://localhost:8501> if the browser does not open by itself. Stop with `Ctrl+C`.

If the system reports "permission denied", run `chmod +x install.sh run.sh` once and try again.

**Windows (untested):**

```bat
py -3 -m venv venv
venv\Scripts\python -m pip install -r requirements.txt
venv\Scripts\streamlit run app.py --server.address 127.0.0.1
```

## First run and sign-in

GUARDIAN always opens on a login screen. On the first run it asks for a password for each of its 3 roles. After that, a user picks a role and enters its password.

| Action | Owner | Manager | Junior |
|---|:-:|:-:|:-:|
| View Overview, Inventory, Scan Results, Threat Intelligence, Threat Hunting results and the Maturity Scorecard | yes | yes | yes |
| Open the Connect tab; test and scan saved connections | yes | yes | no |
| Run threat hunts, ingest log folders, run the simulator, refresh feeds, look up IP addresses | yes | yes | no |
| Export findings, advisories and alerts | yes | yes | no |
| Enter or remove credentials and API keys | yes | no | no |
| Reset stored data and change passwords | yes | no | no |

Passwords are stored only as salted PBKDF2-HMAC-SHA256 hashes in `.streamlit/users.json`, which is excluded from version control, so every installation chooses its own. 5 wrong passwords lock that role for 30 seconds, and the lockout survives a restart. Permissions are enforced inside the functions that act, not only by hiding buttons. To reset forgotten passwords, delete `.streamlit/users.json` and start GUARDIAN again.

## Connecting cloud accounts

GUARDIAN only reads. Step-by-step guides, written for readers new to cloud administration:

- [AWS setup](docs/CLOUD_SETUP_AWS.md): an IAM user with the `SecurityAudit` managed policy and the least-privilege policy in [`tools/aws_guardian_policy.json`](tools/aws_guardian_policy.json)
- [Google Cloud setup](docs/CLOUD_SETUP_GCP.md): Application Default Credentials, optionally impersonating a read-only service account, so no key file is ever created
- [Microsoft Azure setup](docs/CLOUD_SETUP_AZURE.md): a service principal with the Reader role; the Entra ID checks also need Microsoft Graph application permissions
- [Free threat-feed API keys](docs/THREAT_FEED_KEYS.md): AlienVault OTX and AbuseIPDB (CISA KEV and NVD need no key)

Credentials can be typed into the Connect tab (kept in memory for that session only), placed in `.streamlit/secrets.toml` (start from [`.streamlit/secrets.toml.example`](.streamlit/secrets.toml.example); the real file is excluded from version control), or supplied as environment variables. **Disconnect all and wipe saved credentials** blanks `secrets.toml` on disk.

## Using the dashboard

| Tab | What it shows |
|---|---|
| **Overview** | Controls by domain and by cloud, the ATT&CK threat map, the most urgent failed controls, the most relevant advisories and each cloud's native security services |
| **Connect** | Add credentials, test them and run scans; shows when each cloud was last scanned |
| **Inventory** | What exists in each account (users, buckets, instances, trails, service accounts, storage accounts, network security groups, virtual machines, key vaults), a hardware table, and the findings of each cloud's native security services (GuardDuty, Security Hub, IAM Access Analyzer, Microsoft Defender for Cloud) |
| **Scan Results** | One line per control with severity, status, the affected resources, a plain-English fix and the matching CIS citation. **Compare with ScoutSuite** reads a ScoutSuite results file and writes a topic-by-topic comparison |
| **Threat Intelligence** | Refreshes the feeds and ranks advisories by priority, showing the text score, the applicability score and the reason for each. The **Probe check** tests the ranking with probes written about the failing controls, in the controls' own words and paraphrased, against decoys. It reports AUC, mean reciprocal rank, Recall@10 and own-control accuracy with bootstrap intervals |
| **Threat Hunting** | Reads recent audit logs (or a folder of saved CloudTrail files), scores behaviour and shows alerts as a **Threat Map** or a list, each with the raw event behind it. A labelled **Simulation lab** measures detection on generated activity |
| **Maturity Scorecard** | Domain scores from evaluated controls as bars and a radar chart, with a CSV export per cloud |

Every count is per **control**: a setting that is off in 17 AWS regions is 1 failed control affecting 17 resources. A control fails if any resource fails it, and is *unknown*, and left out of scores, if nothing failed but something could not be checked.

**Demo data.** For a presentation without cloud access, Connect has "Load demo data instead", Threat Intelligence has "Load demo advisories" and Threat Hunting has "Load quick demo alerts". Demo records are labelled DEMO, kept out of every research export, and replaced as soon as a live scan or feed refresh runs.

**GUARDIAN's own traffic.** Every call GUARDIAN makes to AWS and Google Cloud carries a `GUARDIAN/` tag in its user agent, so the hunt sets GUARDIAN's own read-only scan calls aside without hiding anyone else's activity. ScoutSuite's read calls and calls by AWS service-linked roles are set aside the same way, and each group is counted in the run note.

## Optional components

| Component | Install | Notes |
|---|---|---|
| Google Cloud support | `./install.sh --gcp` | Needed only for GCP scans and hunts |
| Microsoft Azure support | `./install.sh --azure` | Needed only for Azure scans and hunts |
| SecureBERT relevance engine | `./install.sh --securebert` | Downloads about 500 MB of model on first use. The model `ehsanaghaei/SecureBERT` is pinned to commit `3a47918dd874e5c769efd152b51c5756a953fb67`, used as a fixed encoder (mean pooling, 256 tokens) and not fine-tuned. Select "SecureBERT" on the Threat Intelligence tab; TF-IDF remains the default |
| LSTM sequence model | none | Built in (NumPy). Tick its checkbox on the Threat Hunting tab; it needs at least 30 activity windows |
| AlienVault OTX and AbuseIPDB | free API keys | Optional |

## Reproducing the evaluation

The thesis results come from 2 full evaluation cycles run back to back on the same build. A cycle is run headless by [`tools/run_thesis_cycle.sh`](tools/run_thesis_cycle.sh), which calls the same code as the dashboard buttons through [`tools/thesis_cycle.py`](tools/thesis_cycle.py). A full cycle takes about 3 hours.

1. **Lab accounts.** Create AWS, GCP and Azure accounts with the read-only identities above, and set budget alerts before running anything.
2. **Planted weaknesses.** Seed the lab with [`tools/seed_aws_lab.py`](tools/seed_aws_lab.py) and [`tools/seed_gcp_lab.sh`](tools/seed_gcp_lab.sh); the Azure weaknesses are created by hand, as described in [`docs/LAB_AND_SIMULATION.md`](docs/LAB_AND_SIMULATION.md). The reference labels are in [`modules/ground_truth.py`](modules/ground_truth.py). A weakness counts only when ScoutSuite confirms it independently.
3. **ScoutSuite.** Run [`tools/run_scoutsuite_aws.sh`](tools/run_scoutsuite_aws.sh), [`tools/run_scoutsuite_gcp.sh`](tools/run_scoutsuite_gcp.sh) and [`tools/run_scoutsuite_azure.sh`](tools/run_scoutsuite_azure.sh) on the same day as the GUARDIAN scan (see [`docs/SCOUTSUITE_BASELINE.md`](docs/SCOUTSUITE_BASELINE.md)).
4. **flaws.cloud.** Download the public flaws.cloud CloudTrail dataset published by Summit Route into `data/flaws_dataset/`. The hunt reads up to 300,000 events. The labels are derived in [`modules/flaws_labels.py`](modules/flaws_labels.py).
5. **Stratus Red Team (optional).** Run techniques by hand and record each start and end time in `data/stratus_labels.txt`, as read by [`modules/stratus_labels.py`](modules/stratus_labels.py). Spacing techniques at least 10 minutes apart lets each alert be judged separately.
6. **Run the cycle:**

   ```bash
   tools/run_thesis_cycle.sh
   ```

   It checks the machine's clock against every cloud before it starts (tolerance 60 seconds) and stops if any cloud does not answer. Results are written to `exports/`; [`docs/RESEARCH_EXPORTS.md`](docs/RESEARCH_EXPORTS.md) explains every column.

The `data/`, `exports/`, `logs/` and ScoutSuite output folders are excluded from version control: they hold account data.

**Latency and memory.** [`latency_benchmark/REPORT.md`](latency_benchmark/REPORT.md) records measured SecureBERT, ranking, hunting and scan timings with peak memory, produced by [`latency_benchmark/bench.py`](latency_benchmark/bench.py).

## Testing and quality checks

```bash
venv/bin/pip install -r requirements-dev.txt
venv/bin/python -m pytest tests -q
```

The suite holds 411 test functions that run as 483 cases. On the author's evaluation machine, 481 pass and 2 are skipped. On a fresh clone, expect 480 passed and 3 skipped: 2 tests need optional Google client libraries that GUARDIAN itself does not require, and 1 needs the author's private lab labels. It covers the 3 scanners against simulated accounts, log parsing, the CIS citation export, the role-based login, a detection regression on simulated attacks, numerical gradient checks of the hand-written LSTM, hostile feed input, SQL-injection and HTML-injection attempts, and the interface flows.

Static checks, all of which report nothing:

```bash
venv/bin/pyflakes app.py modules tools
venv/bin/bandit -q -r app.py modules tools
venv/bin/pip-audit --local
venv/bin/python tools/secret_scan.py
```

`pip-audit` cannot check the CPU build of PyTorch, since that build is not published on PyPI.

## Data handling and security

- Cloud access is read-only. A preflight check ([`tools/preflight.py`](tools/preflight.py)) confirms each cloud answers before a cycle starts.
- Credentials typed into the interface are never written to disk. The database, exports and logs are owner-only (mode 600) and scrubbed of key IDs and other secret patterns before they are written ([`modules/redact.py`](modules/redact.py)).
- Results are stored locally in `modules/guardian.db` (SQLite, parameterised queries only). It holds findings, advisories and sanitised audit-log samples, which include account IDs and IP addresses. Use **Reset scan and hunt data**, or delete the file, to remove them.
- Text from threat feeds and cloud logs is treated as untrusted and HTML-escaped before display.
- The server binds to `127.0.0.1` only. Do not expose GUARDIAN on a shared network relying on the login alone; place TLS in front of it.
- Network calls go only to the cloud providers' APIs (including Microsoft Graph), CISA, NVD, AlienVault OTX, AbuseIPDB and, when SecureBERT is enabled, Hugging Face.

## Scope and limitations

- **CIS mapping.** Control IDs are GUARDIAN's own. [`modules/cis_mapping.py`](modules/cis_mapping.py) maps each to a CIS Foundations Benchmark section (AWS v5.0.0, GCP v4.0.0, Azure v2.0.0 by default). "Verified" means the section matched a title-for-title equivalent in the open-source Prowler mapping; "approximate" means the check covers closely related ground. Confirm a section against the CIS document before relying on it.
- **Ranking.** Applicability is rule-based, and the 0.5 and 0.5 weights are design choices stated in [`modules/threat_intel.py`](modules/threat_intel.py). ATT&CK techniques inferred from advisory text come from keyword rules. Both are transparent heuristics, not learned results.
- **Hunting.** The hunt is unsupervised and retrospective: the models are fitted on each run's own windows and then score them. Detection time is measured at 5-minute window resolution. The LSTM is a small next-window predictor; with little data it acts as a second opinion.
- **Labels.** The planted-weakness labels, the flaws.cloud labels and the Stratus Red Team labels were written or derived by the author.
- **Azure.** The Activity Log records writes and actions but not reads or user agents, so read-only activity leaves nothing to hunt. `AZ-IAM-01` (MFA for every privileged role) is always reported *unknown*, since verifying it needs Entra ID Premium P2 licensing.
- **Expected administrator.** One identity can be listed as an expected administrator, which lowers the severity of its "IAM policy changed" alerts by one step. Such a list cannot tell the administrator apart from someone using the administrator's credentials.
- **Login.** The 3 fixed roles separate who can change what during shared use. They are not designed to withstand an attacker with shell access to the machine.

## Project structure

```
app.py                               the Streamlit dashboard
install.sh, run.sh                   installer and launcher
requirements*.txt                    pinned packages (core, GCP, Azure, development)

modules/
  cloud_connectors.py                read-only AWS, GCP and Azure collectors
  cis_scanner.py                     Pillar 1 control engine
  cis_mapping.py                     control ID to CIS section, with confidence grade
  scoring.py                         control counts, risk score and domain scores
  threat_feeds.py                    CISA KEV, NVD, AlienVault OTX, AbuseIPDB
  threat_intel.py                    Pillar 2 TF-IDF scoring, applicability and priority
  threat_intel_securebert.py         SecureBERT scoring, pinned to a fixed model commit
  probes.py                          probe check for ranking quality
  log_sources.py                     CloudTrail, Cloud Audit Log and Activity Log readers
  ingest.py                          ingestion of saved CloudTrail files
  anomaly_hunt.py                    Pillar 3 windows, features, Isolation Forest, rules and evidence
  lstm_detector.py                   NumPy LSTM next-window predictor
  mitre.py, threat_map.py            ATT&CK reference and the Threat Map
  simulator.py                       labelled activity simulator
  ground_truth.py                    planted-weakness reference labels and detection rate
  flaws_labels.py, stratus_labels.py labels and detection measures for flaws.cloud and Stratus Red Team
  tool_compare.py                    topic-by-topic comparison with ScoutSuite
  exports.py                         research exports (CSV and JSON)
  pipeline.py                        actions shared by the dashboard and the headless cycle
  auth.py                            role-based login
  db.py, creds.py, redact.py         storage, credentials and secret scrubbing
  views.py, hints.py, timing.py      interface components, help text and timing

tools/                               least-privilege AWS policy, lab seeding and activity scripts,
                                     ScoutSuite launchers, preflight, evaluation cycle, packaging,
                                     final-report builder and secret scan
latency_benchmark/                   latency and memory benchmark with its report
tests/                               automated tests
docs/                                setup guides, lab guide, ScoutSuite guide, export reference,
                                     troubleshooting
```

## Academic notice

This software is a research prototype submitted for assessment. Use it only on cloud accounts you own or are authorised to assess, and delete any deliberately weakened test resources when you finish.

**Author:** Hridai Gianchandani (Student ID 6593203), Master of Applied Cybersecurity, University of Wollongong in Dubai
**Supervisor:** Dr Manoj Kumar, School of Computer Science, University of Wollongong in Dubai

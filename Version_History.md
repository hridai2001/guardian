## GUARDIAN Version History

## Summary

This report compares thirteen packaged versions of GUARDIAN, a multi-cloud security posture, threat-intelligence and threat-hunting platform. All findings come from the files: the code, READMEs, test names and differences between each pair of versions. Test counts are the number of test functions defined, not the number that passed, because the older suites were not run.

GUARDIAN began as a six-check demonstration that ran entirely on canned data. It grew into a system that reads real AWS and GCP accounts, ranks live threat advisories and hunts through audit logs. Its most important turning point was version 4. Before it, a failed live scan quietly showed demonstration data, and a setting that could not be read counted as a pass or a fail. From version 4 on, anything that could not be read was reported as “could not evaluate”. Python code grew from about 700 to about 5,900 lines, and tests from none to 89. “An eleventh version then added Microsoft Azure as a third cloud provider, closed most of the gaps the first ten versions left open, and taught the scanner to read the cloud providers’ own detection services instead of only their on/off status. A twelfth version added role-based access and a hardware inventory. A thirteenth version then corrected how results are counted and ranked, so that one weak setting repeated across regions counts once and advisories are ranked by whether they apply to the scanned account. The project grew to about 9,300 lines and 163 tests.

| Version | Dates | Python Lines | Tests | DB Schema |   | Checks Main Change |
| --- | --- | --- | --- | --- | --- | --- |
| v1 | 10 Sep | 706 | 0 | none | 6 | Fixture-only demonstration |
| v2 | 10 Sep | 1,095 | 0 | unlabelled | 6 | SQLite saving, dark theme, SecureBERT file |
| v3 | 11 Sep | 1,508 | 0 | unlabelled | 6 | First live AWS, Azure and GCP attempts |
| v4 | 30 Sep | 2,246 | 24 | 2 | 11 | True rebuild: real logs and real feeds |
| v5 | 2 Oct | 2,670 | 35 | 2 | 11 | LSTM, SecureBERT re-ranker, |


|   |   |   |   |   |   | installer, documentation |
| --- | --- | --- | --- | --- | --- | --- |
| v6 | 7 Oct | 4,273 | 53 | 3 | 40 | Overview, Inventory, simulator, MITRE mapping, lab scripts |
| v7 | 8 Oct | 4,422 | 58 | 3 | 40 | Fixes from real AWS and GCP runs |
| v8 | 9 Oct | 4,433 | 58 | 3 | 40 | One error message added |
| v9 | 11 Oct | 5,483 | 79 | 4 | 40 | Research exports and folder ingestion |
| v10 | 11 Oct | 5,862 | 89 | 4 | 40 | Threat Map and SecureBERT pinning support |
| v11 | 14 Oct | 7,548 | 113 | 4 | 57 | Azure scanner, CIS mapping, pinned SecureBERT, native findings |
| v12 | 21 Oct | 8,219 | 134 | 4 | 57 | Role-based login, hardware inventory, Overview and Scorecard redesign |
| v13 | 22 Oct | 9,275 | 163 | 5 | 68 | Scoring moved from per-resource to per-control, and advisories are ranked by whether they apply to the scanned stack. |
| v14 | 22 Oct | 10,095 | 182 | 5 | 76 | True per- resource counts, version- |


|   |   |   |   |   |   | labelled CIS mapping, eight new checks and tagged scanner traffic |
| --- | --- | --- | --- | --- | --- | --- |
| v15 | 22 Oct | 10,701 | 196 | 5 | 76 | Tagged GCP traffic, hunt exclusions for AWS automation and ScoutSuite, and a per- section CIS export |
| v16 | 23 Oct | 11,342 | 210 | 5 | 76 | Write-first CloudTrail reading, a reworked SecureBERT comparison and a probe check that measures the ranking |
| v17 | 23 Oct | 12,521 | 231 | 6 | 76 | Fair probe check with paraphrased probes, ScoutSuite comparison export, scanner-key and root sign- in fixes |
| v18 | 2-3 Nov | 15,204 | 316 (373 cases passed, 2 skipped) | 6 | 76 | Azure hunting, evidence rules, cited flaws.cloud labels, verified ground truth, secret scrubbing and role checks inside functions |
| v19 | 3 Nov | 15,731 | 338 (396 cases passed, 2 skipped) | 6 | 76 | CloudTrail read in every region, refused calls as attempts, VM-pause detection, high priority needs an inventory service, Azure probes and vocabulary decoys |
| v20 | 3–4 Nov | 16,830 | 379 (445 cases passed, 2 skipped) | 6 | 76 | Repeatable cycles that fail honestly (fresh ScoutSuite folder, failed clouds fail the step, no stale results, real exit codes, stop on a failed preflight), a clock check against every cloud, and labelled hunting on Stratus Red Team for GCP |
| v21 | 4 Nov | 17,633 | 402 (468 cases passed, 2 skipped) | 6 | 76 | Expected-administrator label for IAM policy changes, burst rules over any 5-minute span, and a builder for the final reports |
| v22 | 4–5 Nov | 17,794 | 411 (481 cases passed, 2 skipped) | 6 | 76 | Threat feeds retried on HTTP 5xx; two clean back-to-back cycles and the final reports (final) |

The check counts are distinct control IDs found in the scanner code. Versions 4 and 5 have 7 AWS and 4 GCP checks. Versions 6 to 10 have 30 AWS and 10 GCP. Versions 11 and 12 have 30 AWS, 10 GCP and 17 Azure checks. Version 13 has 33 AWS, 18 GCP and 17 Azure checks. Version 14 has 39 AWS, 20 GCP and 17 Azure.


## Version 1

## Overview

The first prototype was a Streamlit demonstration with a sidebar menu and four screens: Connect, Scan Results, Threat Intelligence and Threat Hunting.

## Contents

- Six scanner checks: root MFA, public storage, audit logging, open network rules, password length and disk encryption.

- Hard-coded sample environments for AWS, Azure and GCP.

- A TF-IDF relevance ranker over a built-in list of sample advisories, with Precision@K.

- A An Isolation Forest threat hunt.

- A A README written for a reader with no command-line experience.

## Missing

- No database, so expert ratings lived in session state and vanished on refresh.

- No credentials handling, live data, tests or Maturity Scorecard.

## Improvements

Not applicable. This is the first version.

## Mistakes and Weaknesses

- The hunt trained on randomly generated 
normal
 numbers plus its own canned events. The flagged events were fixed in advance, so the hunt demonstrated nothing about real behaviour.

- A contamination setting of 0.15 forced roughly 15% of items to be flagged regardless of the data.

- Check IDs such as 
1.4
 and 
2.1
 resembled CIS section numbers but had not been checked against the benchmark.


## Version 2

## Overview

The second version added saved data and a darker look to the same demonstration.

## Contents

- Everything in version 1, with tabs replacing the sidebar menu.

- A SQLite persistence layer (modules/db.py) using parameterised queries.

- A dark theme file (.streamlit/config.toml).

- A A first SecureBERT file.

- A A header comment stating that the interface approximated the project-s frontend prototype, Draft v5.

## Missing

- Live cloud data.

- Tests.

- Any connection between SecureBERT and the app.

## Improvements

- Agree/Disagree ratings, scan results and anomaly results persisted across refreshes.

- Dark mode was applied through a configuration file rather than injected CSS, which had been breaking the theme.

## Mistakes and Weaknesses

- The SecureBERT file imported PyTorch at the top and was not used by the app, so it could not have been run as delivered.

- Three earlier bugs are recorded in the project notes: Precision@K showed -Awaiting feedback” when every advisory was marked Disagree, dark mode broke because of CSS injection order, and the buttons did not persist. The database and configuration file addressed the second and third. Nothing in this version tested the first.


## Version 3

## Overview

The third version made the first attempts to connect to real cloud accounts.

## Contents

- Everything in version 2, with emoji labels on the tabs.

- cloud_connectors.py with live attempts for AWS (boto3), Azure and GCP.

- A credentials template (.streamlit/secrets.toml) and a .gitignore.

## Missing

- Tests.

- Real log reading: the threat hunt still ran on canned events.

- Threat feeds.

## Improvements

- The scanner could read an AWS account and, in principle, Azure and GCP accounts.

- Credentials were kept in a file excluded from version control.

## Mistakes and Weaknesses

These were the most serious problems in any version.

- Silent fallback to sample data: when a live scan failed, the app showed demonstration fixtures with only a warning. A reader could have mistaken sample results for real ones.

- Guessing when a value could not be read:

- An unreadable S3 bucket was assumed public.

- An unreadable password policy was assumed to have length zero.

- Disk encryption was hard-coded as 
encrypted
 and passed regardless of the account.

- Circular hunt baseline: the hunt still trained on synthetic noise plus its own canned events.

te


## Version 4

## Overview

The fourth version rebuilt the system so that it reported only what it could actually read..

## Contents

- Three-state scan results: pass, fail and 
could not evaluate
. Unknowns were excluded from the risk score, and a failed scan stored nothing.

- A credentials layer with three sources (typed in, file, environment variables) and a wipe function.

- Real log readers for AWS CloudTrail and GCP audit logs, grouped into 5-minute activity windows.

- Isolation Forest plus rules, with an alert requiring interpretable evidence rather than a model flag alone.

- A refusal to produce a baseline when fewer than 15 windows exist.

- Live feeds from CISA KEV, NVD and AlienVault OTX, plus AbuseIPDB for IP reputation.

- Advisory scoring against the controls that actually failed.

- A least-privilege AWS policy, a lab-activity generator and 24 tests, including SQL- injection and HTML-injection checks.

## Missing

The README listed its own gaps: internal control IDs, TF-IDF instead of SecureBERT, no LSTM, no labelled-data evaluation, and Azure paused.

## Improvements

- Every problem named in version 3 was addressed: no silent fallback, no guessed values, and no hard-coded passes.

- The hunt used real log events.

- The Precision@K case where all advisories are marked Disagree gained an explicit test.


## Mistakes and Weaknesses

- Azure was removed, which reduced the project-s scope. The decision was honest, because the version no longer claimed what it could not do.

- A database in an older format was backed up and recreated rather than migrated.

- Only about eleven checks existed, which gave thin results.

## Version 5

## Overview

The fifth version implemented the two models that the project’s methodology named and made the software installable by someone else.

## Contents

- Everything in version 4.

- A hand-written NumPy LSTM sequence model, verified against numerical gradients.

- A two-stage SecureBERT scorer: TF-IDF shortlists 60 advisories, SecureBERT re-ranks them, and scores are rescaled to 0 to 1. The app falls back to TF-IDF when the model is unavailable.

- install.sh, run.sh, and guides for AWS, GCP, threat-feed keys and troubleshooting.

- Plain-language explanations of common cloud errors (hints.py).

- 35 tests.

## Missing

- Inventory view, overview page, MITRE mapping and a simulator.

- Broad scanner coverage, still about eleven checks.

## Improvements

- The methodology-s LSTM was now implemented, where version 4 had stated it was not.

- SecureBERT became a working option rather than an unused file.

- The README and guides made the project usable by an outside reader.


## Mistakes and Weaknesses

- The LSTM is small and trains only on each account-s own recent history, so with little data it is a second opinion rather than a stand-alone detector.

- The SecureBERT revision was left as main
, so the model weights could change between runs.

## Version 6

## Overview

The sixth version broadened the dashboard in response to the supervisor’s feedback that results were thin.

## Contents

- A Two new tabs, Overview and Inventory, showing what exists in each account and which native security services are switched on.

- About 40 control IDs (30 AWS, 10 GCP), with checks run per region.

- A MITRE ATT&CK reference, an ATT&CK grid, a timeline and merged incidents.

- A labelled attack simulator with a detection evaluation.

- A Lab scripts that create deliberately misconfigured test resources and delete them again.

- A Informational findings, with cost warnings, for paid services that were not evaluated.

- 53 tests.

## Missing

- Azure support.

- Reading the findings of Security Hub, GuardDuty and Access Analyzer, as opposed to their on/off status.

## Improvements

- A The number of checks grew from 11 to about 40.

- A Detection could now be measured against known attacks.

- A Alerts carried ATT&CK technique labels.


## Mistakes and Weaknesses

- The move to database schema 3 backed up the old database and started fresh, so earlier ratings did not carry over.

- The simulated attacks were written by the same authors as the detection rules, so detection scores show only that the pipeline works end to end. The README states this.

## Version 7

## Overview

The seventh version corrected problems exposed by running the software against the project’s real AWS and GCP accounts.

## Contents

- Everything in version 6.

- Live user listing that catches users missing from the cached AWS credential report, with a stated fallback when the listing fails.

- A setting that sets aside GUARDIAN-s own read-only scanner calls, while its write calls still alert.

- Rule-based alerts that still fire when there are too few windows for the statistical models.

- Reasons for unreadable service status carried into the finding.

- 58 tests.

## Missing

- Data export for research.

- Reading of historical log files.

## Improvements

- A The scanner-s own discovery burst no longer appeared as an attack.

- A The thin GCP hunt (97 events, 6 windows) now ran its rules rather than stopping with no result.


## Mistakes and Weaknesses

- Before this version, a real root login and the scanner-s own activity were flagged as threats, and thin data produced no output at all.

- GCP still needed more activity to build a meaningful baseline.

## Version 8

## Overview

The eighth version was a minimal update that added one error explanation.

## Contents

- Everything in version 7.

- A message for the AWS SubscriptionRequiredException, explaining that the account has never turned the service on and how to enable it.

- One additional test assertion.

## Missing

Everything missing in version 7 remained missing.

## Improvements

A confusing AWS error now had a clear explanation and a safe next step.

## Mistakes and Weaknesses

The previous version did not recognise this error, so a service that was simply switched off looked like a permissions failure.

## Version 9

## Overview

The ninth version made GUARDIAN able to produce data for a research paper.


## Contents

- Everything in version 8.

- Export buttons on every tab. Each export carries a data_source column so that demonstration and simulated rows cannot be mistaken for real ones, and spreadsheet formulas in text cells are neutralised.

- CVSS lookup from NVD.

- An expert-feedback export recording the score shown at the time of rating.

- Ingestion of a folder of CloudTrail files (.json, .json.gz, .tar) without unpacking them, with size limits, duplicate removal and a saved copy of every event.

- A cap on LSTM training size. About 300,000 events were measured at roughly 0.8 GB of memory, or 1.4 GB with the LSTM.

- Database schema 4, upgrading a version 3 database in place and keeping its ratings.

- A research-export guide and 79 tests.

## Missing

A summary view for large numbers of alerts.

## Improvements

- The schema upgrade preserved ratings, where version 6 had started over.

- Real log files could now be scored by the same models as live logs.

## Mistakes and Weaknesses

- Ratings made before this version have no recorded score or engine, and the export marks them as recomputed.

- Folder ingestion was tested on synthetic files, not on the real flaws.cloud dataset.

## Version 10

## Overview

The tenth version added a summary view for large alert sets and support for reproducible SecureBERT results.


## Contents

- Everything in version 9.

- A Threat Map grouping alerts by MITRE technique and by actor, with ranked lists, a grid, and a CSV export of the grouped counts. It opens by default when more than 20 alerts exist.

- SecureBERT reproducibility: the loaded commit is recorded and a pinned revision is accepted.

- 89 tests.

## Missing

- An Azure scanner.

- A real SecureBERT commit hash.

## Improvements

- Dozens of alerts could be read at a glance rather than scrolled.

- Results could be tied to an exact model revision once one is supplied.

## Mistakes and Weaknesses

- MODEL_REVISION was still main
, because the real hash had not been obtained.

- The Threat Map was verified only on synthetic alerts.

## Version 11

## Overview

The eleventh version closed most of the gaps that had been carried since version 3.

## Contents

- Everything in version 10.

- An Azure scanner covering 17 checks, with identity checks read through Microsoft Graph.


- A mapping from GUARDIAN s control IDs to official CIS Foundations sections, each with a confidence grade, shown in the interface and carried into the exports.

- A pinned SecureBERT model commit.

- Reading of the findings that GuardDuty, Security Hub, IAM Access Analyzer and Microsoft Defender for Cloud had already raised, as opposed to only whether each service was switched on.

- A An optional single-password login, off unless a password was configured.

- A Demonstration data for Azure and 113 tests.

- A 24 new tests, bringing the total to 113.

## Missing

- A login that was active by default, and any separation between users.

- Hardware details in the inventory.

## Improvements

- The scanner now covered all three clouds.

- Findings could be cited against the official benchmark instead of GUARDIANs own numbering.

- Results could be tied to a fixed model revision.

## Mistakes and Weaknesses

- The Azure scanner and the native-findings readers were tested against hand-built responses, not a live subscription.

- The shared password protected a single account set, so it offered no way to limit what a user could do.

- Because the login was off by default, most runs never showed it, and it was easy to assume none existed.


## Version 12

## Overview

The twelfth version followed a supervisor meeting. It added role-based access, hardware inventory and a cleaner layout.

## Contents

- Everything in version 11.

- A login that is always on, with owner, manager and junior accounts. Passwords are stored as salted PBKDF2 hashes. A first-run screen sets them, and an account locks for 30 seconds after five failures. Each role sees and can do only what the permission table allows.

- A Hardware table on the Inventory tab giving size, vCPUs, memory, attached disk, location and state for EC2, Compute Engine and Azure virtual machines.

- An Overview rebuilt as equal-height rows, and a Maturity Scorecard with a radar chart and a single-block bar layout that removes the blank space.

- A script and a guide for running ScoutSuite against a GCP project, so the baseline can be compared with GUARDIAN’s GCP scan.

- 134 tests.

- ScoutSuite scripts for both AWS and GCP, with an automatic fix for ScoutSuites failure on Python 3.14.

## Missing

- A ScoutSuite GCP report. It requires a live sign-in, so it has not yet been produced.

- A run of the hardware collectors against real accounts.

## Improvements

- The access question has an answer. A visitor always sees a login, and the junior role cannot reach credentials or any action that changes data.

- Machine sizing could be read at a glance, where earlier versions listed instances only by ID and type.

- The Overview and Scorecard no longer end with one side empty.


- A recheck fixed a Threat Hunting crash on demo alerts that had been present since version 11, a Maturity Scorecard crash when no check could be evaluated, and an unrestricted write button for the junior role.

## Mistakes and Weaknesses

- Roles are enforced in the interface. Anyone with shell access can still read the database and credentials file.

- The failure throttle is held in memory and resets when the server restarts. There is no second authentication factor.

- The demonstration build ships with known passwords. They should be changed before any wider use.

- Hardware collection was tested on fixtures and fake responses only, and ec2:DescribeInstanceTypes is a new permission requirement.

- A switch that disables the login exists for the tests. It must not be set on a shared machine.

- Loading the quick demo alerts crashed the Threat Hunting tab, because demo alerts had no timestamps; this was not caught until version 12.

## Version 13

## Overview

The thirteenth version corrected how results were counted and ranked after the version 12 scans were reviewed against ScoutSuite. It also widened coverage and the hunt.

## Contents

- Everything in version 12.

- Scoring per control instead of per resource. A weak setting repeated across 17 regions is one failed control, with the number of affected resources shown beside it.

- A second research export with one row per control, for comparison with ScoutSuite.

- Check names that state what passing means (for example, -Root account has MFA enabled”), with the problem shown under a failure.

- Eleven new checks: AWS KMS key rotation, CloudTrail S3 data events and inline user policies, and the eight GCP CIS 2.4–2.11 log-metric and alert checks.


- Advisory priority of 0.5 × text similarity plus 0.5 × applicability to the scanned inventory, with the reason shown, and ATT&CK techniques inferred from the advisory text and labelled as inferred.

- One shared advisory ranking behind the Overview and Threat Intelligence tabs.

- AWS CloudTrail read from every enabled region in parallel, with the regions read and any that failed listed in the run note.

- Alerts rated low when the model score is borderline or when a new IP address belongs to the same provider as the actor’s earlier addresses (checked through AbuseIPDB).

- A plain 
not enabled
 status for services the account is not subscribed to.

- Database schema 5, upgraded in place with a backup copy.

- Removal of the stand-alone demo page and its builder at the supervisor-s request. The in- app demo buttons stay.

- 163 tests.

## Missing

- A live run of the new checks, the all-region hunt and the AbuseIPDB re-rating. They were tested only against stubbed responses.

- GCP firewall and hardware results, because the Compute Engine API cannot be enabled without billing.

- A review of the Azure scanner.

## Improvements

- The 79 version 12 failures became 22 failed controls, so repeated regions no longer inflate the counts.

- The Overview and Threat Intelligence tabs now agree on the advisory ranking.

- Unrelated advisories such as Spinnaker, Himmelblau and draw.io fell to an applicability of 0.2, and the top result is now software the account actually uses.

- About two thirds of advisories now carry an ATT&CK technique, where 55 of 60 had none.

- The hunt covers every enabled AWS region, where it covered two.

- The scanner-s own GCP activity and same-provider IP changes are no longer rated as threats.

- The coverage gaps found against ScoutSuite are closed.


## Mistakes and Weaknesses

- Version 12 counted per resource, so one weakness could appear as many failures. Version 13 corrects this.

- No advisory in the current feed is about S3 or IAM themselves, so none reaches the top applicability band.

- Inferred ATT&CK techniques come from keyword rules and are not authoritative.

- Applicability depends on the last scan, so a stale inventory gives stale rankings.

- A model-only alert just above the cut-off is rated low, which could hide a real borderline event.

- The demonstration build still ships with known passwords, and the login switch for tests must not be set on a shared machine.

## Version 14

## Overview

The fourteenth version made the scan results directly comparable with ScoutSuite and corrected the CIS citations behind them, after the version 13 results were reviewed.

## Contents

- Everything in version 13.

- A GUARDIAN/14 tag in the user agent of every AWS and GCP request, so the threat hunt sets aside GUARDIAN’s own read-only calls on both clouds without hiding anyone else’s activity.

- Full Cloud Logging entries stored for GCP events, plus user-agent columns in the event export.

- One result row per real resource, replacing summary rows such as 316 of 17 regions compliant”.

- A 
not applicable
 status for controls with nothing to check, shown and exported but never scored.

- A comparison export restricted to CIS-mapped controls, with the benchmark version stated beside every section number. AWS sections follow CIS v5.0.0, with older numbers listed.

- Evidence on every result row, stating the value that decided the outcome.


- Eight new checks: root hardware MFA, attached policies granting full *:* access, empty IAM groups, S3 MFA Delete, network ACLs open on administrative ports, unused security groups, personal Gmail accounts holding GCP roles, and GCP basic roles.

- SecureBERT scoring of every stored advisory, in batches.

- A lower applicability score (0.4) for cloud-provider products absent from the scanned inventory.

- 182 tests.

## Missing

- A live run of the new checks, the user-agent tag and the full GCP log entries; they were tested on simulated and stubbed responses only.

- GCP storage and Compute Engine results, because the project has no billing account.

- Expert ratings, so Precision@10 and the applicability weights remain unvalidated.

## Improvements

- Resource counts now match what a reader can count in the account, so they can be compared with ScoutSuite.

- Every CIS citation names its benchmark version, and five incorrect or missing mappings were corrected.

- The GCP hunt no longer treats GUARDIANs own scanning as the users behaviour.

- All 270 advisories are ranked, where version 13 never scored 210 of them, including 152 of 171 CISA KEV entries.

- High-priority advisories fell from 15 to 3 on the version 13 data (TF-IDF), removing services the account does not use.

- Coverage of ScoutSuite-s AWS and GCP findings is closer, though not identical.

## Mistakes and Weaknesses

- Version 13 quoted CIS section numbers from different benchmark versions without labelling them, so one number could refer to two different controls, and it cited the wrong GCP section for owner grants.

- SecureBERT-s batched scoring was not run with the real model weights, so its equivalence to single-text scoring is by design, not by measurement.


- IAM Access Analyzer is checked in the home region only, while CIS asks for every region.

- The Gmail check fails by design in a personal project, where no organisation account exists.

- The 0.4 applicability value is a judgement, not a learned result.

- Scans saved before version 14 keep their old summary rows until the account is scanned again.

## Version 15

## Overview

The fifteenth version addressed problems found in the version 14 live results, chiefly false alarms in the threat hunt and double counting in the CIS comparison.

## Contents

- Everything in version 14.

- Every Google Cloud request sent over REST with the GUARDIAN tag in the user agent, replacing the gRPC-based client libraries that did not record it.

- Calls by AWS service-linked roles always set aside, and ScoutSuite-s read-only calls set aside by its user agent, each counted in the run note.

- A narrower scanner-user rule that no longer hides other tools using the same key.

- UTC timestamps for AWS events in exports.

- Root-account use confirmed against CloudTrail event history, with the credential reports age in the evidence.

- A per-section CIS export that merges controls sharing a section and lists retired-version controls separately.

- A plain-language message when the Compute Engine API is unavailable.

- Centred SecureBERT similarity, with the uncentred value kept in the export.

- Merged editions of recurring OTX pulses.

- Wider ATT&CK inference covering credential files, bootkits, local privilege escalation, malicious-domain feeds and actively exploited flaws.

- 196 tests.


## Missing

- A live run of the REST-based GCP scanner, the CloudTrail root check and the centred SecureBERT scores.

- Enough non-scanning activity in the lab accounts for the statistical models to run.

- Expert ratings of the advisory ranking.

## Improvements

- The Access Analyzer false alarm no longer appears; on the version 14 data only the genuine root login remains.

- ScoutSuite-s 3,997 AWS and 48 GCP read calls no longer enter the hunt as user behaviour.

- The CIS comparison counts each section once, so it lines up with ScoutSuite.

- Advisories without a technique fell from 90 to 38.

## Mistakes and Weaknesses

- Version 14 tagged only part of its Google Cloud traffic, so its own scan calls caused a GCP alert.

- Version 14 hid ScoutSuite-s AWS activity behind the scanner-user rule and wrote AWS times in local time under a UTC heading.

- The REST-based GCP scanner was tested against simulated responses only.

- Centring is a standard correction, but it is not yet shown to improve the ranking on real advisories.

- With little real activity, the hunt runs on rules alone.

## Version 16

## Overview

The sixteenth version addressed what the version 15 results revealed: the hunt still missed most of the week in the home region, and the SecureBERT text score was following the type and length of an advisory rather than its topic.

## Contents

- Everything in version 15.


- CloudTrail read in two passes per region, write events first, so scanning tools  read can no longer crowd out account changes.

- A ScoutSuite-s unlabelled gRPC calls attributed to its runs by identity and timing.

- A Feeds that fail on refresh keep their earlier advisories, with a warning on the Threat Intelligence tab; loading demo advisories no longer removes live ones.

- SecureBERT comparing each advisory with each failing control on equal-length summaries, normalised within each feed, with the matched control recorded and a length check reported.

- A probe check that ranks hand-written relevant probes and decoys among the real advisories for each engine and exports the results.

- The root user-s last sign-in named in the root-use evidence.

- 210 tests.

## Missing

- A live SecureBERT run of the new comparison and of the probe check.

- Enough non-scanning activity in the lab accounts for the statistical hunt models.

- Expert ratings of the advisory ranking.

## Improvements

- The hunt keeps every write event in the look-back, however many read calls scanners make.

- All 24 unlabelled ScoutSuite calls in the version 15 GCP data are now set aside.

- An OTX key left out of a session no longer erases stored OTX advisories.

- The ranking can now be measured without expert ratings: TF-IDF placed 62 per cent of relevant probes in its text top 10, and every decoy at rank 192 or lower out of 239.

## Mistakes and Weaknesses

- Version 159s SecureBERT score was dominated by advisory length and source; version 16 is designed to remove that, which the length check and probe check must confirm on a live run.

- TF-IDF also shows a length bias within NVD (+0.56), which is smaller but present.

- The probe advisories were written by GUARDIAN-s author, so the probe check is a sanity check rather than an independent benchmark.


- Attributing gRPC calls to ScoutSuite by timing could also set aside a user-s own read in the same two minutes; writes are never set aside.

## Version 17

## Overview

The seventeenth version answered the version 16 results. The first live SecureBERT probe check ranked a decoy fourteenth, and the probe check itself turned out to favour engines that match words. The same run showed the lab activity hidden from the AWS hunt and the last root sign-in missed.

## Contents

- Everything in version 16.

- A probe check with lexical and paraphrased probes for every failing control and ten decoys, all checked automatically for shared vocabulary.

- Ranks are against the real feed only, before and after normalisation.

- It runs three engines, including TF-IDF through SecureBERTs pipeline.

- Evaluation runs (probe checks, length checks, tool comparisons) saved in database schema 6 and exportable; the advisory export carries a second engine.

- High priority requires the advisory to apply to the scanned stack.

- Untagged reads with the scanners keys set aside only before GUARDIANs first tagged call; the lab activity script tagged on both clouds and counted.

- Root sign-ins searched in every region; Access Analyzer checked per region; the GCP firewall check marked not applicable when Compute Engine is disabled.

- Privilege evidence restricted to write calls; an adjustable read-only limit with the reach of each capped region reported.

- A GUARDIAN-versus-ScoutSuite comparison export with a fixed rule-to-control table.

- 231 tests.

## Missing

- A SecureBERT run of the paraphrased probe set.

- Enough non-scanning AWS activity for the statistical hunt models, now expected from the lab script.


- Expert ratings of the advisory ranking.

## Improvements

- The lab activity scripts calls, and any other program using the scanners keys, are analysed rather than hidden.

- The root-use evidence finds sign-ins recorded in any region.

- The probe check separates word matching from meaning: on the version 16 data TF-IDF placed 94% of lexical probes in its top ten but 6% of paraphrased ones.

- The ScoutSuite comparison is produced by the tool instead of by hand: 36 shared checks where both flag and one explained disagreement.

## Mistakes and Weaknesses

- Version 16 hid the lab activity because untagged calls by the scanner-s keys were set aside at any time.

- Version 16 missed the root sign-in because only two regions were searched.

- Version 16 counted identity reads as permission changes.

- Version 163s probe check was biased towards word matching: its probes reused control wording and one decoy shared a control’s vocabulary.

- The probes are still written by GUARDIAN-s author, so the probe check remains a sanity check, not an independent benchmark.

- The ScoutSuite pairings are hand-written; seven are only partial matches and are marked as such.

## Version 18

## Overview

The eighteenth version worked through the v17 review backlog and a security review, and was the first to run one scripted cycle on all three clouds: preflight, baseline, scans, ScoutSuite, bursts, hunts, threat intelligence, flaws.cloud, ground truth and scorecard. The cycle ran on 3 November with every step passing. It also found a real GUARDIAN miss on AWS CloudTrail.

## Contents

- Everything in version 17.

- Google Cloud credentials state an explicit scope, so GUARDIAN works when it signs in by impersonating the read-only guardian-reader account; the ScoutSuite GCP script no longer enables an API or touches a token.

- Azure threat hunting from the Activity Log, with the same rules and exports; Azure ScoutSuite runs and a rule-to-control table taken from a real ScoutSuite results file.

- Three evidence rules that alert without a model (volume burst, failed-call burst, a new identity starting with a burst); every alert lists all rule hits and every write call with its target.

- A probe check reporting own-control match against chance, relevant-versus-decoy AUC, median decoy rank and bootstrap intervals; Precision@K is no longer reported. A SecureBERT variant (separate centring plus CSLS) was added with an ablation.

- Advisories with almost no text are marked "too little text" and get no text score.

- Misconfiguration detection rate counting only weaknesses that ScoutSuite independently confirms; flaws.cloud detection rate and MTTD on labels that cite Summit Route's post.

- Maturity Scorecard export per cloud; ingest cap raised to 300,000 events; AZ-NET-03 reads Network Watcher flow logs.

- Security: lockout survives a restart, roles checked inside the functions that act, secrets scrubbed from the database and every export, owner-only files, archive limits, web ingest limited to data/, pinned dependencies, no credential files in git.

- Scripts for preflight, the full cycle, packaging and secret scanning. 316 test functions.

## Missing

- Detection rate and MTTD for GCP and Azure: no labelled attack data yet (Stratus Red Team runs are planned by HG).

- Azure hunting cannot be measured with read-only traffic: a 120-call read burst left no record in the Activity Log, which records writes only.

- An Azure seeding script: the Azure lab resources were created by hand.

- Azure probes for the probe check; flaws.cloud beyond 21 August 2019 (15 of 20 files not read under the 300,000 cap).

## Improvements

- Every planted weakness that could be verified was detected: AWS 8 of 8, Azure 5 of 5, GCP 1 of 1 (the GCP key cannot be created under the organisation policy, and its public bucket does not exist).

- Planted bursts on AWS (145 calls) and GCP (150 calls) were caught by the new volume-burst rule; a real root console login was raised as critical.

- Azure checks that could not run or that passed on nothing now give real results; the only unknown left on any cloud is AZ-IAM-01 (Entra ID P2).

- On flaws.cloud, 12.7% of 6,257 attack episodes were detected and 70.5% of attack events fell in alerted windows; median time to detect 227 seconds.

## Mistakes and Weaknesses

- Version 17 code no longer ran against current Azure SDKs: the Azure connection test, AZ-LOG-01 and AZ-SVC-01 failed, and an empty Azure subscription earned passes.

- Version 17 labelled flaws.cloud from memory; those labels were deleted. 89% of the 300,000 events belong to attack identities, so the models' "normal" is mostly attacker behaviour.

- Version 17 shipped password hashes, the database and ScoutSuite results with key IDs in git, and exported every CloudTrail key ID unscrubbed.

- Version 18 misses a single-region CloudTrail trail outside us-east-1 (AWS-LOG-01 evidence wrong, LOG-04 and LOG-06 marked not applicable).

- Rules fire on refused calls as if they succeeded ("Service account key created" for a call the policy blocked).

- TF-IDF reaches AUC 1.0 by construction because every decoy scores zero; on paraphrased probes neither engine matches the right control clearly above chance. The SecureBERT variant was worse (paraphrased AUC 0.45), a verified negative result.

- All three high-priority advisories are threat campaigns that only name a cloud; none concerns a service in the inventory.

- The detection rate counts only what ScoutSuite also sees, so it measures GUARDIAN where the tools agree; there is still no false-positive rate.

## Version 19

## Overview

The nineteenth version answered the first full v18 cycle. That cycle had missed a CloudTrail trail, reported a refused call as a success, taken two hours over one export, and called three campaign pulses high priority. The v19 cycle ran on 3 November with every step passing and no machine pause.

## Contents

- Everything in version 18.

- CloudTrail trails read in every region from their home region; AWS-LOG-01 is "unknown" rather than "fail" when a region cannot be read and no trail was found.

- Rules on refused calls labelled "Attempted (refused)" with one step lower severity; failed console sign-ins recognised although CloudTrail gives them no error code.

- Step timing with CPU, garbage-collector, memory and wall-clock-versus-monotonic figures, uptime in the cycle log, and a warning when the machine was paused.

- High priority requires applicability of at least 0.8, a service in the inventory; naming a cloud is no longer enough.

- Azure probes for the eight failing Azure controls, and ten decoys that share security vocabulary, scored with their own AUC.

- 338 test functions.

## Missing

- Detection rate and MTTD for GCP and Azure (no labelled attack data yet).

- A deliberate reproduction of the machine pause behind the v18 slowdown. The cause was confirmed by HG (host sleep) and matches the guest's clocks, but the pause was not triggered on purpose.

- A second consecutive clean cycle.

## Improvements

- GUARDIAN and ScoutSuite now agree on every AWS CloudTrail control: AWS-LOG-01 passes on a multi-region trail homed in ap-southeast-1, AWS-LOG-04 and AWS-LOG-06 fail on it as ScoutSuite's do, and "only one tool flags" fell to zero on AWS.

- The flaws step took 100 seconds; the export ran in 35 seconds, as in both reproductions.

- High-priority advisories under SecureBERT fell from 3 (all campaign pulses that only named a cloud) to 0; the one TF-IDF high-priority advisory is about BigQuery, which the inventory contains.

- Against vocabulary-sharing decoys, SecureBERT kept an AUC of 0.83 on paraphrased probes while the word-matching engines fell to about 0.45, the first measure here on which SecureBERT clearly separates meaning from wording. On Azure it matched the right control for 5 of 8 paraphrased probes, against a chance level of 1 in 8.

## Mistakes and Weaknesses

- Version 18 reported AWS-LOG-01 as failed with "no trails" when a multi-region trail existed (a false positive), and its findings wrongly called that trail single-region.

- Version 18 reported a refused key creation as "Service account key created".

- Version 18 recorded its two-hour export as "possibly memory pressure"; the first v19 hypothesis (the garbage collector) was also wrong. The cause, confirmed by HG: host sleep. The laptop slept from about 16:44 to 18:38 Dubai time on 3 November, which pauses the virtual machine, and the guest's clocks agree.

- Recognising failed console sign-ins changed five flaws.cloud episodes from detected to not detected (791 instead of 796); a rerun with the old handling reproduces the v18 numbers exactly.

- With SecureBERT no advisory is high priority any more; one cycle cannot tell whether that is right or whether the text-score floor is now hard to reach.

- Paraphrased probes still match their own AWS and GCP controls at about chance for every engine, and all probes and decoys are written by the author.

## Version 20

## Overview

The twentieth version fixed what the second v19 cycle exposed, and added the first labelled hunting result outside flaws.cloud. That v19 cycle ran with this machine's clock 18 minutes 47 seconds slow, so AWS refused every request, and it reported those failures as passing steps. Version 20 makes such failures visible, stops the cycle where carrying on would mislead, and checks the clock against every cloud. Its cycle on 3 November passed 24 of 25 steps. The one failure was the new end-of-cycle clock check: it found the clock 58.6 minutes behind all three clouds after a pause that the older wall-clock-versus-uptime check could not see. On 4 November, after a review that fixed four more problems (episodes outside the look-back scored as misses, results carried between cycles, failed feeds reported as passing, and a benchmark too short to mean anything), two cycles were run back to back on unchanged code. The first passed every step except the clock check: the VM had been paused for about 2 hours 51 minutes, and chrony did not correct it. The second stopped at its preflight because the clock was still wrong. After HG disabled the ASUS service that was sleeping the host, two more cycles ran back to back on unchanged code and passed all 25 steps each, with the clock within 1.1 seconds of every cloud. The second exposed a new weakness: its GCP burst of 150 calls fell across a 5-minute window boundary (62 and 88 calls), so neither window reached the volume-burst rule's 100 calls and nothing alerted. Because that is a new issue, and the final reports are not built, version 20 is not final.

## Contents

- Everything in version 19.

- A new ScoutSuite folder for every cycle. A folder that already holds a report is refused, ScoutSuite cannot wait at a prompt, and a run must write a new report. The packager never overwrites a package.

- Scan, hunt and ScoutSuite steps fail when any cloud or region inside them fails, with each failure listed in the results file.

- Steps after the scan use only scans and ScoutSuite reports made during the cycle, and a failed scan is never exported again under a new name.

- The real exit code of a failed step in the log, and a cycle that stops after a failed preflight.

- A clock check against the Date header of one read-only reply from each cloud, failing beyond 60 seconds, at the start and the end of every cycle.

- Lab bursts that count authentication failures separately from deliberate refusals, judge Google calls by their HTTP status, and fail on an authentication failure.

- A labelled hunting step on HG's Stratus Red Team runs (data/stratus_labels.txt). Only techniques with both a start and an end time are scored; techniques that did not run are listed but never counted as misses.

- A CPU benchmark at the start and end of each cycle.

- 379 test functions; 445 test cases passed and 2 were skipped.

## Missing

- Detection rate and MTTD for Azure. No labelled attack could run: the Azure for Students subscription's region policy blocked all three Stratus techniques before any resource existed.

- The third GCP technique (sharing a compute snapshot), which needs billing enabled on the project.

- The final reports folder.

## Improvements

- On GCP, both labelled Stratus persistence techniques (creating an admin service account, and backdooring a service account's policy) were detected by the "IAM policy changed" rule with the Isolation Forest: 2 of 2, MTTD median 163 seconds. The result rests on two episodes that share one 5-minute window and one alert.

- A clock that drifted during the cycle was caught by the new end-of-cycle check. The clouds' own timestamps of the lab bursts show that the drift began after the bursts, so the cycle's measurements are unaffected.

- The AWS burst now reports 16 deliberate refusals and no authentication failures, where v19 cycle 2 counted 144 rejected calls as deliberate.

- Azure had enough activity windows for the statistical models to run for the first time (16 from 113 events).

- The slower second v19 cycle was traced to the whole machine running slower, not to GUARDIAN. Every CPU-bound step slowed by 1.5 to 2.8 times, network-bound steps did not, and this cycle's flaws step took 100.5 seconds again.

## Mistakes and Weaknesses

- Version 19's second cycle reported the scan and hunt steps as OK while AWS had failed. It exported cycle 1's AWS scan under a cycle 2 file name, compared all three clouds against cycle 1's ScoutSuite reports, counted 144 AWS calls rejected for the clock as "refused, as intended", logged failed steps as "exit 0" and carried on after a failed preflight.

- Version 19's pause check compared the wall clock with uptime only. A pause that stops both clocks, and is not corrected afterwards, passes it, as this cycle showed again.

- An early v18 draft of NEEDS_APPROVAL item 6 said GUARDIAN reported the scanner key as older than 90 days. No export ever showed that; AWS-IAM-08 passed every time.

- The first v20 CPU benchmark was too short (0.04 to 0.07 seconds) to mean anything; the v20 review lengthened it to about 3 seconds over five repeats.

- The host paused the VM during cycles twice, on 3 and 4 November, after the power settings had been changed. chrony, as configured, does not step the clock after a pause, so the clock stays wrong until it is stepped by hand.

- The "IAM policy changed" rule cannot tell an administrator's change from an attacker's. It also fired on HG's own lab set-up on 2 November.

- The cause of the machine-wide slowdown in v19 cycle 2 is unknown: VirtualBox shows the guest no stolen CPU time.

- ScoutSuite's exit code 200 (report written, some services unreadable) still counts as success.

- The volume-burst rule counts calls in fixed 5-minute windows aligned to the clock. A burst split across a boundary can stay under 100 calls in each window: GCP's burst in the second 4 November cycle split 62 / 88 and was not alerted. This is open for version 21.

## Version 21

## Overview

The twenty-first version fixed two weaknesses left by version 20 and added the tool that builds the final reports. W3: the "IAM policy changed" rule could not tell an administrator from an attacker; an identity HG lists as an expected administrator now gets the alert relabelled "(expected administrator)" one severity step lower, and every other identity keeps full severity. W5: a burst split across a 5-minute window boundary went unalerted; the burst rules now also count calls over any 5-minute span, with unchanged thresholds. Two cycles ran back to back on 4 November on commit 2dd76e4 with no change between them. The first passed all 25 steps. The second passed 24: the feeds step failed because AlienVault OTX returned HTTP 502. Under HG's rule that both cycles must pass every step, the final reports were not built and version 21 is not final.

## Contents

- Everything in version 20.

- An expected-administrator list in data/expected_administrators.txt (not committed). It holds one identity, HG's own Google login. Each cycle records only its entry count and SHA-256.

- Burst rules (volume, failed calls, first activity) that also test greedy non-overlapping spans of at most 5 minutes per actor. Alerts list every window the span covers.

- tools/build_final_reports.py, which builds final_reports/ only from a cycle log with no failed step, into a temporary folder that is renamed when complete, and never overwrites. The packager includes final_reports/ when it exists.

- 402 test functions; 468 test cases passed and 2 were skipped.

## Missing

- The final reports folder: the builder refuses a cycle with a failed step.

- Detection rate and MTTD for Azure (the region policy blocked every Stratus technique).

- A labelled attack under an identity that is not on the expected-administrator list. Both real GCP episodes ran under HG's own login, so the list's protection against an unlisted principal is shown only by synthetic tests.

## Improvements

- The GCP burst missed in version 20 (150 calls, 14:59:34-15:00:24 UTC, split 62 / 88) is now alerted as "150 calls within 5 minutes (across 2 windows)".

- flaws.cloud rose from 894 to 918 alerts on the same 300,000 events and 19,668 windows: 24 more evidence-rule-only alerts from bursts the fixed windows missed. Both v21 cycles gave identical flaws.cloud results.

- The two labelled GCP Stratus episodes are still detected 2 of 2 with the same MTTD (296 s and 30 s, median 163 s). Their severity is now medium, not high, because the acting identity is the expected administrator.

- The clock stayed within 1.1 seconds of every cloud at all four checks.

## Mistakes and Weaknesses

- Version 20's volume-burst rule missed bursts split across a window boundary (W5, fixed here).

- Version 20's "IAM policy changed" rule gave HG's own routine IAM changes full severity (W3, addressed here). The fix cannot tell legitimate use from theft of the same administrator's credentials; that is a structural limit of identity allowlisting, not specific to GUARDIAN.

- The premise that the Stratus attacks ran under service accounts was wrong: both ran under HG's own login. This was found before coding and is reported, not tuned around.

- GUARDIAN tries each threat feed once. A single HTTP 502 from AlienVault OTX failed cycle 2 (W6). The failure was reported correctly, and the intel step then ranked advisories from earlier stored pulses.

- The sliding spans can only add alerts; on flaws.cloud the 24 extra alerts are unlabelled bursts and may include false positives.

## Version 22

## Overview

The twenty-second version is the final one. It fixed W6, the one new issue from version 21: a single HTTP 502 from AlienVault OTX failed a cycle because each feed was tried once. A feed that answers 5xx is now retried up to twice with a short pause; a 4xx, a timeout or a network error still fails at once, and a feed that keeps answering 5xx still fails the step. Reaching two clean cycles took four attempts. The first pair failed bandit in both cycles, because the retry helper's call had no visible timeout and I had misread bandit's output before committing. The second pair was cut off when the VM restarted. The third stopped at its preflight because the restart had taken the cloud credentials with the shell. The fourth pair, on commit b8122f1 with nothing changed between cycles, passed all 25 steps twice with no new issue, and the final reports were built from its second cycle.

## Contents

- Everything in version 21.

- A retry on HTTP 5xx for every threat feed and the AbuseIPDB lookup (pauses of 2 s and 5 s), with an explicit timeout on every attempt, and the retries named in the feed's message.

- final_reports/ for AWS, GCP and Azure: 68 files, 146 MB, with INDEX.md, SHA256SUMS and a SUMMARY.md per cloud, built from logs/cycle_20261105_014916.log.

- Two formatting fixes to the report builder after the cycles: no empty "()" for a planted weakness without a reason, and every folder chmod 700.

- 411 test functions; 481 test cases passed and 2 were skipped (480 in the cycles, before the report-builder test was added).

## Missing

- Detection rate and MTTD for Azure (the region policy blocked every Stratus technique).

- A labelled attack under an identity that is not on the expected-administrator list.

- A live test of the feed retry: no feed answered 5xx during the final pair, so only the tests exercise it.

## Improvements

- Both final cycles passed every step: misconfiguration results identical (AWS 162, GCP 28, Azure 34 findings), feeds all fresh, GCP Stratus 2 of 2 with MTTD 296 s and 30 s, and flaws.cloud identical in both (918 alerts).

- The W5 sliding spans, measured on the labelled flaws.cloud data, raised detection from 791 to 811 of 6,257 episodes (0.126 to 0.130) and lowered the median MTTD from 227 to 216 seconds.

- Misconfiguration detection rate on the planted lab weaknesses: AWS 8 of 8, Azure 5 of 5, GCP 1 of 1 verified (ground truth written by the author).

- The clock stayed within 0.8 seconds of every cloud at all four checks of the final pair.

## Mistakes and Weaknesses

- Version 21 tried each threat feed once, so one transient HTTP 502 failed a cycle (W6, fixed here).

- The first v22 commit failed bandit (B113, request without a visible timeout) in both cycles of its run. I had read only the last lines of bandit's output, which are its confidence counts, and took them as clean. Bandit's exit code is now what I check.

- The cycle depends on credentials exported in the shell that starts it, so a VM restart stops every cloud step until they are restored. The preflight caught this before any cloud call.

- During the first v22 pair the VM was overloaded by the desktop's file-metadata service (load 10 to 15, swap full); the flaws step took 1565 s instead of about 113 s, with identical results.

- chrony still loses its time source near the end of cycles; the clock has not drifted, but chrony is not what keeps it right.

- The 20 extra flaws.cloud detections from W5 come with 24 extra alerts; how many of the extra alerts are false positives is not measured.

## Gantt Chart

The chart below shows when each version was packaged and how long it stood before the next one arrived. It is meant to make the pace of the project visible, including the long pause in September.


prototype

*Packaging timeline of GUARDIAN versions 1 to 13, September to October 2026. The first three versions appeared within two days, a gap of 19 days followed, and the pace then picked up from the v4 rebuild onward. Each bar runs from a version’s date to the next version’s date, and the current version is highlighted.*

Looking at the chart, the work comes in two bursts around a long pause. Versions 1 to 3 were built within two days, then nothing was packaged for 19 days. The rebuild at v4 changed that, and from 30 September onward a new version appeared every one to five days. The one long bar belongs to v11, which closed several older gaps at once. Bar lengths show time until the next version, not effort. Dates come from the zip timestamps, and v1 and v2 share a date.

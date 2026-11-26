# Lab resources, simulation and how to read the results

A fresh cloud account has almost nothing in it, so a scan of it finds almost nothing. GUARDIAN offers three
ways to get meaningful, honest results (the built-in demo data is a fourth, for presentations only). Each is labelled so real and artificial data are never confused.

| Source | What it is | Label in the dashboard |
|---|---|---|
| Real account | Your actual AWS and GCP accounts, read-only | LIVE |
| Lab resources | Small, free, clearly named resources you create in your own account with `tools/seed_aws_lab.py` and `tools/seed_gcp_lab.sh`; they are real, so scans of them are LIVE | LIVE |
| Simulation lab | Days of generated audit activity with known injected attacks, run through the same detection code | SIMULATED |

## What the scan covers

AWS (every enabled region, in parallel): root account protection and use, password policy, IAM users (MFA, key age,
unused credentials, directly attached permissions, administrator access), S3 (public access, account-level block,
versioning, access logging, HTTPS-only), CloudTrail (multi-region, validation, encryption, CloudWatch, S3 data events),
inline user policies, customer-managed KMS key rotation, security groups, default security groups, VPC flow logs, EBS
encryption, EC2 metadata settings, IAM Access Analyzer in every region (from version 17; CIS asks for every region),
and the status of GuardDuty, Security Hub and AWS Config. Root use is checked against the IAM credential report and
CloudTrail event history in every region, because AWS records a console sign-in in the region of the sign-in endpoint
used (version 16 searched only the home region and us-east-1 and missed a sign-in recorded in us-west-2).

GCP: public access in project IAM, primitive roles on service accounts and users, user-managed service-account keys,
bucket exposure, uniform access and versioning, Data Access audit logs, log export sinks, the eight CIS log-metric
and alert checks (project ownership, audit configuration, custom roles, firewall rules, routes, networks, storage
permissions and Cloud SQL changes), and firewall exposure
(firewall rules need Compute Engine; from version 17, when the Compute Engine API is not enabled the project cannot have
any, so the check is reported as "not applicable" with that reason instead of "could not evaluate").

The **Inventory** tab shows everything found and which of each cloud's own security services are switched on, with
their cost. The **Overview** tab combines posture, services, the ATT&CK threat map and the most relevant advisories.

## Cost notes

Reading the status of AWS's own security services is free. Enabling them is a decision for you: IAM Access Analyzer's
external-access analyzer is free; GuardDuty and Security Hub are free for 30 days and then billed; AWS Config is billed
per recorded item. GUARDIAN reports them as informational findings with the cost in the title, so they are visible
without pushing you to buy anything. GCP's Security Command Center Standard tier needs an organisation, which personal
projects do not have.

## The simulation lab

Threat Hunting > Simulation lab. Choose a cloud, a number of days and a random seed (the same seed always produces the
same data). It generates working-hours activity for three people, a CI pipeline and a nightly backup job, then injects
seven attacks: credential stuffing, a root login from an unknown address, a privilege-escalation chain, audit-log
tampering, a storage discovery burst, activity across many regions, and a storage-exposure change.

Detection works like this. Events are grouped into five-minute windows per identity and turned into behavioural
features, including each identity's own normal volume. An Isolation Forest (and optionally an LSTM) flags unusual
windows. A flag becomes an alert only when interpretable evidence confirms it (a burst far above that identity's normal,
failed calls, a new source address, never-before-seen actions, many regions, permission changes (write calls only from
version 17: reading identity settings, as the IAM console does, is not a change), root use), or when a
high-confidence rule matches (logging stopped, access key created, policy attached, root login). Consecutive windows
from the same identity and technique are merged into one incident. Every alert names what triggered it and is mapped to
MITRE ATT&CK.

Because the attacks are known, GUARDIAN reports how many were found, recall, precision and the number of false-alarm
alerts, and lists each attack with the model that caught it.

### Real logs: three behaviours worth knowing

- **Thin baselines.** The statistical models need at least 15 five-minute activity windows. With fewer, GUARDIAN
  does not give up: the high-confidence rules (logging stopped, access key created, policy attached or changed,
  root login, storage sharing changed) still run, and the note on screen says that only rules ran.
- **GUARDIAN's own scan, and ScoutSuite's.** A scan makes hundreds of read-only calls. GUARDIAN tags every one of
  its own calls (`GUARDIAN/19` in the user agent, on AWS and Google Cloud) and ScoutSuite names itself in its user
  agent, so both are set aside (and counted separately) and neither is reported as an attack. Anything either does
  that is not a read is still analysed, and the setting can be turned off. Running the hunt before scanning keeps the
  per-region CloudTrail limit for real activity.
- **Untagged calls with the scanner's keys.** Scans by GUARDIAN version 13 and earlier carried no tag, so untagged
  plain-SDK (Boto3) reads by the scanner user are set aside too, but from version 17 only when they come BEFORE that
  user's first tagged call in the look-back. After it, an untagged call cannot be GUARDIAN's: it is another program
  using the same keys (the lab activity script, or an attacker's boto3 tool such as Pacu run with stolen scanner keys),
  and it is analysed. Version 16 set such calls aside at any time, which hid the lab activity script's whole burst.
- **The lab activity script.** `tools/generate_lab_activity.py` tags its calls `guardian-lab-activity/19` on both clouds
  (Google Cloud through plain REST, needing only google-auth and requests). Its calls are analysed like any other
  activity, counted in the run note, and marked `lab_activity_call = 1` in the ingested-events export, so lab traffic is
  never mistaken for a real person's.
- **Busy regions.** Write events are always all read. Read-only events are read newest first up to the limit chosen on
  the Threat Hunting tab (3,000 per region by default, up to 20,000). When a region reaches it, the run note says how far
  back that region's read-only history goes, so the effective look-back is stated rather than assumed.
- **AWS's own automation.** Service-linked roles such as AWSServiceRoleForAccessAnalyzer can only be used by the AWS
  service that owns them. Turning on Access Analyzer starts a burst of its reads, which version 14 flagged; from
  version 15 these calls are always set aside and counted in the run note.
- **Fresh IAM users.** Users are read live. AWS's credential report is refreshed only every four hours, so a report-based
  scan would not see a user created a few minutes ago.

### How to read those numbers honestly

The attacks were designed by the same people who wrote the detection rules, so high scores show that the pipeline works
end to end and has not regressed. They do not measure accuracy against real attackers. Measuring that needs independent
labelled ground truth evaluated offline, and the thesis should say so.

An example of the loop this supports: the first version produced 200 alerts for 7 attacks (precision under 10 percent). Adding
the evidence requirement and per-identity baselines brought that down to a readable list. A later run showed one attack
type was missed because a Google Cloud method name was missing from the rule list, and a new-identity burst case was
added after a test exposed it. Re-run the simulation after any change to the detection logic.

## Version 18

`tools/generate_lab_activity.py` also runs on Azure (`--cloud azure`), read calls only. The Azure Activity Log does not record plain reads or user agents, so these calls are not expected to appear in it; the run note says what was read. The AWS burst is now 120 calls, so that it can exercise the volume-burst evidence rule (100 calls). Run the baseline on every cloud before any burst.

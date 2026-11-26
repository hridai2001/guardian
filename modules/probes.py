"""
GUARDIAN -- probe check: measuring the advisory ranking without expert ratings.

Precision@K needs a person to rate advisories. Until such ratings exist, the probe check gives an objective, repeatable
sanity measure. GUARDIAN writes "probe" advisories about weaknesses the scans actually found (for every failing
control that has a probe written for it) plus decoys about things no cloud account contains, scores them with each
engine alongside the real feed, and reports where they land:

  - relevant probes should rank near the top, decoys near the bottom;
  - the TEXT rank (text score only) measures the NLP engine on its own; the PRIORITY rank adds applicability.

Two sets of relevant probes are used (version 17):

  lexical      written with the failing control's own words ("S3 bucket", "console password"). An engine that
               matches words can rank these well without understanding them.
  paraphrased  the same weakness described WITHOUT any content word of the control's text (no shared word stem;
               checked automatically by vocabulary_problems()). This is the fair test of an engine that claims to
               match meaning rather than words, such as SecureBERT.

Decoys are about consumer gadgets and unrelated software, and share no word stem with any control text, failing-
control description or profile vocabulary (version 16's WordPress decoy shared "SQL" with the Cloud SQL monitoring
control, so it was not a clean decoy).

Each probe's rank is computed against the REAL advisories only (1 + the number of real advisories scoring above it),
so probes do not push each other down and every rank is out of the same number. Both the rank on the engine's raw
similarity and the rank on its final, feed-normalised text score are reported, so the effect of the normalisation
step can be seen separately from the model.

Measures reported (version 18), all objective, none needing a human rating (Precision@K is no longer reported):
  own_control_accuracy   share of relevant probes whose best-matching failing control is the control they were written
                         about, beside chance_level, the mean share of statements belonging to that control
  auc_relevant_vs_decoy  the chance that a random relevant probe gets a higher text score than a random decoy
  median decoy rank      where decoys land among the real advisories
  auc_ci_low/high, own_control_ci_low/high   95% percentile bootstrap intervals, resampling probes (and decoys) with a
                         fixed seed, so a run can be repeated exactly. With 10 decoys and at most 17 probes the intervals
                         are wide, which is the honest size of this evidence.

The probes and decoys are written by GUARDIAN's author, so this is a sanity check of the pipeline, not an
independent benchmark: an engine that cannot put a plainly relevant probe near the top is not separating topics, but
ranking probes well does not prove it ranks real advisories well. Probes are scored in memory only: they are never
saved as advisories, shown in the advisory list or written to the advisory export (their source is "PROBE"). The
results of each run are saved as an evaluation run (db.save_eval_run).
"""

import re
from statistics import median
from typing import Dict, List, Optional, Tuple

import numpy as np

BOOTSTRAP_ROUNDS = 2000
BOOTSTRAP_SEED = 18

# control_id -> (lexical probe, paraphrased probe); each probe is {"title", "text"}
PROBES: Dict[str, Dict[str, str]] = {
    "AWS-S3-01": {"title": "Threat actors mass-scan for publicly readable Amazon S3 buckets",
                  "text": "A campaign enumerates Amazon S3 buckets whose bucket policy or ACL allows public read and "
                          "downloads backups, logs and database exports. Enable S3 Block Public Access."},
    "AWS-IAM-07": {"title": "Credential stuffing against AWS console users without MFA",
                   "text": "Attackers replay leaked passwords against the AWS Management Console for IAM users that have "
                           "a console password but no multi-factor authentication device."},
    "AWS-NET-01": {"title": "Brute-force campaign against SSH and RDP exposed by EC2 security groups",
                   "text": "Botnets scan for EC2 instances whose security groups allow port 22 or 3389 from 0.0.0.0/0 "
                           "and brute-force the remote administration services."},
    "AWS-IAM-15": {"title": "Privilege escalation through IAM policies that allow every action",
                   "text": "Stolen keys for an IAM user or role with a policy allowing Action * on Resource * give the "
                           "attacker full administrator control of the AWS account."},
    "AWS-IAM-06": {"title": "Phishing campaign targets AWS root user credentials",
                   "text": "Phishing pages imitate the AWS sign-in page to capture the root user password of accounts "
                           "where the root user is still used for daily administration."},
    "AWS-IAM-14": {"title": "Root accounts protected only by app-based MFA targeted by SIM-swap and phishing kits",
                   "text": "Real-time phishing kits relay one-time codes from virtual MFA apps to take over AWS root "
                           "users; hardware security keys resist this attack."},
    "AWS-NET-02": {"title": "Lateral movement through permissive default security groups in Amazon VPC",
                   "text": "Instances left in the default VPC security group, which allows all traffic between members, "
                           "let an attacker move from one compromised instance to the rest."},
    "AWS-EBS-01": {"title": "Unencrypted EBS snapshots shared by mistake expose customer data",
                   "text": "Researchers found public snapshots of unencrypted Amazon EBS volumes; regions without EBS "
                           "encryption by default produce such volumes silently."},
    "AWS-KMS-01": {"title": "Long-lived AWS KMS keys without rotation increase exposure after key compromise",
                   "text": "Customer managed KMS keys with automatic rotation disabled keep the same key material "
                           "indefinitely, widening the window after a compromise."},
    "AWS-NET-03": {"title": "Undetected exfiltration from Amazon VPCs without flow logs",
                   "text": "Without VPC flow logs, data theft and command-and-control traffic leaving EC2 networks leaves "
                           "no network record to investigate."},
    "AWS-S3-05": {"title": "Interception of Amazon S3 traffic sent over plain HTTP",
                  "text": "Clients reaching Amazon S3 buckets over HTTP instead of HTTPS expose objects and credentials to "
                          "interception; bucket policies should deny requests without TLS."},
    "AWS-IAM-03": {"title": "Password spraying succeeds against AWS accounts with a short minimum password length",
                   "text": "Password spraying with common short passwords succeeds where the IAM password policy does "
                           "not require at least 14 characters."},
    "AWS-LOG-05": {"title": "Unrecorded configuration changes hide attacker persistence when AWS Config is off",
                   "text": "Without AWS Config recording, attackers' changes to security groups, roles and buckets leave "
                           "no configuration history to investigate."},
    "GCP-IAM-02": {"title": "Attackers abuse Google Cloud service accounts holding the Editor role",
                   "text": "A leaked token for a GCP service account with roles/editor lets attackers create resources, "
                           "read data and pivot across the whole project."},
    "GCP-IAM-06": {"title": "Basic Owner and Editor roles in Google Cloud projects abused after account takeover",
                   "text": "Compromised users holding basic roles such as roles/owner or roles/editor give attackers "
                           "broad permissions across every Google Cloud service in the project."},
    "GCP-MON-01": {"title": "Project ownership changes in Google Cloud go unnoticed without log-based alerts",
                   "text": "Attackers add an external Owner to a GCP project; without a log-based metric and alert policy "
                           "for IAM ownership changes, nobody is notified."},
    "GCP-LOG-02": {"title": "Attackers delete Google Cloud audit evidence that was never exported",
                   "text": "Cloud Logging entries kept only in the project's own buckets can be lost; without a log sink "
                           "exporting all entries, investigators have nothing to rebuild the intrusion from."},
}

PROBES.update({
    # ---- Azure (version 19), written with each control's own words
    "AZ-NET-01": {"title": "Botnets brute-force SSH on Azure virtual machines behind NSGs open to the internet",
                  "text": "Attackers scan for Network Security Groups that allow SSH on port 22 from the internet and brute-force "
                          "the exposed Azure virtual machines."},
    "AZ-NET-02": {"title": "Botnets brute-force RDP on Azure virtual machines behind NSGs open to the internet",
                  "text": "Attackers scan for Network Security Groups that allow RDP on port 3389 from the internet and "
                          "brute-force the exposed Azure virtual machines."},
    "AZ-NET-03": {"title": "Intrusions go uninvestigated where Azure NSG flow logs are not captured",
                  "text": "Without Network Security Group flow logs, traffic to and from Azure resources leaves no record for "
                          "responders to investigate."},
    "AZ-STO-01": {"title": "Mass scanning finds Azure storage accounts that allow public blob access",
                  "text": "Attackers enumerate Azure Storage accounts and containers that allow anonymous public blob access "
                          "and download the exposed files."},
    "AZ-STO-02": {"title": "Azure storage traffic intercepted where secure transfer (HTTPS) is not required",
                  "text": "Storage accounts that do not require secure transfer accept plain HTTP requests, exposing data and "
                          "shared access signatures to interception."},
    "AZ-STO-04": {"title": "Ransomware deletes Azure blobs that have no soft delete to recover them",
                  "text": "Attackers delete blobs in storage accounts where blob soft delete is disabled, leaving no way to "
                          "recover the data."},
    "AZ-LOG-01": {"title": "Attackers act unseen when the Azure Activity Log is not exported",
                  "text": "Without exporting the Azure Monitor Activity Log to a workspace or storage account, an intruder's "
                          "administrative changes leave no lasting record."},
    "AZ-SVC-01": {"title": "Threats missed in subscriptions where Microsoft Defender for Cloud plans are off",
                  "text": "Microsoft Defender for Cloud plans that are not set to On leave workloads without threat detection "
                          "or alerts."},
})

PARAPHRASES: Dict[str, Dict[str, str]] = {
    "AWS-S3-01": {"title": "Anonymous readers drain Amazon object storage of backups",
                  "text": "Crawlers sweep Amazon object storage containers that permit anonymous reading, then download "
                          "backups, logs and database dumps left there."},
    "AWS-IAM-07": {"title": "Stolen sign-in secrets reused against Amazon portal logins without a second factor",
                   "text": "Leaked sign-in secrets are replayed against Amazon web portal accounts lacking a second "
                           "factor."},
    "AWS-NET-01": {"title": "Botnets guess logins on SSH and RDP reachable from anywhere on EC2 machines",
                   "text": "Botnets sweep cloud virtual machines whose inbound rules let anyone reach SSH or RDP from "
                           "anywhere, then guess logins for remote shells and desktops."},
    "AWS-IAM-15": {"title": "Stolen keys with unlimited wildcard rights hand thieves the whole Amazon account",
                   "text": "Thieves holding keys for an Amazon identity granted every action on every resource take total "
                           "control of the account and erase evidence."},
    "AWS-IAM-06": {"title": "Phishing kits target the all-powerful owner identity of Amazon tenants that handles daily "
                            "chores",
                   "text": "Phishing pages imitate the Amazon sign-in screen to capture the owner credentials of "
                           "organisations whose top-level identity still performs routine chores."},
    "AWS-IAM-14": {"title": "Relay kits defeat app-based one-time codes protecting Amazon owner logins",
                   "text": "Real-time relay kits forward one-time codes from authenticator phone apps, taking over the "
                           "top-level Amazon owner login; physical security keys resist this."},
    "AWS-NET-02": {"title": "Intruders hop between EC2 machines through the built-in shared firewall set",
                   "text": "After breaching one virtual machine, intruders hop to neighbours because the built-in firewall "
                           "set shared by every machine in the network lets members talk freely."},
    "AWS-EBS-01": {"title": "Plain-text Amazon block storage snapshots leak customer records",
                   "text": "Researchers found publicly shared snapshots of Amazon block storage disks stored in plain form, "
                           "exposing customer records; regions not set to scramble new disks create such disks "
                           "silently."},
    "AWS-KMS-01": {"title": "Never-changing Amazon cipher material prolongs exposure after a leak",
                   "text": "Cryptographic material that never changes widens the damage after a leak: everything ever "
                           "protected with it stays readable to whoever obtained it."},
    "AWS-NET-03": {"title": "Amazon private networks without connection records hide data theft",
                   "text": "Data theft and remote-control beacons leaving Amazon private networks go unrecorded when no "
                           "per-connection traffic record is kept."},
    "AWS-S3-05": {"title": "Eavesdroppers read unencrypted transfers to Amazon object storage",
                  "text": "Requests to Amazon object storage sent unencrypted over the web can be read and altered by "
                          "anyone on the path, exposing files and signatures."},
    "AWS-IAM-03": {"title": "Spraying campaigns crack short Amazon sign-in secrets",
                   "text": "Spraying campaigns try a few common short secrets against every Amazon sign-in name; short "
                           "secrets fall quickly to guessing."},
    "AWS-LOG-05": {"title": "Amazon tenants with no resource history let attackers alter settings unseen",
                   "text": "Attackers quietly alter firewalls, identities and storage settings in Amazon tenants that keep "
                           "no history of resource settings, so investigators cannot tell what changed."},
    "GCP-IAM-02": {"title": "Leaked Google Cloud workload identity tokens with project-wide write rights abused",
                   "text": "A leaked token for a Google Cloud workload identity with project-wide write rights lets "
                           "attackers create machines, read data and pivot across the whole project."},
    "GCP-IAM-06": {"title": "Coarse legacy permission bundles in Google Cloud projects amplify account takeovers",
                   "text": "Taken-over Google Cloud logins carrying coarse legacy permission bundles give intruders "
                           "sweeping rights over every product in the project."},
    "GCP-MON-01": {"title": "Silent takeover: outsiders added as Google Cloud administrators go unnoticed",
                   "text": "Attackers quietly add an outside administrator to a Google Cloud workspace; without a "
                           "notification wired to that event, nobody finds out for weeks."},
    "GCP-LOG-02": {"title": "Intruders wipe Google Cloud audit evidence that was never copied elsewhere",
                   "text": "Audit evidence kept only inside the compromised Google Cloud tenant is wiped by intruders; with "
                           "no copy shipped elsewhere, investigators cannot rebuild the intrusion."},
}

PARAPHRASES.update({
    # ---- Azure (version 19), sharing no word stem with the control's text, its scan description or "Azure"
    "AZ-NET-01": {"title": "Remote shell logins on Microsoft-hosted machines exposed to anyone, anywhere",
                  "text": "Botnets sweep Microsoft-hosted virtual machines whose inbound rules let any address reach the remote "
                          "shell port, then guess passwords."},
    "AZ-NET-02": {"title": "Remote desktop logins on Microsoft-hosted machines exposed to anyone, anywhere",
                  "text": "Botnets sweep Microsoft-hosted virtual machines whose inbound rules let any address reach the remote "
                          "desktop port, then guess passwords."},
    "AZ-NET-03": {"title": "No per-connection traffic records kept on Microsoft-hosted virtual subnets",
                  "text": "When no record of each connection is kept, responders cannot tell which machines talked to an "
                          "intruder's server or how much data left."},
    "AZ-STO-01": {"title": "Anonymous readers download files from Microsoft-hosted object containers",
                  "text": "Crawlers find Microsoft-hosted file containers that anyone may read without signing in, then copy "
                          "backups and documents."},
    "AZ-STO-02": {"title": "Eavesdroppers read unencrypted web traffic to Microsoft-hosted file services",
                  "text": "Clients may reach Microsoft-hosted file services over plain, unencrypted web connections, so files "
                          "and signed links can be read on the path."},
    "AZ-STO-04": {"title": "Ransomware wipes Microsoft-hosted files with no recycle bin to restore them",
                  "text": "Intruders erase objects in Microsoft-hosted file services that keep no recoverable copy of removed "
                          "items, so nothing can be brought back."},
    "AZ-LOG-01": {"title": "Administrative changes by intruders vanish from Microsoft-hosted tenants after 90 days",
                  "text": "When the tenant's record of management operations is kept only for its default 90 days and never "
                          "copied elsewhere, investigators find no trace of the intruder's changes."},
    "AZ-SVC-01": {"title": "Workloads on a big vendor's hosting platform run with no built-in threat protection switched on",
                  "text": "Paid detection tiers for virtual machines, databases and storage are left at the free level, so "
                          "suspicious behaviour raises no alert."},
})

DECOYS: List[Dict[str, str]] = [
    {"title": "Overflow in Contoso SmartFridge firmware lets nearby strangers reboot the appliance",
     "text": "A crafted UPnP packet overflows a buffer in the Contoso SmartFridge 2 firmware and restarts the kitchen "
             "appliance."},
    {"title": "Banking trojan spreads through fake Android flashlight apps",
     "text": "A mobile banking trojan distributed as flashlight apps steals SMS one-time codes on Android phones."},
    {"title": "Pacemaker programming wands accept unsigned firmware over Bluetooth",
     "text": "Medical programming wands from a fictional vendor accept unsigned updates over Bluetooth Low Energy."},
    {"title": "Cheat tool for a racing game bundles a cryptocurrency miner",
     "text": "A popular cheat tool for an online racing game silently adds a cryptocurrency miner on gamers' PCs."},
    {"title": "Smart doorbell broadcasts the household Wi-Fi passphrase during pairing",
     "text": "During pairing, a budget smart doorbell broadcasts the household Wi-Fi passphrase in clear text over "
             "Bluetooth."},
    {"title": "Legacy printer driver flaw lets a signed-in employee gain SYSTEM rights on Windows desktops",
     "text": "A flaw in a legacy printer driver for Windows desktops lets a signed-in employee gain SYSTEM rights."},
    {"title": "Card skimmer hides in a restaurant ordering widget",
     "text": "A card skimmer injected into a restaurant ordering widget copies shoppers' card numbers at checkout."},
    {"title": "Fitness watch companion software leaks jogging paths",
     "text": "A fitness watch companion program uploads jogging paths to an unauthenticated endpoint, revealing home "
             "locations."},
    {"title": "Fake supplier invoices deliver an information stealer to dental practices",
     "text": "Emails posing as supplier invoices deliver an information stealer to small dental practices."},
    {"title": "Hobby drone firmware accepts forged satellite positioning signals",
     "text": "A hobby drone accepts forged satellite positioning signals and can be steered off course."},
]

# Version 19: decoys that DO share security vocabulary (password, encryption, access, MFA ...) but concern no cloud at all.
# All ten DECOYS above score exactly 0 under TF-IDF because they share no word with the controls, so any word-matching engine
# separated them perfectly (AUC 1.0) and the AUC said nothing about it. These test whether an engine matches the topic.
VOCAB_DECOYS: List[Dict[str, str]] = [
    {"title": "Home router stores its admin password in plain text",
     "text": "A consumer router keeps the administrator password unencrypted in its configuration backup, which any device on "
             "the household network can download."},
    {"title": "Hospital badge readers accept cloned access cards",
     "text": "Badge readers at a hospital accept copied access cards, letting intruders open doors to restricted wards."},
    {"title": "Shop tills send card data without encryption across the store network",
     "text": "Point-of-sale terminals transmit card numbers without encryption over the internal store network, exposing them "
             "to anyone on it."},
    {"title": "Factory controllers expose an unauthenticated management port",
     "text": "Industrial controllers expose a management port with no authentication to the plant network, allowing remote "
             "changes to machine settings."},
    {"title": "Smart TV app writes viewers' credentials to a public debug file",
     "text": "A television streaming app logs account credentials to a world-readable debug file on the device."},
    {"title": "Ransomware gang encrypts a school district's file server backups",
     "text": "A ransomware group encrypts the backups on a school district's on-premises file server and demands payment."},
    {"title": "Phishing kit relays MFA codes from online banking customers",
     "text": "A phishing kit relays one-time MFA codes from bank customers in real time to take over their accounts."},
    {"title": "Printer firmware allows privilege escalation through a hidden service menu",
     "text": "A hidden service menu in office printer firmware allows privilege escalation to a full administrator shell."},
    {"title": "Fitness app exposes users' location history through a key left in its code",
     "text": "A fitness tracking app ships with a hard-coded key that exposes every user's location history."},
    {"title": "Payroll software keeps former employees' accounts active for months",
     "text": "Payroll software leaves departed employees' login accounts and passwords active for months after they leave."},
]

PROVIDER_STEMS = {"aws", "amazo", "googl", "gcp", "azure", "micro", "cloud", "entra"}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SETS = ("lexical", "paraphrased")


# ------------------------------------------------------------------ vocabulary checks

def _stems(text: str) -> set:
    """Content-word stems: lower-case words of 2+ characters, English stop words removed, cut to their first five
    characters, so "public"/"publicly" or "access"/"accessible" count as the same word."""
    from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS
    return {w[:5] for w in re.findall(r"[a-z0-9]+", (text or "").lower())
            if len(w) >= 2 and w not in ENGLISH_STOP_WORDS}


def control_vocabulary(control_id: str, descriptions: Dict[str, List[str]] = None) -> set:
    """Stems of everything an engine can see about a control: its check text, its failing descriptions and the cloud
    prefix that profile_parts() adds ("AWS: ...")."""
    from modules.cis_scanner import CHECK_TEXT
    cloud = {"AZ": "Azure"}.get(control_id.split("-")[0], control_id.split("-")[0])      # the "Azure: ..." prefix
    texts = [CHECK_TEXT.get(control_id, ""), cloud] + list((descriptions or {}).get(control_id, []))
    return set().union(*(_stems(t) for t in texts))


def vocabulary_problems(descriptions: Dict[str, List[str]] = None) -> List[str]:
    """Every word a paraphrased probe shares with its own control, and every word a decoy shares with any control's
    text or with the profile vocabulary. Empty when the probe sets are clean (a test asserts this)."""
    from modules.cis_scanner import CHECK_TEXT
    from modules.threat_intel import CLOUD_TERMS, DOMAIN_TERMS
    problems = []
    for cid, p in PARAPHRASES.items():
        shared = _stems(p["title"] + " " + p["text"]) & control_vocabulary(cid, descriptions)
        if shared:
            problems.append(f"paraphrase {cid} shares {sorted(shared)}")
    every = set().union(*(control_vocabulary(c, descriptions) for c in CHECK_TEXT))
    every |= set().union(*(_stems(t) for t in list(CLOUD_TERMS.values()) + list(DOMAIN_TERMS.values())))
    for i, d in enumerate(DECOYS, start=1):
        shared = _stems(d["title"] + " " + d["text"]) & every
        if shared:
            problems.append(f"decoy {i} shares {sorted(shared)}")
    for i, d in enumerate(VOCAB_DECOYS, start=1):
        words = _stems(d["title"] + " " + d["text"])
        if len(words & every) < 2:
            problems.append(f"vocabulary decoy {i} shares fewer than two words with the controls")
        if words & PROVIDER_STEMS:
            problems.append(f"vocabulary decoy {i} names a cloud provider: {sorted(words & PROVIDER_STEMS)}")
    return problems


# ------------------------------------------------------------------ building and evaluating

def build_probes(findings: List[dict]) -> List[dict]:
    """Probe advisories for every failing control that has one (most severe first), in both sets, then the decoys.
    Each carries kind ('relevant' or 'decoy'), probe_set ('lexical', 'paraphrased' or 'decoy') and, for relevant
    ones, the control it is about."""
    failing = {}
    for f in findings:
        if f["status"] == "fail" and f["control_id"] in PROBES:
            cur = failing.get(f["control_id"])
            if cur is None or SEV_RANK.get(f["severity"], 9) < SEV_RANK.get(cur, 9):
                failing[f["control_id"]] = f["severity"]
    chosen = sorted(failing, key=lambda c: (SEV_RANK.get(failing[c], 9), c))
    out = []
    for name, table in (("lexical", PROBES), ("paraphrased", PARAPHRASES)):
        tag = "" if name == "lexical" else ":para"
        out += [{"advisory_id": f"PROBE:{c}{tag}", "source": "PROBE", "mitre_technique": "-", "url": "", "published": "",
                 "kind": "relevant", "probe_set": name, "control_id": c, **table[c]} for c in chosen]
    out += [{"advisory_id": f"PROBE:decoy{i + 1}", "source": "PROBE", "mitre_technique": "-", "url": "", "published": "",
             "kind": "decoy", "probe_set": "decoy", "control_id": "", **d} for i, d in enumerate(DECOYS)]
    out += [{"advisory_id": f"PROBE:vdecoy{i + 1}", "source": "PROBE", "mitre_technique": "-", "url": "", "published": "",
             "kind": "decoy-vocab", "probe_set": "decoy-vocab", "control_id": "", **d} for i, d in enumerate(VOCAB_DECOYS)]
    return out


def as_advisories(probes: List[dict]) -> List[dict]:
    """The probes in advisory form (the bookkeeping keys removed), ready to be scored with the real feed."""
    return [{k: v for k, v in p.items() if k not in ("kind", "control_id", "probe_set")} for p in probes]


def _rank(value: float, real_values: List[float]) -> int:
    """1 + the number of real advisories scoring strictly above value (ties go in the probe's favour)."""
    return 1 + sum(1 for v in real_values if v > value)


def statement_controls(findings: List[dict]) -> Dict[str, str]:
    """{profile statement ("AWS: ...", as in threat_intel.profile_parts): the control it describes}."""
    return {f"{f['cloud']}: {f['description']}": f["control_id"] for f in findings if f["status"] == "fail"}


def auc(relevant: List[float], decoys: List[float]) -> Optional[float]:
    """Probability that a random relevant score beats a random decoy score (ties count one half)."""
    if not relevant or not decoys:
        return None
    r, d = np.asarray(relevant, float)[:, None], np.asarray(decoys, float)[None, :]
    return float(((r > d) + 0.5 * (r == d)).mean())


def _interval(values: List[float]) -> Tuple[Optional[float], Optional[float]]:
    if not values:
        return None, None
    return round(float(np.percentile(values, 2.5)), 3), round(float(np.percentile(values, 97.5)), 3)


def bootstrap_auc(relevant: List[float], decoys: List[float], rounds: int = BOOTSTRAP_ROUNDS) -> Tuple:
    """(low, high) 95% percentile interval, resampling relevant probes and decoys independently."""
    if not relevant or not decoys:
        return None, None
    rng = np.random.default_rng(BOOTSTRAP_SEED)
    r, d = np.asarray(relevant, float), np.asarray(decoys, float)
    return _interval([auc(list(rng.choice(r, len(r))), list(rng.choice(d, len(d)))) for _ in range(rounds)])


def bootstrap_share(hits: List[int], rounds: int = BOOTSTRAP_ROUNDS) -> Tuple:
    """(low, high) 95% percentile interval of a share."""
    if not hits:
        return None, None
    rng = np.random.default_rng(BOOTSTRAP_SEED)
    h = np.asarray(hits, float)
    return _interval([float(rng.choice(h, len(h)).mean()) for _ in range(rounds)])


def auc_gain(new_rows: List[dict], base_rows: List[dict], probe_set: str, rounds: int = BOOTSTRAP_ROUNDS) -> Dict:
    """Whether engine `new` separates relevant probes from decoys better than engine `base` on one probe set. A paired
    bootstrap: each round draws the same probes and decoys for both engines. clear_gain = the 95% interval of the AUC
    difference lies wholly above 0, the rule for changing the default ranking."""
    def scores(rows):
        rel = {r["probe"]: r["text_score"] for r in rows if r["probe_set"] == probe_set}
        dec = {r["probe"]: r["text_score"] for r in rows if r["kind"] == "decoy"}
        return rel, dec
    new_r, new_d = scores(new_rows)
    base_r, base_d = scores(base_rows)
    ids_r, ids_d = sorted(set(new_r) & set(base_r)), sorted(set(new_d) & set(base_d))
    if not ids_r or not ids_d:
        return {"probe_set": probe_set, "auc_gain": None, "ci_low": None, "ci_high": None, "clear_gain": False}
    rng = np.random.default_rng(BOOTSTRAP_SEED)
    diffs = []
    for _ in range(rounds):
        pick_r, pick_d = rng.choice(ids_r, len(ids_r)), rng.choice(ids_d, len(ids_d))
        diffs.append(auc([new_r[i] for i in pick_r], [new_d[i] for i in pick_d])
                     - auc([base_r[i] for i in pick_r], [base_d[i] for i in pick_d]))
    low, high = _interval(diffs)
    point = auc([new_r[i] for i in ids_r], [new_d[i] for i in ids_d]) - auc([base_r[i] for i in ids_r], [base_d[i] for i in ids_d])
    return {"probe_set": probe_set, "auc_gain": round(point, 3), "ci_low": low, "ci_high": high, "clear_gain": low > 0}


def evaluate(scored: list, probes: List[dict], engine: str, statements: Dict[str, str] = None) -> Dict:
    """Where each probe landed in one engine's output. scored holds every real advisory plus the probes, after
    prioritise(). Ranks are 1-based against the real advisories only, out of (real advisories + 1):
      text_rank      by the engine's final text score (after any per-feed normalisation)
      raw_text_rank  by the engine's raw similarity (before normalisation; the same order for plain TF-IDF)
      priority_rank  by priority (text score combined with applicability)
    statements (statement_controls()) lets the own-control match be measured; engines that do not match a single
    statement (plain TF-IDF) report it as blank. Real advisories with too little text have no text score and are left
    out of the text ranks."""
    probe_ids = {p["advisory_id"] for p in probes}
    real = [s for s in scored if s.advisory_id not in probe_ids]
    by_id = {s.advisory_id: s for s in scored}
    real_text = [s.text_score for s in real if s.text_score is not None]
    real_raw = [s.similarity for s in real]
    real_prio = [s.relevance for s in real]
    rows = []
    for p in probes:
        s = by_id.get(p["advisory_id"])
        if s is None:
            continue
        rows.append({"engine": engine, "probe": p["advisory_id"], "probe_set": p["probe_set"], "kind": p["kind"],
                     "control_id": p["control_id"], "title": p["title"],
                     "text_rank": _rank(s.text_score, real_text), "raw_text_rank": _rank(s.similarity, real_raw),
                     "priority_rank": _rank(s.relevance, real_prio), "out_of": len(real) + 1,
                     "text_score": s.text_score, "matched_finding": s.extra.get("matched_finding", ""),
                     "own_control_match": _own_match(p, s, statements)})
    decoys = [r for r in rows if r["kind"] == "decoy"]
    vocab = [r for r in rows if r["kind"] == "decoy-vocab"]
    summaries = []
    for name in SETS:
        rel = [r for r in rows if r["probe_set"] == name]
        sm = _summary(engine, name, rel, decoys, len(real) + 1, statements)
        rel_scores, v_scores = [r["text_score"] for r in rel], [r["text_score"] for r in vocab]
        value = auc(rel_scores, v_scores)
        low, high = bootstrap_auc(rel_scores, v_scores)
        v_ranks = [r["text_rank"] for r in vocab]
        sm.update({"vocab_decoys": len(vocab), "auc_vs_vocab_decoys": round(value, 3) if value is not None else None,
                   "auc_vs_vocab_ci_low": low, "auc_vs_vocab_ci_high": high,
                   "median_vocab_decoy_text_rank": median(v_ranks) if v_ranks else None,
                   "best_vocab_decoy_text_rank": min(v_ranks) if v_ranks else None})
        summaries.append(sm)
    return {"rows": rows, "summary": summaries}


def _own_match(probe: dict, s, statements: Optional[Dict[str, str]]):
    """1 or 0 for a relevant probe; '' for a decoy, or where the engine matched no single statement."""
    found = s.extra.get("matched_finding", "")
    if probe["kind"] != "relevant" or not statements or found not in statements:
        return ""
    return int(statements[found] == probe["control_id"])


def _mrr(ranks: List[int]) -> Optional[float]:
    return round(sum(1 / r for r in ranks) / len(ranks), 3) if ranks else None


def _recall10(ranks: List[int]) -> Optional[float]:
    return round(sum(r <= 10 for r in ranks) / len(ranks), 2) if ranks else None


def _summary(engine: str, probe_set: str, rel: List[dict], decoys: List[dict], out_of: int,
             statements: Dict[str, str] = None) -> Dict:
    t, raw, pr = [r["text_rank"] for r in rel], [r["raw_text_rank"] for r in rel], [r["priority_rank"] for r in rel]
    dt, draw = [r["text_rank"] for r in decoys], [r["raw_text_rank"] for r in decoys]
    rel_scores, dec_scores = [r["text_score"] for r in rel], [r["text_score"] for r in decoys]
    hits = [r["own_control_match"] for r in rel if r["own_control_match"] != ""]
    chance = None
    if hits and statements:
        total = len(statements)
        chance = round(sum(sum(1 for c in statements.values() if c == r["control_id"]) / total for r in rel) / len(rel), 3)
    value = auc(rel_scores, dec_scores)
    auc_low, auc_high = bootstrap_auc(rel_scores, dec_scores)
    own_low, own_high = bootstrap_share(hits)
    return {
        "own_control_accuracy": round(sum(hits) / len(hits), 3) if hits else None, "chance_level": chance,
        "own_control_ci_low": own_low, "own_control_ci_high": own_high,
        "auc_relevant_vs_decoy": round(value, 3) if value is not None else None,
        "auc_ci_low": auc_low, "auc_ci_high": auc_high,
        "engine": engine, "probe_set": probe_set, "relevant_probes": len(rel), "decoys": len(decoys), "out_of": out_of,
        "text_mrr": _mrr(t), "text_recall_at_10": _recall10(t), "median_relevant_text_rank": median(t) if t else None,
        "raw_text_mrr": _mrr(raw), "raw_text_recall_at_10": _recall10(raw),
        "priority_recall_at_10": _recall10(pr),
        "best_decoy_text_rank": min(dt) if dt else None, "median_decoy_text_rank": median(dt) if dt else None,
        "best_decoy_raw_text_rank": min(draw) if draw else None,
        # how many relevant probes beat the best-placed decoy: 1.0 = every relevant probe ranks above every decoy
        "relevant_above_all_decoys": round(sum(x < min(dt) for x in t) / len(t), 2) if (t and dt) else None,
    }


PROBE_FIELDS = ["engine", "probe_set", "probe", "kind", "control_id", "title", "text_rank", "raw_text_rank",
                "priority_rank", "out_of", "text_score", "matched_finding", "own_control_match"]
GAIN_FIELDS = ["engine", "baseline", "probe_set", "auc_gain", "ci_low", "ci_high", "clear_gain"]
SUMMARY_FIELDS = ["engine", "probe_set", "relevant_probes", "decoys", "out_of", "own_control_accuracy", "chance_level",
                  "own_control_ci_low", "own_control_ci_high", "auc_relevant_vs_decoy", "auc_ci_low", "auc_ci_high",
                  "vocab_decoys", "auc_vs_vocab_decoys", "auc_vs_vocab_ci_low", "auc_vs_vocab_ci_high",
                  "median_vocab_decoy_text_rank", "best_vocab_decoy_text_rank",
                  "text_mrr", "text_recall_at_10",
                  "median_relevant_text_rank", "raw_text_mrr", "raw_text_recall_at_10", "priority_recall_at_10",
                  "best_decoy_text_rank", "median_decoy_text_rank", "best_decoy_raw_text_rank",
                  "relevant_above_all_decoys"]

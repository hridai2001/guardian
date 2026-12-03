"""
GUARDIAN -- side-by-side comparison with ScoutSuite, an independent open-source tool (the primary outcome:
misconfiguration visibility against ScoutSuite).

ScoutSuite writes its results as a JavaScript file (scoutsuite-results/scoutsuite_results_<provider>-<account>.js:
"scoutsuite_results =" followed by JSON). For every rule it records how many items it checked and which items it
flagged. This module reads that file, pairs each ScoutSuite rule with the GUARDIAN control that checks the same thing
(the fixed table SCOUTSUITE_MAP below, written by hand from both tools' rule definitions so it can be cited and
reviewed), and writes one row per topic:

  agreement   both flag | both clean | GUARDIAN only flags | ScoutSuite only flags | nothing to check |
              GUARDIAN unknown | not checked by ScoutSuite |
              not checked by GUARDIAN: ScoutSuite flagged | not checked by GUARDIAN: ScoutSuite found nothing
  match       equivalent (same question) or partial (overlapping but not identical; the note says how)

Counts are given for both tools but are often in different units, which the note states (ScoutSuite counts subnets
where GUARDIAN counts VPCs, and counts a log metric and its alert separately). Agreement is decided on whether each
tool flagged anything, not on equal counts. A ScoutSuite flagged item is reduced to the resource it belongs to using
the rule's own display path, so several flagged attributes of one bucket count once.
"""

import glob
import json
import os
from typing import Dict, List, Optional, Tuple

# GUARDIAN control -> (ScoutSuite rules, match, note)
SCOUTSUITE_MAP: Dict[str, Tuple[Tuple[str, ...], str, str]] = {
    # ---- AWS
    "AWS-IAM-01": (("iam-root-account-with-active-keys",), "equivalent", ""),
    "AWS-IAM-02": (("iam-root-account-no-mfa",), "equivalent", ""),
    "AWS-IAM-14": (("iam-root-account-no-hardware-mfa",), "equivalent", ""),
    "AWS-IAM-06": (("iam-root-account-used-recently",), "equivalent",
                   "ScoutSuite reads the credential report only; GUARDIAN also reads CloudTrail event history"),
    "AWS-IAM-03": (("iam-password-policy-minimum-length",), "equivalent", ""),
    "AWS-IAM-04": (("iam-password-policy-reuse-enabled",), "equivalent", ""),
    "AWS-IAM-05": (("iam-password-policy-no-expiration", "iam-password-policy-expiration-threshold"), "equivalent",
                   "ScoutSuite splits this into two rules on the same password policy"),
    "AWS-IAM-07": (("iam-user-without-mfa",), "equivalent", ""),
    "AWS-IAM-08": (("iam-user-no-Active-key-rotation",), "equivalent", ""),
    "AWS-IAM-09": (("iam-unused-credentials-not-disabled",), "equivalent", ""),
    "AWS-IAM-13": (("iam-user-with-inline-policies",), "equivalent", ""),
    "AWS-IAM-15": (("iam-managed-policy-allows-full-privileges",), "equivalent", ""),
    "AWS-IAM-16": (("iam-group-with-no-users",), "equivalent", ""),
    "AWS-S3-01": (("s3-bucket-world-Get-policy", "s3-bucket-world-List-policy", "s3-bucket-world-policy-star",
                   "s3-bucket-AllUsers-read", "s3-bucket-AuthenticatedUsers-read"), "partial",
                  "ScoutSuite reads bucket policy and ACL grants; GUARDIAN uses AWS's own public-status evaluation, "
                  "which also accounts for Block Public Access"),
    "AWS-S3-03": (("s3-bucket-no-versioning",), "equivalent", ""),
    "AWS-S3-04": (("s3-bucket-no-logging",), "equivalent", ""),
    "AWS-S3-05": (("s3-bucket-allowing-cleartext",), "equivalent", ""),
    "AWS-S3-06": (("s3-bucket-no-mfa-delete",), "equivalent", ""),
    "AWS-LOG-01": (("cloudtrail-no-logging", "cloudtrail-not-configured"), "partial",
                   "ScoutSuite checks trails region by region; GUARDIAN asks for one multi-region trail that is logging"),
    "AWS-LOG-02": (("cloudtrail-no-log-file-validation",), "equivalent", ""),
    "AWS-LOG-03": (("cloudtrail-no-encryption-with-kms",), "equivalent", ""),
    "AWS-LOG-04": (("cloudtrail-no-cloudwatch-integration",), "equivalent", ""),
    "AWS-LOG-05": (("config-recorder-not-configured",), "partial",
                   "ScoutSuite counts every region; GUARDIAN reports the account once"),
    "AWS-LOG-06": (("cloudtrail-no-data-logging", "cloudtrail-partial-data-logging"), "equivalent", ""),
    "AWS-NET-01": (("ec2-security-group-opens-SSH-port-to-all", "ec2-security-group-opens-RDP-port-to-all"),
                   "equivalent", ""),
    "AWS-NET-02": (("ec2-default-security-group-with-rules",), "equivalent", ""),
    "AWS-NET-03": (("vpc-subnet-without-flow-log",), "equivalent", "ScoutSuite counts subnets, GUARDIAN counts VPCs"),
    "AWS-NET-04": (("vpc-default-network-acls-allow-all-ingress", "vpc-custom-network-acls-allow-all-ingress"),
                   "partial", "ScoutSuite flags network ACLs that allow all inbound traffic; GUARDIAN flags those "
                              "allowing SSH or RDP from the internet (CIS 5.2)"),
    "AWS-NET-05": (("ec2-unused-security-group",), "equivalent", ""),
    "AWS-EBS-01": (("ec2-ebs-default-encryption-disabled",), "equivalent", ""),
    "AWS-EBS-02": (("ec2-ebs-volume-not-encrypted",), "equivalent", ""),
    "AWS-KMS-01": (("kms-cmk-rotation-disabled",), "equivalent", ""),
    # ---- GCP
    "GCP-IAM-02": (("iam-sa-has-admin-privileges",), "partial",
                   "ScoutSuite counts any admin role; GUARDIAN counts Owner and Editor"),
    "GCP-IAM-03": (("iam-role-assigned-to-user",), "partial",
                   "ScoutSuite flags any role granted directly to a user; GUARDIAN flags the Owner role on a user"),
    "GCP-IAM-04": (("iam-service-account-with-user-managed-keys",), "equivalent", ""),
    "GCP-IAM-05": (("iam-gmail-accounts-used",), "equivalent", ""),
    "GCP-IAM-06": (("iam-primitive-role-in-use",), "equivalent", ""),
    "GCP-STO-01": (("cloudstorage-bucket-allUsers", "cloudstorage-bucket-allAuthenticatedUsers"), "equivalent", ""),
    "GCP-STO-02": (("cloudstorage-uniform-bucket-level-access-disabled",), "equivalent", ""),
    "GCP-STO-03": (("cloudstorage-bucket-no-versioning",), "equivalent", ""),
    "GCP-NET-01": (("computeengine-firewall-rule-opens-sensitive-port-to-all",), "partial",
                   "ScoutSuite's sensitive ports include database ports; GUARDIAN checks SSH and RDP (CIS 3.6, 3.7)"),
    "GCP-LOG-02": (("stackdriverlogging-no-export-sinks",), "partial",
                   "ScoutSuite asks whether any export sink exists; CIS 2.2 (GUARDIAN) asks for a sink with no filter, "
                   "and the built-in _Required and _Default sinks are filtered"),
}
SCOUTSUITE_MAP.update({
    # ---- Azure (rule IDs read from a real ScoutSuite Azure results file)
    "AZ-IAM-02": (("aad-guest-users",), "partial",
                  "ScoutSuite flags any guest user; GUARDIAN flags a guest holding a privileged Entra ID role"),
    "AZ-STO-01": (("storageaccount-public-blob-container",), "equivalent", ""),
    "AZ-STO-02": (("storageaccount-account-allowing-clear-text",), "equivalent", ""),
    "AZ-STO-04": (("storageaccount-soft-delete-enabled",), "equivalent", ""),
    "AZ-NET-01": (("network-security-groups-rule-inbound-SSH",), "equivalent", ""),
    "AZ-NET-02": (("network-security-groups-rule-inbound-RDP",), "equivalent", ""),
    "AZ-NET-03": (("network-watcher-not-enabled",), "partial",
                  "ScoutSuite asks whether Network Watcher is on, which flow logs need; GUARDIAN asks about flow logs"),
    "AZ-LOG-01": (("logging-monitoring-profile-does-not-capture-all-activities",), "partial",
                  "ScoutSuite reads a log profile's categories; GUARDIAN asks whether the Activity Log is exported at all"),
    "AZ-SVC-01": (("securitycenter-standard-tier-not-enabled",), "equivalent", ""),
    "AZ-VM-01": (("virtual-machines-disk-encryption",), "equivalent", ""),
})
_MON = {"GCP-MON-01": "project-ownership-assignment", "GCP-MON-02": "audit-config-changes",
        "GCP-MON-03": "custom-role-changes", "GCP-MON-04": "vpc-network-firewall-rule-changes",
        "GCP-MON-05": "vpc-network-route-changes", "GCP-MON-06": "vpc-network-changes",
        "GCP-MON-07": "cloud-storage-iam-permission-changes", "GCP-MON-08": "sql-instance-config-changes"}
for _cid, _topic in _MON.items():
    SCOUTSUITE_MAP[_cid] = ((f"stackdriverlogging-metric-filter-does-not-exist-{_topic}",
                             f"stackdrivermonitoring-alerts-does-not-exist-{_topic}"), "equivalent",
                            "ScoutSuite counts the log metric and its alert separately")

# ScoutSuite rules with no GUARDIAN equivalent that still overlap a GUARDIAN control (said so in the note)
RELATED = {
    "ec2-security-group-opens-all-ports-to-self": "AWS-NET-02 (default security groups allow no traffic)",
    "ec2-security-group-opens-all-ports": "AWS-NET-02 (default security groups allow no traffic)",
    "vpc-default-network-acls-allow-all-egress": "AWS-NET-04 (GUARDIAN checks inbound admin ports only)",
    "vpc-subnet-with-allow-all-ingress-acls": "AWS-NET-04 (ScoutSuite counts the subnets using those ACLs)",
    "vpc-subnet-with-allow-all-egress-acls": "AWS-NET-04 (GUARDIAN checks inbound admin ports only)",
    "iam-user-no-Inactive-key-rotation": "AWS-IAM-08 (GUARDIAN checks active keys, as CIS does)",
}

COMPARE_FIELDS = ["provider", "topic", "guardian_controls", "guardian_cis", "guardian_status", "guardian_checked",
                  "guardian_failed", "scoutsuite_rules", "scoutsuite_cis", "scoutsuite_checked", "scoutsuite_flagged",
                  "agreement", "match", "note", "guardian_scanned_at", "scoutsuite_run_time", "scoutsuite_report"]
_PROVIDER = {"aws": "AWS", "gcp": "GCP", "azure": "Azure"}
_CONTROL_PREFIX = {"AWS": "AWS-", "GCP": "GCP-", "Azure": "AZ-"}
NOT_CHECKED_FLAGGED = "not checked by GUARDIAN: ScoutSuite flagged"
NOT_CHECKED_CLEAN = "not checked by GUARDIAN: ScoutSuite found nothing"


def read_results(path: str) -> dict:
    """Parses one scoutsuite_results_*.js file."""
    with open(path, encoding="utf-8") as fh:
        txt = fh.read()
    return json.loads(txt[txt.index("{"):])


def find_reports(base: str) -> Dict[str, str]:
    """{provider: newest results file} under base (searched to any depth). Newest by the run time inside the file."""
    best: Dict[str, Tuple[str, str]] = {}
    for p in glob.glob(os.path.join(os.path.expanduser(base), "**", "scoutsuite-results", "scoutsuite_results_*.js"),
                       recursive=True):
        try:
            j = read_results(p)
        except (OSError, ValueError):
            continue
        prov = _PROVIDER.get(j.get("provider_code", ""), "")
        when = str((j.get("last_run") or {}).get("time", ""))
        if prov and (prov not in best or when > best[prov][1]):
            best[prov] = (p, when)
    return {k: v[0] for k, v in best.items()}


def rule_table(results: dict) -> Dict[str, dict]:
    """{rule id: {checked, flagged_resources (set), cis (text), description}} from a ScoutSuite results dict."""
    out = {}
    for svc in (results.get("services") or {}).values():
        for rid, f in (svc.get("findings") or {}).items():
            depth = len((f.get("display_path") or f.get("path") or "").split("."))
            resources = {".".join(item.split(".")[:depth]) for item in (f.get("items") or [])}
            cis = sorted({f"{c.get('version', '')} {c.get('reference', '')}".strip()
                          for c in (f.get("compliance") or [])})
            out[rid] = {"checked": int(f.get("checked_items") or 0), "flagged": resources,
                        "cis": "; ".join(f"CIS {c}" for c in cis), "description": f.get("description", "")}
    return out


def flagged_objects(results: dict) -> Dict[str, List[str]]:
    """{rule id: the JSON text of every resource object that rule flagged}. ScoutSuite names resources by internal IDs
    (AIDA... user IDs, hashed bucket keys), so the object itself is returned: it carries the resource's name and, for a
    policy, what it is attached to. Used to confirm, independently of GUARDIAN, that a planted weakness exists."""
    out: Dict[str, List[str]] = {}

    def at(path: str):
        node = results.get("services") or {}
        for key in path.split("."):
            if not isinstance(node, dict) or key not in node:
                return None
            node = node[key]
        return node

    for svc in (results.get("services") or {}).values():
        for rid, f in (svc.get("findings") or {}).items():
            depth = len((f.get("display_path") or f.get("path") or "").split("."))
            seen = set()
            for item in f.get("items") or []:
                base = ".".join(item.split(".")[:depth])
                if base in seen:
                    continue
                seen.add(base)
                node = at(base)
                if isinstance(node, dict):
                    out.setdefault(rid, []).append(json.dumps(node, default=str))
    return out


def _guardian_side(rows: List[dict]):
    if not rows:
        return None
    statuses = {r["status"] for r in rows}
    real = [r for r in rows if r["status"] != "na"]
    failed = sum(1 for r in real if r["status"] == "fail")
    status = ("fail" if failed else "unknown" if "unknown" in statuses else "pass" if real else "na")
    return {"status": status, "checked": len(real), "failed": failed}


def _agreement(g: Optional[dict], s_checked: int, s_flagged: int) -> str:
    if g is None:
        return NOT_CHECKED_FLAGGED if s_flagged else NOT_CHECKED_CLEAN
    if g["status"] == "unknown":
        return "GUARDIAN unknown"
    g_flag = g["status"] == "fail"
    if g["status"] == "na" and s_checked == 0:
        return "nothing to check"
    if g_flag and s_flagged:
        return "both flag"
    if not g_flag and not s_flagged:
        return "both clean" if (s_checked or g["checked"]) else "nothing to check"
    return "GUARDIAN only flags" if g_flag else "ScoutSuite only flags"


def compare(provider: str, scan_rows: List[dict], results: dict, report_path: str = "",
            scanned_at: str = "") -> List[dict]:
    """One row per topic for one provider: every GUARDIAN control (paired with ScoutSuite rules where a pair exists)
    and every ScoutSuite rule that checked something and has no GUARDIAN pair."""
    from modules import cis_mapping
    from modules.cis_scanner import CHECK_TEXT
    rules = rule_table(results)
    run_time = str((results.get("last_run") or {}).get("time", ""))
    by_ctrl: Dict[str, List[dict]] = {}
    for r in scan_rows:
        by_ctrl.setdefault(r["control_id"], []).append(r)
    out, used = [], set()
    prefix = _CONTROL_PREFIX.get(provider, f"{provider}-")
    controls = sorted({c for c in by_ctrl} | {c for c in SCOUTSUITE_MAP if c.startswith(prefix)})
    for cid in controls:
        g = _guardian_side(by_ctrl.get(cid, []))
        pair = SCOUTSUITE_MAP.get(cid)
        look = cis_mapping.lookup(cid, provider)
        g_cis = f"{look['version']} {look['section']}".strip() if look.get("section") else ""
        if pair:
            names = [n for n in pair[0] if n in rules]
            used.update(pair[0])
            flagged = set().union(*(rules[n]["flagged"] for n in names)) if names else set()
            s_checked = max((rules[n]["checked"] for n in names), default=0)
            s_cis = "; ".join(sorted({rules[n]["cis"] for n in names if rules[n]["cis"]}))
            agreement = _agreement(g, s_checked, len(flagged)) if names else "not checked by ScoutSuite"
            if g is None:
                agreement = (NOT_CHECKED_FLAGGED if flagged else NOT_CHECKED_CLEAN) if names else "not checked by either"
            match, note = pair[1], pair[2]
            if not names:
                note = (note + "; " if note else "") + "this ScoutSuite run had none of these rules"
        else:
            names, flagged, s_checked, s_cis = [], set(), None, ""
            agreement, match, note = "not checked by ScoutSuite", "-", "ScoutSuite has no rule for this"
        out.append({"provider": provider, "topic": CHECK_TEXT.get(cid, cid), "guardian_controls": cid,
                    "guardian_cis": g_cis, "guardian_status": g["status"] if g else "",
                    "guardian_checked": g["checked"] if g else None, "guardian_failed": g["failed"] if g else None,
                    "scoutsuite_rules": "; ".join(names or (pair[0] if pair else ())), "scoutsuite_cis": s_cis,
                    "scoutsuite_checked": s_checked, "scoutsuite_flagged": len(flagged) if names else None,
                    "agreement": agreement, "match": match, "note": note, "guardian_scanned_at": scanned_at,
                    "scoutsuite_run_time": run_time, "scoutsuite_report": report_path})
    for rid, r in sorted(rules.items()):
        if rid in used or r["checked"] == 0:
            continue
        out.append({"provider": provider, "topic": r["description"], "guardian_controls": "", "guardian_cis": "",
                    "guardian_status": "", "guardian_checked": None, "guardian_failed": None,
                    "scoutsuite_rules": rid, "scoutsuite_cis": r["cis"], "scoutsuite_checked": r["checked"],
                    "scoutsuite_flagged": len(r["flagged"]),
                    "agreement": NOT_CHECKED_FLAGGED if r["flagged"] else NOT_CHECKED_CLEAN, "match": "-",
                    "note": "; ".join(x for x in ((f"overlaps {RELATED[rid]}" if rid in RELATED else ""),
                                                   ("ScoutSuite flagged items here" if r["flagged"] else "")) if x),
                    "guardian_scanned_at": scanned_at, "scoutsuite_run_time": run_time,
                    "scoutsuite_report": report_path})
    return out


def summary(rows: List[dict]) -> Dict[str, Dict[str, int]]:
    """{provider: {agreement: count}} for the comparison rows."""
    out: Dict[str, Dict[str, int]] = {}
    for r in rows:
        d = out.setdefault(r["provider"], {})
        d[r["agreement"]] = d.get(r["agreement"], 0) + 1
    return out

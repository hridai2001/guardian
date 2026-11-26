"""
GUARDIAN -- Pillar 1: multi-cloud misconfiguration rule engine.

Connectors collect raw facts from a cloud account; the evaluators here turn those facts into findings.
A fact of None means "the check could not run" (access denied, API not enabled, and so on). That is reported
as status 'unknown' and excluded from scores: an unverified check is never shown as a pass.

Every real resource gets its own row (version 14 dropped the "16 of 17 regions compliant" summary rows), so
resource counts are true counts that can be compared with other tools. When nothing of a kind exists (no
buckets, no EC2 instances), the control gets one 'na' (not applicable) row: shown and exported, never scored.
Every row carries evidence saying why it passed or failed. Control IDs are GUARDIAN-internal;
modules/cis_mapping.py maps them to official CIS section numbers.

Each finding's description names the PROBLEM (what a failure means). CHECK_TEXT below names the same control as
the compliant state (what a pass means), so a passing row never reads like a failure in exports and reports.
"""

from dataclasses import dataclass
from typing import List, Dict, Any


@dataclass
class Finding:
    control_id: str
    description: str
    domain: str
    severity: str          # critical | high | medium | low
    status: str            # pass | fail | unknown | na (not applicable: nothing of this kind exists)
    resource: str
    cloud: str
    remediation: str
    evidence: str = ""


CHECK_TEXT = {
    # AWS
    "AWS-IAM-01": "Root account has no active access keys",
    "AWS-IAM-02": "Root account has MFA enabled",
    "AWS-IAM-03": "Password policy requires at least 14 characters",
    "AWS-IAM-04": "Password policy blocks reuse of the last 24 passwords",
    "AWS-IAM-05": "Passwords expire within 90 days",
    "AWS-IAM-06": "Root account was not used in the last 30 days",
    "AWS-IAM-07": "Every IAM user with a console password has MFA",
    "AWS-IAM-08": "Access keys are rotated within 90 days",
    "AWS-IAM-09": "No credentials are left unused for 45 days or more",
    "AWS-IAM-10": "Users get permissions through groups, not direct attachment",
    "AWS-IAM-11": "No user has full administrator access",
    "AWS-IAM-12": "IAM Access Analyzer is enabled",
    "AWS-IAM-13": "No user has an inline policy",
    "AWS-IAM-14": "Root account uses a hardware MFA device",
    "AWS-IAM-15": "No attached IAM policy allows full *:* administrative privileges",
    "AWS-IAM-16": "Every IAM group has at least one user",
    "AWS-S3-01": "S3 bucket is not publicly accessible",
    "AWS-S3-02": "Account-level S3 Block Public Access is fully enabled",
    "AWS-S3-03": "S3 bucket versioning is enabled",
    "AWS-S3-04": "S3 bucket access logging is enabled",
    "AWS-S3-05": "S3 bucket requires HTTPS",
    "AWS-S3-06": "S3 bucket has MFA Delete enabled",
    "AWS-LOG-01": "A multi-region CloudTrail trail is logging",
    "AWS-LOG-02": "CloudTrail log file validation is enabled",
    "AWS-LOG-03": "CloudTrail logs are encrypted with a KMS key",
    "AWS-LOG-04": "CloudTrail sends events to CloudWatch Logs",
    "AWS-LOG-05": "AWS Config is recording",
    "AWS-LOG-06": "CloudTrail records S3 object-level (data) events",
    "AWS-SVC-01": "Amazon GuardDuty is enabled",
    "AWS-SVC-02": "AWS Security Hub is enabled",
    "AWS-NET-01": "No security group opens admin ports to the internet",
    "AWS-NET-02": "Default security groups allow no traffic",
    "AWS-NET-03": "VPC flow logs are enabled",
    "AWS-NET-04": "No network ACL allows admin ports in from the internet",
    "AWS-NET-05": "Every non-default security group is in use",
    "AWS-EBS-01": "EBS encryption by default is enabled",
    "AWS-EBS-02": "EBS volumes are encrypted",
    "AWS-EC2-01": "EC2 instances require IMDSv2",
    "AWS-KMS-01": "Customer-managed KMS keys rotate automatically",
    # GCP
    "GCP-IAM-01": "Project IAM grants nothing to allUsers or allAuthenticatedUsers",
    "GCP-IAM-02": "No service account holds the Owner or Editor role",
    "GCP-IAM-03": "The Owner role is not granted to user accounts",
    "GCP-IAM-04": "Service accounts have no user-managed keys",
    "GCP-IAM-05": "No personal Gmail account holds a role in the project",
    "GCP-IAM-06": "No basic role (Owner, Editor or Viewer) is granted",
    "GCP-STO-01": "Cloud Storage bucket is not public",
    "GCP-STO-02": "Uniform bucket-level access is enabled",
    "GCP-STO-03": "Object versioning is enabled",
    "GCP-NET-01": "No firewall rule opens admin ports to the internet",
    "GCP-LOG-01": "Data Access audit logs are enabled for all services",
    "GCP-LOG-02": "A log sink exports all log entries",
    "GCP-MON-01": "A log metric and alert exist for project ownership changes",
    "GCP-MON-02": "A log metric and alert exist for audit configuration changes",
    "GCP-MON-03": "A log metric and alert exist for custom role changes",
    "GCP-MON-04": "A log metric and alert exist for VPC firewall rule changes",
    "GCP-MON-05": "A log metric and alert exist for VPC route changes",
    "GCP-MON-06": "A log metric and alert exist for VPC network changes",
    "GCP-MON-07": "A log metric and alert exist for Cloud Storage IAM permission changes",
    "GCP-MON-08": "A log metric and alert exist for Cloud SQL configuration changes",
    # Azure
    "AZ-IAM-01": "MFA is enforced for every privileged role",
    "AZ-IAM-02": "No guest user holds a privileged Entra ID role",
    "AZ-IAM-03": "App registration secrets are younger than 6 months",
    "AZ-IAM-04": "Security defaults or a Conditional Access MFA baseline are on",
    "AZ-STO-01": "Storage account blocks public blob access",
    "AZ-STO-02": "Storage account requires secure transfer (HTTPS)",
    "AZ-STO-03": "Storage account requires TLS 1.2 or later",
    "AZ-STO-04": "Blob soft delete is enabled",
    "AZ-NET-01": "No NSG allows SSH from the internet",
    "AZ-NET-02": "No NSG allows RDP from the internet",
    "AZ-NET-03": "NSG flow logs are captured",
    "AZ-LOG-01": "The Activity Log is exported",
    "AZ-LOG-02": "Key Vault logging is enabled",
    "AZ-SVC-01": "Microsoft Defender for Cloud plans are on",
    "AZ-SVC-02": "A custom Azure Policy assignment exists at the subscription scope",
    "AZ-VM-01": "Virtual machine disk encryption is confirmed",
    "AZ-VM-02": "Virtual machine has no public IP address",
}


def check_text(control_id: str, description: str = "") -> str:
    """The compliant statement for a control ('what passing means'); falls back to the problem text."""
    return CHECK_TEXT.get(control_id, description)


def _tri(bad):
    """True -> fail, False -> pass, None -> unknown."""
    if bad is None:
        return "unknown"
    return "fail" if bad else "pass"


def _neg(flag):
    return None if flag is None else (not flag)


class _Adder:
    def __init__(self, cloud: str, errors: dict):
        self.cloud, self.errors, self.out = cloud, errors, []

    def __call__(self, cid, desc, dom, sev, bad, res, rem, ev=""):
        self.out.append(Finding(cid, desc, dom, sev, _tri(bad), res, self.cloud, rem, ev or self.errors.get(cid, "")))

    def na(self, cid, desc, dom, sev, res, rem, why):
        """Nothing of this kind exists, so there is nothing to check: status 'na', excluded from every score."""
        self.out.append(Finding(cid, desc, dom, sev, "na", res, self.cloud, rem, why))

    def each(self, cid, desc, dom, sev, rem, items, none_why, unknown_res="", unknown_why=""):
        """items: list of (resource, bad, evidence), or None when the facts could not be read. One row per resource,
        a 'not applicable' row when the list is empty, an 'unknown' row when it is None."""
        if items is None:
            self(cid, desc, dom, sev, None, unknown_res or cid, rem, unknown_why or self.errors.get(cid, ""))
        elif not items:
            self.na(cid, desc, dom, sev, unknown_res or "account", rem, none_why)
        else:
            for res, bad, ev in items:
                self(cid, desc, dom, sev, bad, res, rem, ev)

    def regional(self, cid, desc, dom, sev, rem, regions: Dict[str, dict], collect, what: str):
        """collect(region_facts) -> list of (resource, bad, evidence) for that region, or None when the region could
        not be read. Every real resource gets its own row, so resource counts are true counts (no summary rows).
        Unreadable regions give 'unknown' rows; when no region holds any such resource, one 'na' row says so."""
        rows, unreadable = 0, 0
        for region, d in sorted(regions.items()):
            items = collect(d)
            if items is None:
                unreadable += 1
                why = "; ".join(f"{k}: {v}" for k, v in (d.get("errors") or {}).items()) or "could not be read in this region"
                self(cid, desc, dom, sev, None, f"{what} ({region})", rem, why[:300])
                continue
            for res, bad, ev in items:
                rows += 1
                self(cid, desc, dom, sev, bad, f"{res} ({region})", rem, ev)
        if not rows and not unreadable:
            self.na(cid, desc, dom, sev, f"all {len(regions)} regions", rem, f"no {what} in any of the {len(regions)} regions")


def _root_use_evidence(root: dict) -> str:
    """Where the root-use verdict came from. The IAM credential report can be up to 4 hours old, so CloudTrail
    event history (seconds to minutes behind) is cited first when it was read. From version 17 the latest root
    activity is given as a time ("2026-10-22 18:58 UTC, 13 hours before this scan") rather than "today", and the
    sign-in names the region whose sign-in endpoint recorded it."""
    if "last_used_days" not in root:
        return "used within 30 days" if root["used_recently"] else "not used within 30 days"
    ct = root.get("cloudtrail_last")
    if ct and ct.get("days") == root.get("last_used_days") and ct.get("hours") is not None:
        h = ct["hours"]
        head = f"root last used {ct['time']}, " + (f"{h} hour{'s' if h != 1 else ''} before this scan" if h < 48
                                                   else f"{ct['days']} days before this scan")
    else:
        head = f"root last used {_days(root.get('last_used_days'))}"
    parts = []
    where = f" in {root['cloudtrail_signin_region']}" if root.get("cloudtrail_signin_region") else ""
    scope = f" ({root['cloudtrail_regions']} regions searched)" if root.get("cloudtrail_regions") else ""
    if ct:
        if root.get("cloudtrail_signin"):
            parts.append(f"CloudTrail{scope}: last sign-in {root['cloudtrail_signin']}{where}")
            if ct["event"] != "ConsoleLogin":
                parts.append(f"latest root event {ct['event']} at {ct['time']}")
        else:
            parts.append(f"CloudTrail{scope}: no sign-in in 30 days; latest root event {ct['event']} at {ct['time']}")
    elif root.get("cloudtrail_checked"):
        parts.append(f"no root activity in CloudTrail event history in the last 30 days{scope}")
    elif root.get("cloudtrail_checked") is False:
        parts.append("CloudTrail event history could not be read")
    if root.get("report_generated"):
        rep_days = root.get("report_last_used_days", root.get("last_used_days"))
        parts.append(f"IAM credential report generated {root['report_generated']}: {_days(rep_days)}")
    return head + (f" ({'; '.join(parts)})" if parts else "")


def _days(n) -> str:
    if n is None:
        return "never"
    return "within the last 24 hours" if n == 0 else f"{n} day{'s' if n != 1 else ''} ago"


# ---------------------------------------------------------------------------
# AWS
# ---------------------------------------------------------------------------

def evaluate_aws(f: Dict[str, Any]) -> List[Finding]:
    add = _Adder("AWS", f.get("errors", {}))
    acct = f.get("account_id", "account")

    # ---- root
    root = f.get("root")
    add("AWS-IAM-01", "Root account has active access keys", "IAM", "critical",
        None if root is None else root["access_keys"], f"root ({acct})",
        "Delete root access keys and use IAM roles or users with least privilege.",
        "" if root is None else (f"{root.get('key_count', 1)} active root access key(s)" if root["access_keys"]
                                 else "no active root access keys"))
    add("AWS-IAM-02", "Root account MFA is not enabled", "IAM", "critical",
        None if root is None else not root["mfa"], f"root ({acct})",
        "Enable a hardware or virtual MFA device on the root account.",
        "" if root is None else ("MFA is active on root" if root["mfa"] else "no MFA device on root"))
    if "root_virtual_mfa" in f:
        virt = f.get("root_virtual_mfa")
        rem14 = "Register a hardware MFA device (security key or hardware token) for the root user and remove the virtual one."
        if root is None:
            add("AWS-IAM-14", "Root account does not use a hardware MFA device", "IAM", "medium", None, f"root ({acct})", rem14)
        elif not root["mfa"]:
            add("AWS-IAM-14", "Root account does not use a hardware MFA device", "IAM", "medium", True, f"root ({acct})",
                rem14, "root has no MFA device at all")
        else:
            add("AWS-IAM-14", "Root account does not use a hardware MFA device", "IAM", "medium", virt, f"root ({acct})",
                rem14, "" if virt is None else ("root's MFA is a virtual (app) device" if virt else
                                                "root's MFA is not a virtual device, so it is hardware"))
    add("AWS-IAM-06", "Root account was used in the last 30 days", "IAM", "high",
        None if root is None else root["used_recently"], f"root ({acct})",
        "Use root only for the few tasks that require it; sign in as an IAM user or role for daily work.",
        "" if root is None else _root_use_evidence(root))

    # ---- password policy
    pp = f.get("password_policy")
    for cid, desc, test, rem, show in (
            ("AWS-IAM-03", "Password policy minimum length is below 14", lambda p: p.get("min_length", 0) < 14,
             "Set the IAM password policy minimum length to at least 14 characters.",
             lambda p: f"minimum length {p.get('min_length', 0)}"),
            ("AWS-IAM-04", "Password reuse is not limited to the last 24 passwords", lambda p: p.get("reuse", 0) < 24,
             "Set password reuse prevention to 24.", lambda p: f"reuse prevention {p.get('reuse', 0) or 'off'}"),
            ("AWS-IAM-05", "Passwords never expire or expire after more than 90 days",
             lambda p: not (0 < p.get("max_age", 0) <= 90), "Set the maximum password age to 90 days or less.",
             lambda p: f"maximum password age {p.get('max_age') or 'none (never expires)'}")):
        ev = "" if pp is None else ("no password policy is set" if pp == {} else show(pp))
        add(cid, desc, "IAM", "medium", None if pp is None else test(pp), "account password policy", rem, ev)

    # ---- IAM users
    users = f.get("users")
    if users is None:
        for cid, desc in (("AWS-IAM-07", "IAM user credential checks"), ("AWS-IAM-08", "Access key rotation"),
                          ("AWS-IAM-09", "Unused credentials"), ("AWS-IAM-10", "Directly attached permissions"),
                          ("AWS-IAM-11", "Full administrator access")):
            add(cid, desc, "IAM", "high" if cid in ("AWS-IAM-07", "AWS-IAM-11") else "medium", None, "IAM users",
                "Allow iam:GenerateCredentialReport, iam:GetCredentialReport and iam:ListUsers.")
    else:
        console = [u for u in users if u["has_password"]]
        add.each("AWS-IAM-07", "IAM user with a console password has no MFA", "IAM", "high", "Enable MFA for the user.",
                 [(u["name"], not u["mfa"], "console password, no MFA device" if not u["mfa"] else "console password with MFA")
                  for u in console], "no IAM user has a console password", "IAM users")
        keys = [(u, k) for u in users for k in u["keys"]]
        add.each("AWS-IAM-08", "Access key has not been rotated in 90 days", "IAM", "medium", "Rotate the access key.",
                 [(f"{u['name']} (key {k['n']})", k["rotated_days"] > 90, f"created {k['rotated_days']} days ago")
                  for u, k in keys], "no active access keys", "access keys")

        def usage(u):
            parts = []
            if u["has_password"]:
                parts.append(f"password last used {_days(u.get('password_last_used_days'))}"
                             if "password_last_used_days" in u else "has a console password")
            parts += [f"key {k['n']} last used {_days(k.get('last_used_days'))}" for k in u["keys"]]
            return "; ".join(parts) or "no password and no active keys"
        add.each("AWS-IAM-09", "Credentials unused for 45 days or more", "IAM", "medium",
                 "Disable or delete credentials that are no longer used.",
                 [(u["name"], u["stale"], usage(u)) for u in users], "no IAM users", "IAM users")

        def direct(u):
            m, i = u.get("managed_policies"), u.get("inline_policies")
            return (f"{m} managed and {i} inline policies attached directly" if m is not None
                    else f"{u.get('direct_policies', 0)} directly attached policies")
        add.each("AWS-IAM-10", "Permissions are attached directly to the user instead of a group", "IAM", "low",
                 "Attach permissions to a group or role and add the user to it.",
                 [(u["name"], u.get("direct_policies", 0) > 0, direct(u)) for u in users], "no IAM users", "IAM users")
        if any("inline_policies" in u for u in users) or not users:
            add.each("AWS-IAM-13", "User has an inline policy", "IAM", "low",
                     "Move the inline policy into a customer-managed policy attached to a group, then delete it from the "
                     "user. Inline policies are invisible in the policy list and easy to miss in reviews.",
                     [(u["name"], None if u.get("inline_policies") is None else u["inline_policies"] > 0,
                       "" if u.get("inline_policies") is None else f"{u['inline_policies']} inline policies")
                      for u in users if "inline_policies" in u], "no IAM users", "IAM users")
        add.each("AWS-IAM-11", "User has full administrator access", "IAM", "high",
                 "Replace AdministratorAccess with the narrowest permissions needed.",
                 [(u["name"], u.get("admin", False), u.get("admin_via") or "AdministratorAccess is not attached directly")
                  for u in users], "no IAM users", "IAM users")

    if "attached_policies" in f:
        pols = f.get("attached_policies")
        admin = [p for p in pols or [] if p["full_admin"]]
        rem15 = ("Detach the policy, or replace its Allow * on * statement with the specific actions and resources "
                 "each user, group or role needs.")
        if pols is None:
            add("AWS-IAM-15", "An attached IAM policy allows full *:* administrative privileges", "IAM", "high", None,
                "IAM policies", rem15)
        elif admin:
            for p in admin:
                add("AWS-IAM-15", "An attached IAM policy allows full *:* administrative privileges", "IAM", "high", True,
                    p["name"], rem15, f"allows Action * on Resource *; attached {p['attachments']} time(s); "
                                      f"{'AWS managed' if p.get('aws_managed') else 'customer managed'}")
        else:
            add("AWS-IAM-15", "An attached IAM policy allows full *:* administrative privileges", "IAM", "high", False,
                f"all {len(pols)} attached policies", rem15, f"none of the {len(pols)} attached policies allows * on *")
    if "groups" in f:
        groups = f.get("groups")
        add.each("AWS-IAM-16", "IAM group has no users", "IAM", "low",
                 "Delete groups nobody belongs to, or add the intended users, so unused permission sets do not linger.",
                 None if groups is None else [(g["name"], g["users"] == 0, f"{g['users']} user(s)") for g in groups],
                 "no IAM groups", "IAM groups")

    # ---- native services
    svc = {s["name"]: s for s in f.get("services", [])}

    def svc_bad(name, want="enabled"):
        s = svc.get(name)
        return None if (s is None or s["status"] == "unknown") else s["status"] != want

    def svc_why(name, scope=""):
        s = svc.get(name)
        if s is None or s["status"] == "unknown":
            return ((s or {}).get("error") or (s or {}).get("detail") or "no response")
        why = " ".join(x for x in (s.get("note", ""), f"({s['error']})" if s.get("error") else "") if x)
        return why or f"{s['status']}{scope}"

    aa_rem = "In the IAM console choose Access Analyzer > Create analyzer (the external-access analyzer is free)."
    aa_regions = {r: d for r, d in (f.get("regions") or {}).items() if "access_analyzer" in d}
    if aa_regions:
        # CIS asks for an analyzer in every region (version 16 read the home region only and reported that as a pass)
        def analyzer(d):
            v = d.get("access_analyzer")
            return None if v is None else [("IAM Access Analyzer", not v,
                                            "active analyzer" if v else "no active external-access analyzer")]
        add.regional("AWS-IAM-12", "IAM Access Analyzer is not enabled (free)", "IAM", "medium", aa_rem, aa_regions,
                     analyzer, "regions")
    else:
        add("AWS-IAM-12", "IAM Access Analyzer is not enabled (free)", "IAM", "medium", svc_bad("IAM Access Analyzer"),
            "Access Analyzer", aa_rem,
            svc_why("IAM Access Analyzer", " in the home region (CIS asks for every region)"))

    # ---- S3
    add("AWS-S3-02", "Account-level Block Public Access is not fully enabled", "Storage", "medium",
        _neg(f.get("s3_account_bpa")), "S3 account settings", "In S3 > Block Public Access settings for this account, turn all four on.",
        {True: "all four account-level settings are on", False: "not all four account-level settings are on",
         None: ""}[f.get("s3_account_bpa")])
    buckets = f.get("buckets")
    blist = None if buckets is None else buckets

    def b_items(key, yes, no, bad_when):
        if blist is None:
            return None
        return [(b["name"], None if b.get(key) is None else (b[key] == bad_when),
                 "" if b.get(key) is None else (yes if b[key] else no)) for b in blist if key in b]
    for cid, desc, sev, key, yes, no, bad_when, rem in (
            ("AWS-S3-01", "S3 bucket may be publicly accessible", "critical", "public",
             "a bucket policy or ACL makes it public and Block Public Access does not stop it", "not publicly accessible",
             True, "Enable all four Block Public Access settings and remove public ACLs or policies."),
            ("AWS-S3-03", "S3 bucket versioning is disabled", "low", "versioning", "versioning enabled",
             "versioning not enabled", False, "Enable bucket versioning."),
            ("AWS-S3-04", "S3 bucket access logging is disabled", "low", "logging", "server access logging enabled",
             "server access logging not enabled", False, "Enable server access logging to a separate log bucket."),
            ("AWS-S3-05", "S3 bucket does not require HTTPS", "medium", "ssl_only",
             "bucket policy denies requests without TLS", "no bucket policy denies aws:SecureTransport = false", False,
             "Add a bucket policy that denies requests where aws:SecureTransport is false."),
            ("AWS-S3-06", "S3 bucket MFA Delete is not enabled", "low", "mfa_delete", "MFA Delete enabled",
             "MFA Delete not enabled", False,
             "Enable versioning with MFA Delete (only the root user can, with the AWS CLI and the root MFA device).")):
        if cid == "AWS-S3-06" and blist and not any("mfa_delete" in b for b in blist):
            continue                                    # facts from before version 14
        add.each(cid, desc, "Storage", sev, rem, b_items(key, yes, no, bad_when), "no S3 buckets", "S3 buckets",
                 add.errors.get("AWS-S3-01", ""))

    # ---- CloudTrail
    trails = f.get("trails")
    unread = f.get("trail_regions_failed") or []
    good = trails is not None and any(t["multi"] and t["logging"] for t in trails)
    # A region that could not be read might hold the trail, so "none found" is only a fail when every region was read.
    log01_bad = None if trails is None or (unread and not good) else not good
    add("AWS-LOG-01", "No multi-region CloudTrail trail is actively logging", "Logging", "high",
        log01_bad, "CloudTrail",
        "Create a multi-region trail and make sure logging is on.",
        "" if trails is None else ("; ".join(f"{t['name']} ({t.get('region') or 'home region unknown'}): "
                                             f"{'multi-region' if t['multi'] else 'single-region'}, "
                                             f"{'logging' if t['logging'] else 'not logging' if t['logging'] is False else 'logging status unreadable'}"
                                             for t in trails) or "no trails in any region")
        + (f"; could not read {', '.join(unread)}" if unread else ""))
    tl = trails if trails is not None else None
    add.each("AWS-LOG-02", "CloudTrail log file validation is disabled", "Logging", "medium",
             "Enable log file validation on the trail.",
             None if tl is None else [(t["name"], not t["validation"], "validation on" if t["validation"] else "validation off")
                                      for t in tl], "no CloudTrail trails", "CloudTrail")
    add.each("AWS-LOG-03", "CloudTrail logs are not encrypted with a KMS key", "Logging", "low",
             "Encrypt the trail with a KMS key (KMS keys cost a small monthly fee; optional in a lab).",
             None if tl is None else [(t["name"], not t["kms"], "KMS key set" if t["kms"] else "no KMS key")
                                      for t in tl], "no CloudTrail trails", "CloudTrail")
    add.each("AWS-LOG-04", "CloudTrail is not sending events to CloudWatch Logs", "Logging", "low",
             "Send the trail to a CloudWatch Logs group for alerting.",
             None if tl is None else [(t["name"], not t["cloudwatch"], "CloudWatch Logs group set" if t["cloudwatch"]
                                       else "no CloudWatch Logs group") for t in tl], "no CloudTrail trails", "CloudTrail")
    if tl is None or any("s3_data_events" in t for t in tl) or not tl:
        cover = {"all": "all buckets covered", "some": "only some buckets are covered", "none": "no S3 data events recorded"}
        add.each("AWS-LOG-06", "CloudTrail does not record S3 object-level (data) events for all buckets", "Logging", "low",
                 "Add an S3 data-event selector for all buckets (read and write) to the trail. Data events are billed "
                 "per 100,000 events, so this is optional in a lab.",
                 None if tl is None else [(t["name"], None if t.get("s3_data_events") is None else t["s3_data_events"] != "all",
                                           cover.get(t.get("s3_data_events"), "")) for t in tl if "s3_data_events" in t],
                 "no CloudTrail trails", "CloudTrail")
    add("AWS-LOG-05", "AWS Config is not recording (paid service, optional in a lab)", "Logging", "low",
        svc_bad("AWS Config"), "AWS Config", "Enable AWS Config if you need configuration history; it is billed per item.",
        svc_why("AWS Config"))
    add("AWS-SVC-01", "Amazon GuardDuty is not enabled (30-day trial, then paid)", "Detection", "medium",
        svc_bad("Amazon GuardDuty"), "GuardDuty", "Enable GuardDuty for managed threat detection. Optional in a lab.",
        svc_why("Amazon GuardDuty"))
    add("AWS-SVC-02", "AWS Security Hub is not enabled (30-day trial, then paid)", "Detection", "low",
        svc_bad("AWS Security Hub"), "Security Hub", "Enable Security Hub to aggregate findings. Optional in a lab.",
        svc_why("AWS Security Hub"))

    # ---- regional: one row per real resource
    regions = f.get("regions") or {}
    if regions:
        def sgs(d):
            if d.get("sgs") is None:
                return None
            return [(g["id"], bool(g["open"]), f"{g.get('name') or 'group'} open to the internet on {g['open']}" if g["open"]
                     else "no admin port open to the internet") for g in d["sgs"]]
        add.regional("AWS-NET-01", "Security group open to the internet on admin ports", "Network", "critical",
                     "Restrict SSH/RDP to known IP ranges or a bastion host.", regions, sgs, "security groups")

        def defaults(d):
            if d.get("sgs") is None:
                return None
            return [(g["id"], g["rules"] > 0, f"{g['rules']} rule(s) in the default security group" if g["rules"]
                     else "no rules") for g in d["sgs"] if g["default"]]
        add.regional("AWS-NET-02", "Default security group still allows traffic", "Network", "medium",
                     "Remove all inbound and outbound rules from the default security group.", regions, defaults,
                     "default security groups")

        def flows(d):
            if d.get("vpcs") is None or d.get("vpcs_without_flow_logs") is None:
                return None
            missing = set(d["vpcs_without_flow_logs"])
            return [(v, v in missing, "no flow log" if v in missing else "flow log enabled") for v in d["vpcs"]]
        add.regional("AWS-NET-03", "VPC flow logs are not enabled", "Network", "low",
                     "Enable VPC flow logs (they are billed by volume; optional in a lab).", regions, flows, "VPCs")
        if any("nacls" in d for d in regions.values()):
            def nacls(d):
                if d.get("nacls") is None:
                    return None
                return [(a["id"], bool(a["open"]), f"allows {a['open']} in from the internet" if a["open"]
                         else "admin ports not open to the internet") for a in d["nacls"]]
            add.regional("AWS-NET-04", "Network ACL allows admin ports in from the internet", "Network", "medium",
                         "Add a low-numbered inbound DENY rule for TCP 22 and 3389 from 0.0.0.0/0 and ::/0, or replace the "
                         "allow-all rule with the ports the subnet needs.", regions, nacls, "network ACLs")
        if any("unused_sgs" in d for d in regions.values()):
            def unused(d):
                if d.get("unused_sgs") is None or d.get("custom_sgs") is None:
                    return None
                idle = set(d["unused_sgs"])
                return [(g, g in idle, "not attached to any network interface" if g in idle else "in use")
                        for g in d["custom_sgs"]]
            add.regional("AWS-NET-05", "Security group is not used by anything", "Network", "low",
                         "Delete security groups nothing uses, so they cannot be attached later by mistake.",
                         regions, unused, "non-default security groups")

        def ebs_default(d):
            v = d.get("ebs_default_encryption")
            return None if v is None else [("EBS default encryption", not v, "on" if v else "off")]
        add.regional("AWS-EBS-01", "EBS default encryption is disabled", "Storage", "medium",
                     "Enable EBS encryption by default in this region.", regions, ebs_default, "regions")

        def imds(d):
            v = d.get("instances")
            return None if v is None else [(i["id"], not i["imds_required"], "IMDSv2 required" if i["imds_required"]
                                            else "IMDSv1 still allowed") for i in v]
        add.regional("AWS-EC2-01", "EC2 instance does not require IMDSv2", "Compute", "medium",
                     "Set the instance metadata option HttpTokens to required.", regions, imds, "EC2 instances")

        def vols(d):
            v = d.get("volumes")
            return None if v is None else [(x["id"], not x["encrypted"], "encrypted" if x["encrypted"] else "not encrypted")
                                           for x in v]
        add.regional("AWS-EBS-02", "EBS volume is not encrypted", "Storage", "medium",
                     "Create an encrypted copy of the volume and replace it.", regions, vols, "EBS volumes")
        if any("kms_keys" in d for d in regions.values()):
            def keys(d):
                v = d.get("kms_keys")
                return None if v is None else [(k["alias"] or k["id"], not k["rotation"],
                                                "automatic rotation on" if k["rotation"] else "automatic rotation off")
                                               for k in v]
            add.regional("AWS-KMS-01", "Customer-managed KMS key rotation is disabled", "Storage", "medium",
                         "Turn on automatic key rotation for the key (KMS > key > Key rotation). Rotation does not "
                         "change the key ID or break existing ciphertext.", regions, keys, "customer-managed KMS keys")
    return add.out


# ---------------------------------------------------------------------------
# GCP
# ---------------------------------------------------------------------------

PRIMITIVE = ("roles/owner", "roles/editor")
BASIC_ROLES = ("roles/owner", "roles/editor", "roles/viewer")


def evaluate_gcp(f: Dict[str, Any]) -> List[Finding]:
    add = _Adder("GCP", f.get("errors", {}))
    project = f.get("project_id", "project")
    bind = f.get("iam_bindings")

    public = [] if bind is None else [f"{b['role']} to {m}" for b in bind for m in b["members"]
                                       if m in ("allUsers", "allAuthenticatedUsers")]
    add("GCP-IAM-01", "Project IAM grants access to everyone on the internet", "IAM", "critical",
        None if bind is None else bool(public), f"project {project}",
        "Remove allUsers and allAuthenticatedUsers from the project IAM policy.",
        "" if bind is None else ("; ".join(public) if public else
                                 f"none of the {len(bind)} role grants names allUsers or allAuthenticatedUsers"))

    sas = f.get("service_accounts")
    rem2 = "Replace it with narrowly scoped predefined roles."
    if bind is None:
        add("GCP-IAM-02", "Service account holds a primitive Owner or Editor role", "IAM", "high", None, "project IAM policy", rem2)
        add("GCP-IAM-03", "Primitive Owner role is granted to a user account", "IAM", "medium", None, "project IAM policy", "")
    else:
        sa_roles: Dict[str, List[str]] = {}
        for b in bind:
            for m in b["members"]:
                if m.startswith("serviceAccount:"):
                    sa_roles.setdefault(m.split(":", 1)[1], []).append(b["role"])
        emails = sorted(set(sa_roles) | {s["email"] for s in sas or []})
        add.each("GCP-IAM-02", "Service account holds a primitive Owner or Editor role", "IAM", "high", rem2,
                 [(e, any(r in PRIMITIVE for r in sa_roles.get(e, [])),
                   ", ".join(r for r in sa_roles.get(e, []) if r in PRIMITIVE) or
                   (f"roles: {', '.join(sa_roles[e])}" if sa_roles.get(e) else "no project-level roles"))
                  for e in emails], "no service accounts", "service accounts")
        owners = [m.split(":", 1)[1] for b in bind if b["role"] == "roles/owner" for m in b["members"] if m.startswith("user:")]
        rem3 = "Prefer predefined roles; keep Owner to as few people as possible."
        if owners:
            for o in owners:
                add("GCP-IAM-03", "Primitive Owner role is granted to a user account", "IAM", "medium", True, o, rem3,
                    "holds roles/owner (typical for a personal lab project, where the owner is the only user)")
        else:
            add("GCP-IAM-03", "Primitive Owner role is granted to a user account", "IAM", "medium", False,
                f"project {project}", rem3, "no user account holds roles/owner")
        users: Dict[str, List[str]] = {}
        for b in bind:
            for m in b["members"]:
                if m.startswith("user:"):
                    users.setdefault(m.split(":", 1)[1], []).append(b["role"])
        add.each("GCP-IAM-05", "A personal Gmail account holds a role in the project", "IAM", "low",
                 "Use accounts from your organisation's Cloud Identity or Google Workspace domain, so they can be "
                 "managed and removed centrally. A personal project without an organisation has no other choice.",
                 [(u, u.lower().endswith(("@gmail.com", "@googlemail.com")), f"roles: {', '.join(sorted(r))}")
                  for u, r in sorted(users.items())], "no user accounts hold roles", "user accounts")
        basic = [(b["role"], [m for m in b["members"]]) for b in bind if b["role"] in BASIC_ROLES]
        rem6 = ("Replace Owner, Editor and Viewer grants with predefined roles that cover only what each member needs. "
                "Basic roles include thousands of permissions across every service.")
        if basic:
            for role, members in basic:
                add("GCP-IAM-06", "A basic role (Owner, Editor or Viewer) is granted", "IAM", "medium", True, role, rem6,
                    f"{len(members)} member(s): {', '.join(m.split(':', 1)[-1] for m in members)[:250]}")
        else:
            add("GCP-IAM-06", "A basic role (Owner, Editor or Viewer) is granted", "IAM", "medium", False,
                f"project {project}", rem6, f"none of the {len(bind)} role grants is a basic role")
    add.each("GCP-IAM-04", "Service account has user-managed keys", "IAM", "medium",
             "Delete user-managed keys; use workload identity or short-lived credentials.",
             None if sas is None else [(sa["email"], sa["user_keys"] > 0, f"{sa['user_keys']} user-managed key(s)")
                                       for sa in sas], "no service accounts", "service accounts")

    buckets = f.get("buckets")
    for cid, desc, sev, key, yes, no, bad_when, rem in (
            ("GCP-STO-01", "Cloud Storage bucket publicly accessible", "critical", "public",
             "IAM grants allUsers or allAuthenticatedUsers", "no public IAM grant", True,
             "Remove allUsers and allAuthenticatedUsers bindings."),
            ("GCP-STO-02", "Uniform bucket-level access is not enabled", "medium", "uniform_access",
             "uniform bucket-level access on", "fine-grained (per-object) ACLs allowed", False,
             "Enable uniform bucket-level access."),
            ("GCP-STO-03", "Object versioning is disabled", "low", "versioning", "object versioning on",
             "object versioning off", False, "Enable object versioning.")):
        add.each(cid, desc, "Storage", sev, rem,
                 None if buckets is None else [(b["name"], None if b.get(key) is None else b[key] == bad_when,
                                                "" if b.get(key) is None else (yes if b[key] else no)) for b in buckets],
                 "no Cloud Storage buckets in the project", "Cloud Storage", add.errors.get("GCP-STO-01", ""))

    fw = f.get("open_firewalls")
    total = f.get("firewall_count")
    if fw is None:
        add("GCP-NET-01", "Firewall rule open to the internet on admin ports", "Network", "high", None, "VPC firewall",
            "Restrict SSH/RDP to known IP ranges.")
    elif not fw:
        if f.get("compute_disabled"):
            add.na("GCP-NET-01", "Firewall rule open to the internet on admin ports", "Network", "high",
                   f"project {project}", "Restrict SSH/RDP to known IP ranges.",
                   "the Compute Engine API is not enabled in the project, so it has no VPC networks or firewall rules")
        elif total == 0:
            add.na("GCP-NET-01", "Firewall rule open to the internet on admin ports", "Network", "high",
                   f"project {project}", "Restrict SSH/RDP to known IP ranges.", "no firewall rules in the project")
        else:
            add("GCP-NET-01", "Firewall rule open to the internet on admin ports", "Network", "high", False,
                f"all firewall rules ({project})", "Restrict SSH/RDP to known IP ranges.",
                f"none of the {total} firewall rules opens 22 or 3389 to 0.0.0.0/0" if total is not None
                else "no ingress rule opens 22 or 3389 to 0.0.0.0/0")
    for rule in fw or []:
        add("GCP-NET-01", f"Firewall rule open to the internet on {rule['ports']}", "Network", "critical", True,
            rule["name"], "Restrict the source range or use IAP TCP forwarding.", f"0.0.0.0/0 allowed on {rule['ports']}")

    dal = f.get("data_access_logs")
    add("GCP-LOG-01", "Data Access audit logs are not enabled for all services", "Logging", "high",
        _neg(dal), f"project {project}",
        "Enable DATA_READ and DATA_WRITE audit logs for allServices in IAM & Admin > Audit Logs.",
        {True: "DATA_READ and DATA_WRITE are on for allServices", False: "DATA_READ and DATA_WRITE are not both on "
         "for allServices", None: ""}[dal])
    sinks = f.get("sinks")
    add("GCP-LOG-02", "No log sink exports all log entries", "Logging", "medium",
        None if sinks is None else not any(not s["filter"] for s in sinks), f"project {project}",
        "Create a log sink with no filter that exports to a bucket you control.",
        "" if sinks is None else ("; ".join(f"{s['name']} ({'no filter' if not s['filter'] else 'filtered'})"
                                            for s in sinks) or "no sinks"))

    if "log_metrics" in f:
        from modules.cloud_connectors import monitoring_coverage
        metrics, policies = f.get("log_metrics"), f.get("alert_policies")
        cover = monitoring_coverage(metrics, policies) if metrics is not None else {}
        for cid, area, sev in GCP_MONITORING_AREAS:
            rem = (f"Create a log-based metric with the CIS filter for {area}, then an alert policy on that metric "
                   f"(Logging > Log-based metrics > Create, then Create alert from metric). Both are free.")
            c = cover.get(cid)
            if c is None:
                add(cid, f"No log metric and alert for {area}", "Logging", sev, None, f"project {project}", rem)
            elif not c["metrics"]:
                add(cid, f"No log metric and alert for {area}", "Logging", sev, True, f"project {project}", rem,
                    f"no log-based metric uses the CIS filter ({len(metrics)} metric(s) checked)")
            elif c["alerted"] is None:
                add(cid, f"No log metric and alert for {area}", "Logging", sev, None, f"project {project}", rem,
                    f"metric {', '.join(c['metrics'])} found; alert policies could not be read")
            else:
                add(cid, f"No log metric and alert for {area}", "Logging", sev, not c["alerted"], f"project {project}", rem,
                    f"metric {', '.join(c['alerted'])} has an alert policy" if c["alerted"] else
                    f"metric {', '.join(c['metrics'])} exists but no enabled alert policy uses it")
    return add.out


GCP_MONITORING_AREAS = (
    ("GCP-MON-01", "project ownership changes", "medium"),
    ("GCP-MON-02", "audit configuration changes", "medium"),
    ("GCP-MON-03", "custom role changes", "low"),
    ("GCP-MON-04", "VPC firewall rule changes", "low"),
    ("GCP-MON-05", "VPC route changes", "low"),
    ("GCP-MON-06", "VPC network changes", "low"),
    ("GCP-MON-07", "Cloud Storage IAM permission changes", "low"),
    ("GCP-MON-08", "Cloud SQL configuration changes", "low"),
)


# ---------------------------------------------------------------------------
# Azure
# ---------------------------------------------------------------------------

def evaluate_azure(f: Dict[str, Any]) -> List[Finding]:
    """Entra ID (identity) checks need Microsoft Graph permissions beyond a plain ARM reader role; when the
    connector could not obtain an answer the fact is None and the finding is reported 'unknown', never guessed."""
    add = _Adder("Azure", f.get("errors", {}))
    sub = f.get("subscription_id", "subscription")

    add("AZ-IAM-01", "Multi-factor authentication is not enforced for every privileged role", "IAM", "critical",
        None, f"subscription {sub}",
        "Require MFA for every privileged Entra ID role with a Conditional Access policy "
        "(this needs Entra ID P1/P2 licensing to verify and is not evaluated by this version).")

    guests, rem_g = f.get("guest_admins"), ("Remove privileged role assignments from guest accounts, or replace "
                                            "the guest with a reviewed internal account.")
    if guests is None:
        add("AZ-IAM-02", "Guest user holds a privileged Entra ID role", "IAM", "high", None, "guest users", rem_g)
    elif not guests and not f.get("guest_total"):
        add.na("AZ-IAM-02", "Guest user holds a privileged Entra ID role", "IAM", "high", "guest users", rem_g,
               "No guest users in this directory.")
    elif not guests:
        add("AZ-IAM-02", "Guest user holds a privileged Entra ID role", "IAM", "high", False,
            f"{f.get('guest_total', 0)} guest users reviewed", rem_g)
    else:
        for g in guests:
            add("AZ-IAM-02", "Guest user holds a privileged Entra ID role", "IAM", "high", True, g["upn"], rem_g,
                ", ".join(g["roles"]))

    secrets, rem_s = f.get("app_secrets"), "Rotate the client secret and set an expiry of 6 months or less."
    if secrets is None:
        add("AZ-IAM-03", "App registration client secret is older than 6 months", "IAM", "medium", None,
            "app registrations", rem_s)
    elif not secrets:
        add("AZ-IAM-03", "App registration client secret is older than 6 months", "IAM", "medium", False,
            f"{f.get('app_secrets_checked', 0)} app registrations checked", rem_s)
    else:
        for s in secrets:
            add("AZ-IAM-03", "App registration client secret is older than 6 months", "IAM", "medium", True,
                s["app"], rem_s, f"secret age {s['age_days']} days")

    add("AZ-IAM-04", "Security defaults or an equivalent Conditional Access MFA baseline is disabled", "IAM", "high",
        _neg(f.get("security_defaults")), f"subscription {sub}",
        "Turn on Security defaults (Entra ID > Properties), or an equivalent Conditional Access policy that "
        "requires MFA for all users.")

    sto_checks = (("AZ-STO-01", "Storage account allows public blob access", "critical", "public_access", False,
                   "Set 'Allow Blob public access' to Disabled on the storage account."),
                  ("AZ-STO-02", "Storage account does not require secure transfer (HTTPS)", "medium", "secure_transfer", True,
                   "Set 'Secure transfer required' to Enabled."),
                  ("AZ-STO-03", "Storage account minimum TLS version is below 1.2", "medium", "min_tls_ok", True,
                   "Set the storage account's minimum TLS version to 1.2."),
                  ("AZ-STO-04", "Storage account blob soft delete is disabled", "low", "soft_delete", True,
                   "Enable blob soft delete with a retention period of 7 days or more."))
    sas = f.get("storage_accounts")
    if sas is None:
        for cid, desc, sev, _key, _want, rem in sto_checks:
            add(cid, desc, "Storage", sev, None, "storage accounts", rem)
    elif not sas:
        for cid, desc, sev, _key, _want, rem in sto_checks:
            add.na(cid, desc, "Storage", sev, "storage accounts", rem, "No storage accounts in this subscription.")
    for sa in sas or []:
        for cid, desc, sev, key, want_true, rem in sto_checks:
            val = sa.get(key)
            bad = None if val is None else (not val if want_true else bool(val))
            add(cid, desc, "Storage", sev, bad, sa["name"], rem)

    nsgs, rem_net = f.get("open_nsg_rules"), ("Restrict the rule's source to known IP ranges, or reach the VM "
                                              "through Azure Bastion or a VPN instead of direct exposure.")
    if nsgs is None:
        add("AZ-NET-01", "Network Security Group allows SSH from the internet", "Network", "critical", None, "NSGs", rem_net)
        add("AZ-NET-02", "Network Security Group allows RDP from the internet", "Network", "critical", None, "NSGs", rem_net)
    elif not nsgs and not f.get("nsg_total"):
        add.na("AZ-NET-01", "Network Security Group allows SSH from the internet", "Network", "critical", "NSGs", rem_net,
               "No Network Security Groups in this subscription.")
        add.na("AZ-NET-02", "Network Security Group allows RDP from the internet", "Network", "critical", "NSGs", rem_net,
               "No Network Security Groups in this subscription.")
    else:
        for cid, desc, port in (("AZ-NET-01", "Network Security Group allows SSH from the internet", "22"),
                                ("AZ-NET-02", "Network Security Group allows RDP from the internet", "3389")):
            hits = [n["name"] for n in nsgs if port in n["ports"] or "all ports" in n["ports"]]
            for name in hits:
                add(cid, desc, "Network", "critical", True, name, rem_net)
            if not hits:
                add(cid, desc, "Network", "critical", False, f"{f.get('nsg_total', 0)} NSGs checked", rem_net)

    rem_flow = ("Enable a flow log in Network Watcher for the NSG, or (as Azure now recommends) a VNet flow log for the "
                "virtual network it is attached to, and send it to Log Analytics.")
    flows = f.get("nsg_flow_logs")
    if flows is None:
        add("AZ-NET-03", "Network Security Group flow logs are not captured", "Network", "low", None, "NSG flow logs", rem_flow)
    elif not flows:
        add.na("AZ-NET-03", "Network Security Group flow logs are not captured", "Network", "low", "NSG flow logs", rem_flow,
               "No Network Security Groups in this subscription.")
    else:
        for name, covered in sorted(flows.items()):
            add("AZ-NET-03", "Network Security Group flow logs are not captured", "Network", "low", not covered, name, rem_flow,
                "an enabled NSG or VNet flow log covers it" if covered else "no enabled NSG or VNet flow log covers it")

    add("AZ-LOG-01", "Azure Monitor / Activity Log is not exported anywhere", "Logging", "high",
        _neg(f.get("activity_log_exported")), f"subscription {sub}",
        "Add a diagnostic setting on the subscription's Activity Log that sends it to a Log Analytics workspace "
        "or storage account.")

    kv_bad, rem_kv = f.get("keyvaults_without_logging"), "Add a diagnostic setting on the key vault that exports AuditEvent logs."
    if kv_bad is None:
        add("AZ-LOG-02", "Logging for Azure Key Vault is not enabled", "Logging", "high", None, "key vaults", rem_kv)
    elif not kv_bad and not f.get("keyvault_total"):
        add.na("AZ-LOG-02", "Logging for Azure Key Vault is not enabled", "Logging", "high", "key vaults", rem_kv,
               "No key vaults in this subscription.")
    elif not kv_bad:
        add("AZ-LOG-02", "Logging for Azure Key Vault is not enabled", "Logging", "high", False,
            f"{f.get('keyvault_total', 0)} key vaults checked", rem_kv)
    else:
        for name in kv_bad:
            add("AZ-LOG-02", "Logging for Azure Key Vault is not enabled", "Logging", "high", True, name, rem_kv)

    plans = f.get("defender_plans")
    rem_def = "Turn on the relevant Microsoft Defender for Cloud plan (first 30 days free per resource type)."
    if plans is None:
        add("AZ-SVC-01", "Microsoft Defender for Cloud plan is not set to On", "Detection", "medium", None,
            "Defender plans", rem_def)
    for p in plans or []:
        add("AZ-SVC-01", "Microsoft Defender for Cloud plan is not set to On", "Detection", "medium",
            p["status"] != "Standard", p["name"], rem_def, p["status"])

    n_pol = f.get("policy_assignment_count")
    add("AZ-SVC-02", "No custom Azure Policy assignment exists at the subscription scope", "Governance", "low",
        None if n_pol is None else n_pol == 0, f"subscription {sub}",
        "Assign a policy or initiative (for example the Microsoft Cloud Security Benchmark) at the subscription scope.")

    vms = f.get("vms")
    rem_enc = "Enable Azure Disk Encryption or confirm encryption at rest with a customer-managed key."
    rem_ip = "Remove the public IP and reach the VM through a bastion host or VPN instead."
    if vms is None:
        add("AZ-VM-01", "Virtual machine disk encryption could not be confirmed", "Compute", "medium", None,
            "virtual machines", rem_enc)
        add("AZ-VM-02", "Virtual machine has a public IP address", "Compute", "medium", None, "virtual machines", rem_ip)
    elif not vms:
        add.na("AZ-VM-01", "Virtual machine disk encryption could not be confirmed", "Compute", "medium", "virtual machines",
               rem_enc, "No virtual machines in this subscription.")
        add.na("AZ-VM-02", "Virtual machine has a public IP address", "Compute", "medium", "virtual machines", rem_ip,
               "No virtual machines in this subscription.")
    for vm in vms or []:
        add("AZ-VM-01", "Virtual machine disk encryption could not be confirmed", "Compute", "medium",
            _neg(vm.get("disk_encryption_ext")), vm["name"], rem_enc)
        add("AZ-VM-02", "Virtual machine has a public IP address", "Compute", "medium", vm.get("public_ip"),
            vm["name"], rem_ip)
    return add.out


EVALUATORS = {"AWS": evaluate_aws, "GCP": evaluate_gcp, "Azure": evaluate_azure}


def risk_score(findings) -> float:
    """0-10. Only evaluated checks (pass/fail) count; unknown and not-applicable checks are excluded."""
    weights = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    evaluated = [f for f in findings if f.status in ("pass", "fail")]
    if not evaluated:
        return 0.0
    bad = sum(weights[f.severity] for f in evaluated if f.status == "fail")
    total = sum(weights[f.severity] for f in evaluated)
    return round(bad / total * 10, 1)


# ---------------------------------------------------------------------------
# Demo fixtures (only used when the user explicitly loads demo data; always labelled DEMO)
# ---------------------------------------------------------------------------

def demo_facts(cloud: str) -> Dict[str, Any]:
    if cloud == "Azure":
        sas = [{"name": "demopublicstorage", "public_access": True, "secure_transfer": True,
               "min_tls_ok": False, "soft_delete": False},
              {"name": "demoprivatestorage", "public_access": False, "secure_transfer": True,
               "min_tls_ok": True, "soft_delete": True}]
        nsgs = [{"name": "demo-nsg-web", "ports": ["22"]}]
        defender = [{"name": "VirtualMachines", "status": "Free"}, {"name": "StorageAccounts", "status": "Standard"},
                   {"name": "KeyVaults", "status": "Free"}]
        vms = [{"name": "demo-vm-01", "public_ip": True, "disk_encryption_ext": False}]
        services = [{"name": f"Microsoft Defender for Cloud ({p['name']})",
                    "status": "enabled" if p["status"] == "Standard" else "not enabled",
                    "cost": "30-day trial per resource type, then paid", "detail": "", "findings": None} for p in defender]
        services.append({"name": "Microsoft Defender for Cloud (assessments)", "status": "enabled", "cost": "included",
                         "detail": "Unhealthy security assessments across all enabled plans",
                         "findings": [{"title": "Storage accounts should restrict network access",
                                      "severity": "medium", "resource": "demopublicstorage", "detail": "Unhealthy"}]})
        return {"subscription_id": "demo-0000-0000-0000", "errors": {},
                "security_defaults": False, "guest_admins": [{"upn": "demo.guest@example.com", "roles": ["Contributor"]}],
                "guest_total": 3, "app_secrets": [{"app": "demo-ci-app", "age_days": 420}], "app_secrets_checked": 5,
                "storage_accounts": sas, "open_nsg_rules": nsgs, "nsg_total": 2, "nsg_flow_logs": {"demo-nsg-web": False, "demo-nsg-db": True},
                "activity_log_exported": False, "keyvaults_without_logging": ["demo-keyvault"], "keyvault_total": 1,
                "defender_plans": defender, "policy_assignment_count": 0, "vms": vms, "services": services,
                "inventory": {"counts": {"Storage accounts": 2, "Network Security Groups": 2, "Key vaults": 1,
                                         "Virtual machines": 1, "Guest users": 3, "App registrations": 5,
                                         "Defender plans": 3, "Policy assignments": 0},
                             "storage_accounts": sas, "nsgs": nsgs, "defender_plans": defender, "vms": vms,
                             "keyvaults_without_logging": ["demo-keyvault"], "services": services,
                             "hardware": [{"name": "demo-vm-01", "id": "demo-vm-01", "kind": "Virtual machine",
                                           "type": "Standard_B2s", "vcpus": 2, "memory_gb": 4.0, "disk_gb": 128,
                                           "location": "uaenorth", "state": "succeeded", "public_ip": True}]}}
    if cloud == "AWS":
        reg = {r: {"region": r, "errors": {}, "open_sgs": [], "default_sgs_open": [f"sg-def{i}"], "vpc_count": 1,
                   "vpcs_without_flow_logs": [f"vpc-{i}"], "ebs_default_encryption": False, "instances": [], "volumes": [],
                   "sg_count": 1, "lambda_count": 0, "sns_count": 0, "sqs_count": 0, "dynamodb_count": 0}
               for i, r in enumerate(["us-east-1", "eu-west-1", "ap-southeast-1", "ap-south-1"])}
        reg["us-east-1"].update({"open_sgs": [{"id": "sg-demo0001", "ports": "22", "admin": True}], "sg_count": 3,
                                 "instances": [{"id": "i-demo01", "state": "running", "type": "t3.micro",
                                                "imds_required": False, "public_ip": True}],
                                 "volumes": [{"id": "vol-demo01", "encrypted": False, "attached": True}],
                                 "lambda_count": 2, "sns_count": 1, "sqs_count": 1, "dynamodb_count": 1})
        for r, d in reg.items():                    # version 14 facts: every SG, NACL and VPC by name
            vpc, default = d["vpcs_without_flow_logs"][0], d["default_sgs_open"][0]
            opened = {g["id"]: g["ports"] for g in d["open_sgs"]}
            custom = [g["id"] for g in d["open_sgs"]] + (["sg-web01"] if r == "us-east-1" else [])
            d["sgs"] = ([{"id": default, "name": "default", "default": True, "vpc": vpc, "open": "", "rules": 2}] +
                        [{"id": g, "name": g, "default": False, "vpc": vpc, "open": opened.get(g, ""), "rules": 1}
                         for g in custom])
            d["default_sgs"], d["custom_sgs"] = [default], custom
            d["unused_sgs"] = [g for g in custom if g == "sg-web01"]
            d["vpcs"] = [vpc]
            d["nacls"] = [{"id": f"acl-{vpc[4:]}", "default": True, "vpc": vpc, "open": "22, 3389"}]
            d["access_analyzer"] = r == "us-east-1"     # version 17: per region; the demo has one in the home region
        buckets = [{"name": "demo-public-bucket", "public": True, "versioning": False, "logging": False, "ssl_only": False,
                    "mfa_delete": False},
                   {"name": "demo-private-bucket", "public": False, "versioning": True, "logging": True, "ssl_only": True,
                    "mfa_delete": False}]
        # Reviewed: a yes/no flag in demo data, not a password.
        users = [{"name": "demo-alice", "has_password": True, "mfa": False, "keys": [{"n": "1", "active": True, "rotated_days": 210,  # nosec B105
                  "last_used_days": 3}], "stale": False, "direct_policies": 2, "admin": True, "age_days": 400},
                 # Reviewed: a yes/no flag in demo data, not a password.
                 {"name": "demo-ci", "has_password": False, "mfa": False, "keys": [{"n": "1", "active": True, "rotated_days": 20,  # nosec B105
                  "last_used_days": 0}], "stale": False, "direct_policies": 0, "admin": False, "age_days": 90}]
        services = [{"name": "IAM Access Analyzer", "status": "enabled", "cost": "free", "detail": "", "findings":
                    [{"title": "AWS::S3::Bucket is reachable from outside the account", "severity": "high",
                      "resource": "demo-public-bucket", "detail": "external-principal"}]},
                    {"name": "Amazon GuardDuty", "status": "enabled", "cost": "30-day trial, then paid", "detail": "", "findings":
                    [{"title": "UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B", "severity": "medium",
                      "resource": "demo-alice", "detail": "Recon:IAMUser/TorIPCaller"}]},
                    {"name": "AWS Security Hub", "status": "not enabled", "cost": "30-day trial, then paid", "detail": "", "findings": None},
                    {"name": "AWS Config", "status": "not enabled", "cost": "paid", "detail": "", "findings": None}]
        return {
            "account_id": "demo-000000000000", "region": "us-east-1", "errors": {},
            "root": {"mfa": False, "access_keys": False, "used_recently": True, "last_used_days": 2, "key_count": 0},
            "root_virtual_mfa": False,
            "attached_policies": [{"name": "AdministratorAccess", "attachments": 1, "aws_managed": True, "full_admin": True},
                                  {"name": "demo-readonly", "attachments": 1, "aws_managed": False, "full_admin": False}],
            "groups": [{"name": "demo-developers", "users": 1}, {"name": "demo-empty-group", "users": 0}],
            "password_policy": {"min_length": 8, "reuse": 0, "max_age": 0}, "users": users,
            "s3_account_bpa": False, "buckets": buckets,
            "trails": [{"name": "demo-trail", "multi": True, "logging": True, "validation": False, "kms": False, "cloudwatch": False}],
            "services": services, "regions": reg,
            "inventory": {"counts": {"IAM users": 2, "IAM roles": 7, "IAM groups": 1, "Customer managed policies": 1,
                                     "S3 buckets": 2, "CloudTrail trails": 1, "Regions scanned": 4, "VPCs": 4,
                                     "Security groups": 6, "EC2 instances": 1, "EBS volumes": 1, "Lambda functions": 2,
                                     "SNS topics": 1, "SQS queues": 1, "DynamoDB tables": 1},
                          "users": [{"name": u["name"], "console": u["has_password"], "mfa": u["mfa"],
                                     "active_keys": len(u["keys"]), "direct_policies": u["direct_policies"]} for u in users],
                          "buckets": buckets, "trails": [dict(t) for t in [{"name": "demo-trail", "multi": True, "logging": True,
                                                                            "validation": False, "kms": False, "cloudwatch": False}]],
                          "regions": list(reg),
                          "instances": [{"id": "i-demo01", "state": "running", "type": "t3.micro", "region": "us-east-1",
                                         "imds_required": False, "public_ip": True}],
                          "hardware": [{"name": "demo-web", "id": "i-demo01", "kind": "EC2 instance", "type": "t3.micro",
                                        "vcpus": 2, "memory_gb": 1.0, "disk_gb": 8, "location": "us-east-1a",
                                        "state": "running", "public_ip": True}],
                          "services": services}}
    sas = [{"email": "demo-ci@demo-project.iam.gserviceaccount.com", "disabled": False, "user_keys": 1},
           {"email": "demo-app@demo-project.iam.gserviceaccount.com", "disabled": False, "user_keys": 0}]
    services = [{"name": "Cloud Audit Logs (Admin Activity)", "status": "enabled", "cost": "free", "detail": "", "findings": None},
                {"name": "Cloud Audit Logs (Data Access)", "status": "not enabled", "cost": "free", "detail": "", "findings": None},
                {"name": "Security Command Center", "status": "not enabled", "cost": "Standard tier needs an organisation", "detail": "", "findings": None}]
    return {"project_id": "demo-project", "errors": {},
            "buckets": [{"name": "demo-gcs-bucket", "public": False, "uniform_access": False, "versioning": False}],
            "open_firewalls": [{"name": "default-allow-ssh", "ports": "22"}], "firewall_count": 4, "data_access_logs": False,
            "iam_bindings": [{"role": "roles/owner", "members": ["user:demo@example.com"]},
                             {"role": "roles/editor", "members": ["serviceAccount:demo-ci@demo-project.iam.gserviceaccount.com"]}],
            "service_accounts": sas, "sinks": [{"name": "_Default", "filter": "NOT log_id(\"cloudaudit...\")", "destination": "x"}],
            "services": services,
            "inventory": {"counts": {"Cloud Storage buckets": 1, "Service accounts": 2, "IAM role grants": 2, "IAM principals": 2,
                                     "Enabled APIs": 14, "Log sinks": 1, "Firewall rules open to internet": 1},
                          "buckets": [{"name": "demo-gcs-bucket"}], "service_accounts": sas,
                          "sinks": [{"name": "_Default", "filter": "NOT log_id(\"cloudaudit...\")", "destination": "x"}],
                          "enabled_services": ["storage.googleapis.com", "logging.googleapis.com", "iam.googleapis.com",
                                               "cloudresourcemanager.googleapis.com", "serviceusage.googleapis.com",
                                               "iamcredentials.googleapis.com", "monitoring.googleapis.com",
                                               "cloudapis.googleapis.com", "storage-api.googleapis.com",
                                               "storage-component.googleapis.com", "bigquery.googleapis.com",
                                               "pubsub.googleapis.com", "cloudtrace.googleapis.com",
                                               "servicemanagement.googleapis.com"],
                          "hardware": [{"name": "demo-gce-01", "id": "1234567890", "kind": "Compute Engine VM",
                                        "type": "e2-medium", "vcpus": 2, "memory_gb": 4.0, "disk_gb": 20,
                                        "location": "us-central1-a", "state": "running", "public_ip": False}],
                          "services": services}}

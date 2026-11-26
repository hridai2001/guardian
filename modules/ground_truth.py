"""
GUARDIAN -- misconfiguration detection rate against known ground truth.

The ground truth is the list of weaknesses planted ON PURPOSE by tools/seed_aws_lab.py and tools/seed_gcp_lab.sh, taken from
what those scripts do. For Azure there is no seeding script in version 18: the Azure entries are exactly the lab resources the author
created by hand in the portal (resource group guardian-lab-rg: NSG guardian-lab-nsg-example, storage account guardianlabexample
with the empty anonymous container guardian-lab-public), and they count only once they exist and are verified. It is written by GUARDIAN's author (author-written ground truth):
it shows the scanner finds what was planted, not how it would do on an unknown account. It measures detection only.

Only weaknesses VERIFIED TO EXIST count (version 18, the author's decision). A planted item is verified when ScoutSuite, an
independent tool, flags the same resource with a rule that checks that weakness (VERIFY_RULES; tool_compare.flagged_objects).
Every other planted item is listed with the reason it does not count:

  not seedable                   the weakness cannot be created in this account (an organisation policy blocks it)
  not present                    the lab resource does not exist now (the seeding scripts are not run by the cycle)
  not independently verified     the resource exists, but no independent tool confirms the weakness on it

detected / missed is decided by GUARDIAN's own result on the verified items, and the rate is detected / verified. A cloud with
nothing verified has no rate.
"""

import json
import re
from typing import Dict, List, Optional

# (what was planted, control that should fail, regex naming the resource ({account} = account or project id),
#  ScoutSuite rules that check this weakness, where in the seeding script it comes from)
SEEDED = {
    "AWS": [
        ("Console password with no MFA", "AWS-IAM-07", r"guardian-lab-alice", ("iam-user-without-mfa",),
         "seed_aws_lab.py create_login_profile"),
        ("AdministratorAccess attached directly to a user", "AWS-IAM-11", r"guardian-lab-bob",
         ("iam-managed-policy-allows-full-privileges",), "seed_aws_lab.py attach_user_policy"),
        ("Inline policy on a user", "AWS-IAM-13", r"guardian-lab-carol", ("iam-user-with-inline-policies",),
         "seed_aws_lab.py put_user_policy"),
        ("Bucket allowing public reads", "AWS-S3-01", r"guardian-lab-open-{account}",
         ("s3-bucket-world-Get-policy", "s3-bucket-world-List-policy", "s3-bucket-world-policy-star",
          "s3-bucket-AllUsers-read"), "seed_aws_lab.py put_bucket_policy"),
        ("Bucket with no versioning", "AWS-S3-03", r"guardian-lab-plain-{account}", ("s3-bucket-no-versioning",),
         "seed_aws_lab.py make_bucket"),
        ("Bucket with no access logging", "AWS-S3-04", r"guardian-lab-plain-{account}", ("s3-bucket-no-logging",),
         "seed_aws_lab.py make_bucket"),
        ("Bucket with no HTTPS-only policy", "AWS-S3-05", r"guardian-lab-plain-{account}", ("s3-bucket-allowing-cleartext",),
         "seed_aws_lab.py make_bucket"),
        ("Security group open on SSH and RDP", "AWS-NET-01", r"guardian-lab-open-admin",
         ("ec2-security-group-opens-SSH-port-to-all", "ec2-security-group-opens-RDP-port-to-all"),
         "seed_aws_lab.py authorize_security_group_ingress"),
    ],
    "GCP": [
        ("Service account holding the primitive Editor role", "GCP-IAM-02", r"guardian-lab-ci@{account}",
         ("iam-sa-has-admin-privileges", "iam-primitive-role-in-use"), "seed_gcp_lab.sh add-iam-policy-binding"),
        ("Service account with a user-managed key", "GCP-IAM-04", r"guardian-lab-ci@{account}",
         ("iam-service-account-with-user-managed-keys",), "seed_gcp_lab.sh keys create"),
        ("Bucket readable by allUsers", "GCP-STO-01", r"{account}-guardian-lab",
         ("cloudstorage-bucket-allUsers",), "seed_gcp_lab.sh add-iam-policy-binding allUsers"),
    ],
    "Azure": [      # created by hand by the author in the portal, resource group guardian-lab-rg (no seeding script in v18)
        ("NSG allowing SSH from Any", "AZ-NET-01", r"guardian-lab-nsg-example",
         ("network-security-groups-rule-inbound-SSH",), "The author, portal: NSG guardian-lab-nsg-example, inbound allow SSH from Any"),
        ("NSG allowing RDP from Any", "AZ-NET-02", r"guardian-lab-nsg-example",
         ("network-security-groups-rule-inbound-RDP",), "The author, portal: NSG guardian-lab-nsg-example, inbound allow RDP from Any"),
        ("Storage account allowing anonymous blob access, with an anonymous container", "AZ-STO-01", r"guardianlabexample",
         ("storageaccount-public-blob-container",),
         "The author, portal: storage account guardianlabexample, anonymous blob access allowed; container guardian-lab-public "
         "with anonymous access"),
        ("Storage account not requiring secure transfer", "AZ-STO-02", r"guardianlabexample",
         ("storageaccount-account-allowing-clear-text",), "The author, portal: storage account guardianlabexample, secure transfer "
                                                           "not required"),
        ("Storage account with blob soft delete off", "AZ-STO-04", r"guardianlabexample",
         ("storageaccount-soft-delete-enabled",), "The author, portal: storage account guardianlabexample, blob soft delete off"),
    ],
}

# Other names that identify the resource in an independent tool's flagged object: ScoutSuite's public-container rule flags
# the container, which is named guardian-lab-public, not the storage account.
VERIFY_ALSO = {("Azure", "AZ-STO-01"): ("guardian-lab-public",)}

# Weaknesses that cannot be created in this account, with the reason (the author, 2026-11-03).
NOT_SEEDABLE = {
    ("GCP", "GCP-IAM-04"): "service-account key creation is blocked by the organisation policy "
                           "constraints/iam.disableServiceAccountKeyCreation",
}

FIELDS = ["provider", "planted", "control_id", "resource", "result", "counts_in_rate", "verified_by", "guardian_status",
          "source_in_seed_script", "evidence"]


def evaluate(cloud: str, rows: List[dict], inventory: Dict, account: str,
             independent: Optional[Dict[str, List[str]]] = None) -> Dict:
    """{"rows", "planted", "verified", "detected", "rate"}. independent is tool_compare.flagged_objects() of the newest
    ScoutSuite run for this cloud; without it nothing can be verified."""
    inv_text = json.dumps((inventory or {}).get("data", inventory or {}), default=str)
    texts = [f"{r.get('resource', '')} {r.get('evidence', '')}" for r in rows]
    every = " ".join(texts) + " " + inv_text
    out = []
    for planted, control, pattern, rules, source in SEEDED.get(cloud, []):
        rx = re.compile(pattern.format(account=re.escape(account)))
        m = rx.search(every)
        name = m.group(0) if m else pattern.format(account=account)
        hits = [r for r in rows if r["control_id"] == control and rx.search(f"{r.get('resource', '')} {r.get('evidence', '')}")]
        g_status = "fail" if any(r["status"] == "fail" for r in hits) else \
            "unknown" if any(r["status"] == "unknown" for r in hits) else ("pass" if hits else "")
        names = (name,) + VERIFY_ALSO.get((cloud, control), ())
        flagged = [rule for rule in rules for obj in (independent or {}).get(rule, [])
                   if m and any(n in obj for n in names)]
        why = NOT_SEEDABLE.get((cloud, control))
        if why:
            result, verified_by = "not seedable", why
        elif not m:
            result, verified_by = "not present", ""
        elif not flagged:
            result, verified_by = "not independently verified", ("no ScoutSuite rule checks this" if not rules else
                                                                  "ScoutSuite did not flag it" if independent else
                                                                  "no ScoutSuite results for this cloud")
        else:
            result = "detected" if g_status == "fail" else "missed"
            verified_by = "ScoutSuite " + ", ".join(sorted(set(flagged)))
        out.append({"provider": cloud, "planted": planted, "control_id": control, "resource": name, "result": result,
                    "counts_in_rate": result in ("detected", "missed"), "verified_by": verified_by,
                    "guardian_status": g_status, "source_in_seed_script": source,
                    "evidence": (hits[0].get("evidence", "") if hits else "")})
    verified = [r for r in out if r["counts_in_rate"]]
    detected = sum(1 for r in verified if r["result"] == "detected")
    return {"rows": out, "planted": len(out), "verified": len(verified), "detected": detected,
            "rate": round(detected / len(verified), 3) if verified else None}

"""
GUARDIAN -- mapping from GUARDIAN's own internal control IDs (AWS-IAM-01, GCP-STO-01, AZ-NET-01, ...)
to official CIS Foundations Benchmark section numbers.

Every version before this one described the internal IDs honestly as "GUARDIAN-internal, not official CIS
section numbers" and left mapping them to the reader. This module does the mapping instead, so a reader
(or a thesis) can cite the real benchmark section next to each finding.

Sourcing and honesty: CIS does not publish its benchmark PDFs at a stable, fetchable URL (they sit behind a
free-registration form on cisecurity.org), so these numbers were not read from the primary document. They
come from two secondary sources that publish exact section numbers in machine-readable form:
  - AWS: Prowler's cis_5.0_aws.json and cis_3.0_aws.json (fetched 2026-10-22) for the v5.0.0 and v3.0.0 numbers,
    and the AWS Security Hub "CIS AWS Foundations Benchmark" page (fetched 2026-10-14) for v1.4.0 / v1.2.0.
    https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html
  - GCP and Azure: Prowler's open-source CIS compliance mapping files (cis_4.0_gcp.json, cis_2.0_azure.json),
    which list each control's CIS section number and title. Fetched 2026-10-14.
    https://github.com/prowler-cloud/prowler
  - One Azure entry (AZ-STO-03, minimum TLS version) was not in the Prowler file at the time of fetching, so its
    section number instead comes from a third-party compliance-framework aggregator (ce.prod.cloudaware.com),
    which is why it is marked "approximate" rather than "verified" even though the control itself is real.

Every entry below is marked with a confidence level:
  "verified"    -- the section number came directly from one of the sources above and names the same check.
  "approximate" -- the closest official control covers related ground but is not a title-for-title match;
                   state this caveat if citing it.
  "not mapped"  -- no official CIS section covers this GUARDIAN check (either it is outside the Foundations
                   Benchmark's scope entirely, as with GuardDuty/Security Hub, or the section exists but was
                   not confirmed from a source above and is deliberately left blank rather than guessed).

This file maps the controls GUARDIAN currently implements. It is not a complete reproduction of the three
benchmarks, and it was not checked by a second reviewer -- before citing a "verified" entry in submitted
work, confirm it against the CIS PDF itself (CIS SecureSuite membership, free, gives PDF access).
"""

from typing import Dict, Optional

# cloud -> benchmark name used in citations
BENCHMARK_NAME = {
    "AWS": "CIS Amazon Web Services Foundations Benchmark",
    "GCP": "CIS Google Cloud Platform Foundation Benchmark",
    "Azure": "CIS Microsoft Azure Foundations Benchmark",
}

# control_id -> {version: section_number}; "v3.0.0"/"v4.0.0"/"v2.0.0" is each cloud's current benchmark version
CIS_MAP: Dict[str, Dict] = {
    # ---------------------------------------------------------------------------- AWS (CIS AWS FB v5.0.0 / v3.0.0 /
    #   v1.4.0 / v1.2.0). v5.0.0 and v3.0.0 numbers checked against Prowler's cis_5.0_aws.json and cis_3.0_aws.json
    #   (fetched 2026-10-22); older numbers from the AWS Security Hub CIS page (fetched 2026-10-14).
    "AWS-IAM-01": {"confidence": "verified", "sections": {"v5.0.0": "1.3", "v3.0.0": "1.4", "v1.4.0": "1.4", "v1.2.0": "1.12"},
                  "title": "Ensure no 'root' user account access key exists"},
    "AWS-IAM-02": {"confidence": "verified", "sections": {"v5.0.0": "1.4", "v3.0.0": "1.5", "v1.4.0": "1.5", "v1.2.0": "1.13"},
                  "title": "Ensure MFA is enabled for the 'root' user account"},
    "AWS-IAM-14": {"confidence": "verified", "sections": {"v5.0.0": "1.5", "v3.0.0": "1.6", "v1.4.0": "1.6", "v1.2.0": "1.14"},
                  "title": "Ensure hardware MFA is enabled for the 'root' user account"},
    "AWS-IAM-06": {"confidence": "verified", "sections": {"v5.0.0": "1.6", "v3.0.0": "1.7", "v1.4.0": "1.7", "v1.2.0": "1.1"},
                  "title": "Eliminate use of the 'root' user for administrative and daily tasks"},
    "AWS-IAM-03": {"confidence": "verified", "sections": {"v5.0.0": "1.7", "v3.0.0": "1.8", "v1.4.0": "1.8", "v1.2.0": "1.9"},
                  "title": "Ensure IAM password policy requires minimum length of 14 or greater"},
    "AWS-IAM-04": {"confidence": "verified", "sections": {"v5.0.0": "1.8", "v3.0.0": "1.9", "v1.4.0": "1.9", "v1.2.0": "1.10"},
                  "title": "Ensure IAM password policy prevents password reuse"},
    "AWS-IAM-05": {"confidence": "approximate", "sections": {"v1.2.0": "1.11"},
                  "title": "IAM password policy expires passwords within 90 days or less (removed after v1.2.0)"},
    "AWS-IAM-07": {"confidence": "verified", "sections": {"v5.0.0": "1.9", "v3.0.0": "1.10", "v1.4.0": "1.10", "v1.2.0": "1.2"},
                  "title": "Ensure MFA is enabled for all IAM users that have a console password"},
    "AWS-IAM-09": {"confidence": "verified", "sections": {"v5.0.0": "1.11", "v3.0.0": "1.12", "v1.4.0": "1.12"},
                  "title": "Ensure credentials unused for 45 days or more are disabled"},
    "AWS-IAM-08": {"confidence": "verified", "sections": {"v5.0.0": "1.13", "v3.0.0": "1.14", "v1.4.0": "1.14", "v1.2.0": "1.4"},
                  "title": "Ensure access keys are rotated every 90 days or less"},
    "AWS-IAM-10": {"confidence": "verified", "sections": {"v5.0.0": "1.14", "v3.0.0": "1.15", "v1.2.0": "1.16"},
                  "title": "Ensure IAM users receive permissions only through groups"},
    "AWS-IAM-13": {"confidence": "approximate", "sections": {"v5.0.0": "1.14", "v3.0.0": "1.15", "v1.2.0": "1.16"},
                  "title": "IAM users receive permissions only through groups (inline user policies are one way this fails)"},
    "AWS-IAM-15": {"confidence": "verified", "sections": {"v5.0.0": "1.15", "v3.0.0": "1.16", "v1.4.0": "1.16", "v1.2.0": "1.22"},
                  "title": "Ensure IAM policies that allow full \"*:*\" administrative privileges are not attached"},
    "AWS-IAM-11": {"confidence": "approximate", "sections": {"v5.0.0": "1.15", "v3.0.0": "1.16", "v1.4.0": "1.16", "v1.2.0": "1.22"},
                  "title": "Full \"*:*\" administrative privileges are not attached (GUARDIAN checks AdministratorAccess "
                           "attached directly to users; AWS-IAM-15 checks every attached policy)"},
    "AWS-IAM-12": {"confidence": "verified", "sections": {"v5.0.0": "1.19", "v3.0.0": "1.20"},
                  "title": "Ensure that IAM External Access Analyzer is enabled for all regions (from version 17 "
                           "GUARDIAN checks every region)"},
    "AWS-IAM-16": {"confidence": "not mapped", "sections": {}, "title": "IAM group with no users"},
    "AWS-S3-05": {"confidence": "verified", "sections": {"v5.0.0": "2.1.1", "v3.0.0": "2.1.1", "v1.4.0": "2.1.2"},
                 "title": "Ensure S3 bucket policy is set to deny HTTP requests"},
    "AWS-S3-06": {"confidence": "verified", "sections": {"v5.0.0": "2.1.2", "v3.0.0": "2.1.2", "v1.4.0": "2.1.3"},
                 "title": "Ensure MFA Delete is enabled on S3 buckets"},
    "AWS-S3-01": {"confidence": "verified", "sections": {"v5.0.0": "2.1.4", "v3.0.0": "2.1.4", "v1.4.0": "2.1.5"},
                 "title": "Ensure that S3 is configured with 'Block Public Access' enabled (bucket level)"},
    "AWS-S3-02": {"confidence": "verified", "sections": {"v5.0.0": "2.1.4", "v3.0.0": "2.1.4", "v1.4.0": "2.1.5"},
                 "title": "Ensure that S3 is configured with 'Block Public Access' enabled (account level)"},
    "AWS-S3-03": {"confidence": "not mapped", "sections": {}, "title": "S3 bucket versioning"},
    "AWS-S3-04": {"confidence": "approximate", "sections": {"v5.0.0": "3.4", "v3.0.0": "3.4"},
                 "title": "Ensure server access logging is enabled on the CloudTrail S3 bucket (CIS covers only the "
                          "CloudTrail bucket; GUARDIAN checks every bucket)"},
    "AWS-LOG-01": {"confidence": "verified", "sections": {"v5.0.0": "3.1", "v3.0.0": "3.1", "v1.4.0": "3.1", "v1.2.0": "2.1"},
                  "title": "Ensure CloudTrail is enabled in all regions"},
    "AWS-LOG-02": {"confidence": "verified", "sections": {"v5.0.0": "3.2", "v3.0.0": "3.2", "v1.4.0": "3.2", "v1.2.0": "2.2"},
                  "title": "Ensure CloudTrail log file validation is enabled"},
    "AWS-LOG-05": {"confidence": "verified", "sections": {"v5.0.0": "3.3", "v3.0.0": "3.3", "v1.4.0": "3.5", "v1.2.0": "2.5"},
                  "title": "Ensure AWS Config is enabled in all regions"},
    "AWS-LOG-03": {"confidence": "verified", "sections": {"v5.0.0": "3.5", "v3.0.0": "3.5", "v1.4.0": "3.7", "v1.2.0": "2.7"},
                  "title": "Ensure CloudTrail logs are encrypted at rest using KMS CMKs"},
    "AWS-KMS-01": {"confidence": "verified", "sections": {"v5.0.0": "3.6", "v3.0.0": "3.6", "v1.4.0": "3.8", "v1.2.0": "2.8"},
                  "title": "Ensure rotation for customer-created symmetric CMKs is enabled"},
    "AWS-NET-03": {"confidence": "verified", "sections": {"v5.0.0": "3.7", "v3.0.0": "3.7", "v1.4.0": "3.9", "v1.2.0": "2.9"},
                  "title": "Ensure VPC flow logging is enabled in all VPCs"},
    "AWS-LOG-06": {"confidence": "verified", "sections": {"v5.0.0": "3.8 / 3.9", "v3.0.0": "3.8 / 3.9", "v1.4.0": "3.10 / 3.11"},
                  "title": "Ensure object-level logging for write (3.8) and read (3.9) events is enabled for S3 buckets"},
    "AWS-LOG-04": {"confidence": "approximate", "sections": {"v1.4.0": "3.4", "v1.2.0": "2.4"},
                  "title": "CloudTrail trails are integrated with CloudWatch Logs (removed after v1.4.0; in v3.0.0 and "
                           "v5.0.0, section 3.4 is a different control)"},
    "AWS-SVC-02": {"confidence": "verified", "sections": {"v5.0.0": "4.16", "v3.0.0": "4.16"},
                  "title": "Ensure AWS Security Hub is enabled"},
    "AWS-SVC-01": {"confidence": "not mapped", "sections": {},
                  "title": "Amazon GuardDuty is outside the CIS AWS Foundations Benchmark"},
    "AWS-EBS-01": {"confidence": "verified", "sections": {"v5.0.0": "5.1.1", "v3.0.0": "2.2.1", "v1.4.0": "2.2.1"},
                  "title": "Ensure EBS volume encryption is enabled in all regions (default encryption)"},
    "AWS-EBS-02": {"confidence": "approximate", "sections": {"v5.0.0": "5.1.1", "v3.0.0": "2.2.1", "v1.4.0": "2.2.1"},
                  "title": "Per-volume encryption; the numbered control covers the regional default instead"},
    "AWS-NET-04": {"confidence": "verified", "sections": {"v5.0.0": "5.2", "v3.0.0": "5.1", "v1.4.0": "5.1"},
                  "title": "Ensure no Network ACLs allow ingress from 0.0.0.0/0 to remote server administration ports"},
    "AWS-NET-01": {"confidence": "verified", "sections": {"v5.0.0": "5.3 / 5.4", "v3.0.0": "5.2 / 5.3", "v1.4.0": "5.2 / 5.3",
                                                         "v1.2.0": "4.1 / 4.2"},
                  "title": "Ensure no security groups allow ingress from 0.0.0.0/0 or ::/0 to remote server administration ports"},
    "AWS-NET-02": {"confidence": "verified", "sections": {"v5.0.0": "5.5", "v3.0.0": "5.4", "v1.4.0": "5.3", "v1.2.0": "4.3"},
                  "title": "Ensure the default security group of every VPC restricts all traffic"},
    "AWS-NET-05": {"confidence": "not mapped", "sections": {}, "title": "Unused security group"},
    "AWS-EC2-01": {"confidence": "verified", "sections": {"v5.0.0": "5.7", "v3.0.0": "5.6"},
                  "title": "Ensure that the EC2 Metadata Service only allows IMDSv2"},

    # ---------------------------------------------------------------------------- GCP (CIS GCP FB v4.0, per Prowler's
    #   cis_4.0_gcp.json, fetched 2026-10-22)
    "GCP-IAM-01": {"confidence": "not mapped", "sections": {},
                  "title": "Project-level grants to allUsers/allAuthenticatedUsers (CIS covers public access per "
                           "resource type, e.g. 5.1 for buckets, not at project level)"},
    "GCP-IAM-05": {"confidence": "approximate", "sections": {"v4.0": "1.1"},
                  "title": "Ensure that corporate login credentials are used (GUARDIAN flags personal Gmail accounts)"},
    "GCP-IAM-06": {"confidence": "not mapped", "sections": {}, "title": "Basic roles (Owner, Editor, Viewer) in use"},
    # ---------------------------------------------------------------------------- GCP (CIS GCP FB v4.0, per Prowler)
    "GCP-IAM-02": {"confidence": "approximate", "sections": {"v4.0": "1.5"},
                  "title": "Service account should have no admin privileges (default service accounts hold Editor)"},
    "GCP-IAM-03": {"confidence": "not mapped", "sections": {},
                  "title": "Owner role granted to user accounts (no CIS section; version 13 wrongly cited 1.8, which "
                           "covers separation of duties for service-account roles)"},
    "GCP-IAM-04": {"confidence": "verified", "sections": {"v4.0": "1.4 / 1.7"},
                  "title": "Only GCP-managed service account keys exist; user-managed keys are rotated every 90 days"},
    "GCP-STO-01": {"confidence": "verified", "sections": {"v4.0": "5.1"},
                  "title": "Ensure that Cloud Storage bucket is not anonymously or publicly accessible"},
    "GCP-STO-02": {"confidence": "verified", "sections": {"v4.0": "5.2"},
                  "title": "Ensure that Cloud Storage buckets have uniform bucket-level access enabled"},
    "GCP-STO-03": {"confidence": "not mapped", "sections": {}, "title": "Cloud Storage object versioning"},
    "GCP-NET-01": {"confidence": "verified", "sections": {"v4.0": "3.6 / 3.7"},
                  "title": "Ensure that SSH (3.6) and RDP (3.7) access is restricted from the internet"},
    "GCP-LOG-01": {"confidence": "verified", "sections": {"v4.0": "2.1"},
                  "title": "Cloud Audit Logging is configured properly (admin activity and data read/write)"},
    "GCP-LOG-02": {"confidence": "verified", "sections": {"v4.0": "2.2"},
                  "title": "Sinks are configured for all log entries"},
    # Added in version 13, per Prowler's cis_4.0_gcp.json (fetched 2026-10-22).
    "GCP-MON-01": {"confidence": "verified", "sections": {"v4.0": "2.4"},
                  "title": "Ensure log metric filter and alerts exist for project ownership assignments/changes"},
    "GCP-MON-02": {"confidence": "verified", "sections": {"v4.0": "2.5"},
                  "title": "Ensure that the log metric filter and alerts exist for audit configuration changes"},
    "GCP-MON-03": {"confidence": "verified", "sections": {"v4.0": "2.6"},
                  "title": "Ensure that the log metric filter and alerts exist for custom role changes"},
    "GCP-MON-04": {"confidence": "verified", "sections": {"v4.0": "2.7"},
                  "title": "Ensure that the log metric filter and alerts exist for VPC network firewall rule changes"},
    "GCP-MON-05": {"confidence": "verified", "sections": {"v4.0": "2.8"},
                  "title": "Ensure that the log metric filter and alerts exist for VPC network route changes"},
    "GCP-MON-06": {"confidence": "verified", "sections": {"v4.0": "2.9"},
                  "title": "Ensure that the log metric filter and alerts exist for VPC network changes"},
    "GCP-MON-07": {"confidence": "verified", "sections": {"v4.0": "2.10"},
                  "title": "Ensure that the log metric filter and alerts exist for Cloud Storage IAM permission changes"},
    "GCP-MON-08": {"confidence": "verified", "sections": {"v4.0": "2.11"},
                  "title": "Ensure that the log metric filter and alerts exist for SQL instance configuration changes"},

    # ---------------------------------------------------------------------------- Azure (CIS Azure FB v2.0.0, per Prowler
    #                                                                                 and learn.microsoft.com)
    "AZ-IAM-01": {"confidence": "verified", "sections": {"v2.0.0": "1.1.2"},
                 "title": "Multi-factor authentication is enabled for all privileged users"},
    "AZ-IAM-02": {"confidence": "verified", "sections": {"v2.0.0": "1.5"},
                 "title": "Guest users are reviewed regularly and do not hold privileged roles"},
    "AZ-IAM-03": {"confidence": "not mapped", "sections": {}, "title": "Service principal secret age"},
    "AZ-IAM-04": {"confidence": "approximate", "sections": {"v2.0.0": "1.1.1"},
                 "title": "Security defaults or an equivalent Conditional Access baseline is enabled"},
    "AZ-STO-01": {"confidence": "verified", "sections": {"v2.0.0": "3.7"},
                 "title": "Public access level is disabled for storage accounts with blob containers"},
    "AZ-STO-02": {"confidence": "verified", "sections": {"v2.0.0": "3.1"},
                 "title": "Secure transfer required is set to Enabled"},
    "AZ-STO-03": {"confidence": "approximate", "sections": {"v2.0.0": "3.15", "v1.4.0": "3.12"},
                 "title": "Minimum TLS version is set to Version 1.2 (section number from a secondary compliance "
                          "aggregator, not confirmed directly against Prowler or the CIS PDF)"},
    "AZ-STO-04": {"confidence": "not mapped", "sections": {}, "title": "Storage account blob soft delete"},
    "AZ-NET-01": {"confidence": "verified", "sections": {"v2.0.0": "6.2"},
                 "title": "SSH access from the internet is evaluated and restricted"},
    "AZ-NET-02": {"confidence": "verified", "sections": {"v2.0.0": "6.1"},
                 "title": "RDP access from the internet is evaluated and restricted"},
    "AZ-NET-03": {"confidence": "verified", "sections": {"v2.0.0": "5.1.6"},
                 "title": "Network Security Group flow logs are captured and sent to Log Analytics"},
    "AZ-LOG-01": {"confidence": "approximate", "sections": {"v2.0.0": "5.4"},
                 "title": "Azure Monitor resource logging is enabled for all services that support it"},
    "AZ-LOG-02": {"confidence": "verified", "sections": {"v2.0.0": "5.1.5"},
                 "title": "Logging for Azure Key Vault is enabled"},
    "AZ-SVC-01": {"confidence": "verified", "sections": {"v2.0.0": "2.1.1"},
                 "title": "Microsoft Defender for Cloud plans are set to On"},
    "AZ-SVC-02": {"confidence": "not mapped", "sections": {}, "title": "Azure Policy assignment coverage"},
    "AZ-VM-01": {"confidence": "not mapped", "sections": {}, "title": "Virtual machine disk encryption"},
    "AZ-VM-02": {"confidence": "not mapped", "sections": {}, "title": "Virtual machine public IP address"},
}


# The benchmark version GUARDIAN cites for each cloud: the newest one every mapped section was checked against.
REFERENCE_VERSION = {"AWS": "v5.0.0", "GCP": "v4.0", "Azure": "v2.0.0"}


def lookup(control_id: str, cloud: str, version: Optional[str] = None) -> Dict:
    """Returns {confidence, section, version, benchmark, title, other_versions} for one control.

    confidence is 'verified', 'approximate', 'not mapped', or 'unknown control' when GUARDIAN added a check this
    file hasn't caught up with yet. The section always comes with the benchmark version it belongs to: section
    numbers change between versions (3.4 is CloudWatch integration in v1.4.0 but CloudTrail bucket logging in
    v3.0.0), so a number without its version is meaningless. The cloud's REFERENCE_VERSION is used unless another
    version is asked for; a control that only exists in an older version is reported against that version."""
    entry = CIS_MAP.get(control_id)
    benchmark = BENCHMARK_NAME.get(cloud, cloud)
    if entry is None:
        return {"confidence": "unknown control", "section": "", "version": "", "benchmark": benchmark, "title": "",
                "other_versions": ""}
    sections = entry["sections"]
    want = version or REFERENCE_VERSION.get(cloud, "")
    if want in sections:
        ver = want
    else:
        ver = next(iter(sections), "")                 # entries list the newest version first
    others = "; ".join(f"{v} {sec}" for v, sec in sections.items() if v != ver)
    return {"confidence": entry["confidence"], "section": sections.get(ver, ""), "version": ver, "benchmark": benchmark,
            "title": entry["title"], "other_versions": others}


def citation(control_id: str, cloud: str) -> str:
    """One line fit for a findings table or a thesis citation, e.g. 'CIS AWS Foundations Benchmark 1.5' or,
    when nothing is mapped, a plain statement that no official control was identified."""
    r = lookup(control_id, cloud)
    if r["confidence"] in ("verified", "approximate") and r["section"]:
        mark = "" if r["confidence"] == "verified" else " (closest match, not exact)"
        older = f"; also {r['other_versions']}" if r["other_versions"] else ""
        return f"{r['benchmark']} {r['version']}, section {r['section']}{mark}{older}"
    if r["confidence"] == "not mapped":
        return "no official CIS section identified"
    return "not yet catalogued"

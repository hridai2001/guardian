"""
Test fixtures: hand-written scan facts for AWS, GCP and Azure.

The scan-fact fixtures are the application's own demo data (modules.cis_scanner.demo_facts), re-exported here so the
tests can run the evaluators, exports and UI without a cloud account. The application does not import this file.
"""


from modules.cis_scanner import demo_facts as sample_facts  # noqa: E402,F401


SAMPLE_ADVISORIES = [
    {"advisory_id": "TEST:1", "title": "Ransomware targeting publicly exposed S3 buckets", "source": "TEST",
     "mitre_technique": "T1537", "url": "", "published": "",
     "text": "Actors enumerate public S3 buckets, exfiltrate backup data and encrypt objects before demanding ransom."},
    {"advisory_id": "TEST:2", "title": "IAM privilege escalation via permissive policies", "source": "TEST",
     "mitre_technique": "T1098", "url": "", "published": "",
     "text": "Overly permissive IAM policies with PassRole let a low privilege user assume higher privilege roles."},
    {"advisory_id": "TEST:3", "title": "Brute force against exposed RDP and SSH", "source": "TEST",
     "mitre_technique": "T1110", "url": "", "published": "",
     "text": "Internet exposed remote administration ports are scanned and attacked with credential stuffing."},
]


def seed_scans(clouds=("AWS", "GCP", "Azure"), source: str = "live") -> None:
    """Saves the sample facts for each cloud as if they had been scanned (into whatever DB_PATH the test set)."""
    from modules import db
    from modules.cis_scanner import EVALUATORS
    for cloud in clouds:
        facts = sample_facts(cloud)
        db.save_scan(cloud, EVALUATORS[cloud](facts), source, f"sample {cloud}", {}, inventory=facts.get("inventory"))


def sample_alerts():
    """Four hand-made alerts with timestamps (what the removed 'quick demo alerts' button used to load)."""
    from datetime import datetime, timedelta, timezone
    from modules.anomaly_hunt import AnomalyEvent
    rows = [("Root account console login", "root login from 185.220.101.45", "T1078.004", -0.26, "critical", "185.220.101.45"),
            ("Burst of cloud discovery calls", "892 ListObjects calls in 60 seconds", "T1619", -0.21, "high", None),
            ("IAM policy attached to a user", "AdministratorAccess attached", "T1098", -0.18, "high", None),
            ("Activity from a previously unseen source IP", "new IP for a service user", "T1078.004", -0.05, "medium",
             "198.51.100.23")]
    actors = ["root", "svc-backup", "alice", "svc-backup"]
    base = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    out = []
    for i, ((t, d, m, s, sev, ip), actor) in enumerate(zip(rows, actors)):
        when = (base - timedelta(hours=6 - 2 * i)).strftime("%Y-%m-%d %H:%M UTC")
        out.append(AnomalyEvent(t, d, m, s, sev, {"window_start_utc": when, "evidence": []}, ip, actor, "rule"))
    return out

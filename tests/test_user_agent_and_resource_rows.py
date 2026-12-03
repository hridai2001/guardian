"""GUARDIAN user-agent tag and tag-based set-aside in the hunt, full GCP log entries, one row per real
resource, the 'not applicable' status, CIS-only comparison export with benchmark versions, corrected CIS mapping,
evidence on every row, the new checks (root hardware MFA, *:* policies, empty groups, S3 MFA Delete, network ACLs,
unused security groups, Gmail accounts, basic roles), SecureBERT on every advisory, and the 0.4 applicability band."""
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from modules import anomaly_hunt as ah, cis_mapping, cis_scanner as cs, cloud_connectors as cc, db, exports
from modules import log_sources as ls, scoring, threat_intel as ti, views as V
from fixtures import sample_facts, seed_scans


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    db.init_db()


def _app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=60)


def _rows(findings, cloud):
    return [{**f.__dict__, "cloud": cloud} for f in findings]


# ---------------- item 2: GUARDIAN user-agent tag ----------------

def test_every_aws_client_carries_the_guardian_tag():
    sess = cc.boto3_session("x", "y", "us-east-1")
    for svc in ("sts", "ec2", "iam", "cloudtrail"):
        assert sess.client(svc).meta.config.user_agent_extra == cc.GUARDIAN_UA
    assert cc.GUARDIAN_UA.startswith(cc.UA_TAG) and ah.GUARDIAN_UA_TAG == cc.UA_TAG == exports.UA_TAG


def test_gcp_rest_calls_carry_the_guardian_tag():
    class _Creds:                                        # AuthorizedSession only stores the credentials here
        pass
    pytest.importorskip("google.auth.transport.requests")
    session = cc.gcp_rest_session(_Creds())
    assert session.headers["User-Agent"].startswith(cc.GUARDIAN_UA)


def _evt(name, actor="me@example.com", agent="", minute=0):
    return {"time": datetime(2026, 10, 22, 10, minute, tzinfo=timezone.utc), "actor": actor, "ip": "203.0.113.5",
            "region": "", "name": name, "service": "s", "error": None, "root": False, "agent": agent, "raw": {}}


def test_hunt_sets_aside_tagged_reads_on_both_clouds_but_never_writes():
    tag = f"{cc.GUARDIAN_UA} python-requests/2.34"
    events = [_evt("google.iam.admin.v1.ListServiceAccountKeys", agent=tag),       # GCP scan read -> set aside
              _evt("GetIamPolicy", agent=tag),                                     # GCP scan read -> set aside
              _evt("SetIamPolicy", agent=tag),                                     # a WRITE, even tagged -> kept
              _evt("ListBuckets", agent="gcloud/500"),                             # the user's own read -> kept
              _evt("DescribeInstances", actor="guardian-lab-scanner", agent="Boto3/1.43"),   # older, untagged
              _evt("ListUsers", actor="guardian-lab-scanner", agent=tag, minute=5),  # the scanner's first tagged call
              ]
    _, _, stats = ah.run_hunt_on_events(events, set_aside_own=True)
    assert stats["own_scan_events_ignored"] == 3 and stats["events"] == 3
    _, _, stats = ah.run_hunt_on_events(events, set_aside_own=True, own_actors={"guardian-lab-scanner"})
    assert stats["own_scan_events_ignored"] == 4           # the untagged read came before the first tagged call
    _, _, stats = ah.run_hunt_on_events(events)                                    # option off: nothing set aside
    assert stats["own_scan_events_ignored"] == 0 and stats["events"] == 6


def test_log_normalisers_record_the_user_agent():
    detail = {"userIdentity": {"type": "IAMUser", "userName": "s"}, "userAgent": "Boto3/1.43 GUARDIAN/14",
              "sourceIPAddress": "203.0.113.9", "awsRegion": "us-east-1"}
    e = ls.normalize_cloudtrail({"EventId": "1", "EventName": "ListUsers",
                                 "EventTime": datetime(2026, 10, 1, tzinfo=timezone.utc), "CloudTrailEvent": json.dumps(detail)})
    assert e["agent"] == "Boto3/1.43 GUARDIAN/14"


# ---------------- item 3: full GCP log entries ----------------

def test_gcp_events_keep_the_whole_log_entry():
    entry = {"insertId": "abc123", "timestamp": "2026-10-22T16:32:55.342372633Z", "severity": "NOTICE",
             "logName": "projects/p/logs/cloudaudit.googleapis.com%2Factivity",
             "resource": {"type": "project", "labels": {"project_id": "p"}},
             "protoPayload": {"methodName": "SetIamPolicy", "serviceName": "cloudresourcemanager.googleapis.com",
                              "authenticationInfo": {"principalEmail": "me@example.com", "principalSubject": "user:me@example.com"},
                              "requestMetadata": {"callerIp": "203.0.113.7", "callerSuppliedUserAgent": "GUARDIAN/14 x"}}}
    e = ls.normalize_gcp(entry)
    assert e["raw"]["insertId"] == "abc123" and e["raw"]["logName"].startswith("projects/p/logs/")
    assert e["raw"]["protoPayload"]["methodName"] == "SetIamPolicy" and e["agent"] == "GUARDIAN/14 x"
    from modules import ingest
    ingest.spool_events("GCP", [e])
    row = next(ingest.iter_spool("GCP"))
    assert row["identity_type"] == "user" and row["user_agent"] == "GUARDIAN/14 x"
    assert json.loads(row["raw_json"])["insertId"] == "abc123"


# ---------------- items 4, 5, 8: one row per resource, n/a, evidence ----------------

def test_every_demo_row_carries_evidence():
    for cloud in ("AWS", "GCP"):
        rows = cs.EVALUATORS[cloud](sample_facts(cloud))
        empty = [(r.control_id, r.resource) for r in rows if not r.evidence]
        assert not empty, f"{cloud} rows without evidence: {empty}"


def test_controls_with_nothing_to_check_are_not_applicable_and_never_scored():
    f = sample_facts("GCP")
    f["buckets"] = []
    rows = cs.evaluate_gcp(f)
    na = {r.control_id: r for r in rows if r.status == "na"}
    assert set(na) == {"GCP-STO-01", "GCP-STO-02", "GCP-STO-03"}
    assert na["GCP-STO-01"].evidence == "no Cloud Storage buckets in the project"
    ctrl = scoring.control_summary(_rows(rows, "GCP"))
    by = {c["control_id"]: c for c in ctrl}
    assert by["GCP-STO-01"]["status"] == "na" and by["GCP-STO-01"]["resources"] == 0
    hd = scoring.headline(ctrl)
    assert hd["not_applicable"] == 3 and hd["evaluated"] == hd["controls"] - 3
    evaluated = [c for c in ctrl if c["status"] in ("pass", "fail")]
    assert hd["risk"] == scoring.control_risk(evaluated)          # n/a controls add nothing to the risk score
    assert "Storage" not in scoring.domain_scores(ctrl)           # the only storage controls were n/a
    assert V.status_badge("na").count("n/a") == 1


def test_empty_aws_regions_give_one_na_row_not_seventeen_passes():
    f = sample_facts("AWS")
    for d in f["regions"].values():
        d["instances"], d["volumes"] = [], []
    rows = [r for r in cs.evaluate_aws(f) if r.control_id in ("AWS-EC2-01", "AWS-EBS-02")]
    assert [(r.control_id, r.status) for r in rows] == [("AWS-EC2-01", "na"), ("AWS-EBS-02", "na")]
    assert rows[0].evidence == f"no EC2 instances in any of the {len(f['regions'])} regions"


def test_scan_results_tab_shows_na_and_evidence():
    f = sample_facts("GCP")
    f["buckets"] = []
    db.save_scan("GCP", cs.evaluate_gcp(f), "live", "p", {}, inventory=f.get("inventory"))
    at = _app()
    at.run()
    assert not at.exception
    assert any(m.label == "Not applicable" and m.value == "3" for m in at.metric)
    assert any("GCP-STO-01: not applicable" == e.label for e in at.expander)


# ---------------- items 6 and 7: CIS export and mapping ----------------

def test_mapping_corrections_from_prowler():
    look = cis_mapping.lookup
    assert (look("AWS-IAM-06", "AWS")["version"], look("AWS-IAM-06", "AWS")["section"]) == ("v5.0.0", "1.6")
    assert look("AWS-IAM-11", "AWS")["section"] == "1.15"
    assert look("AWS-SVC-02", "AWS")["confidence"] == "verified" and look("AWS-SVC-02", "AWS")["section"] == "4.16"
    cw = look("AWS-LOG-04", "AWS")                     # CloudWatch integration only exists up to v1.4.0
    assert (cw["version"], cw["section"]) == ("v1.4.0", "3.4")
    assert look("GCP-IAM-03", "GCP")["confidence"] == "not mapped"       # 1.8 covers a different topic
    assert look("GCP-IAM-01", "GCP")["confidence"] == "not mapped"       # was 'unknown control'
    assert look("GCP-NET-01", "GCP")["section"] == "3.6 / 3.7"
    assert look("GCP-STO-01", "GCP")["section"] == "5.1" and look("GCP-STO-02", "GCP")["section"] == "5.2"
    for cid in cs.CHECK_TEXT:
        if cid.startswith("AWS-") and cis_mapping.CIS_MAP[cid]["sections"] and cid not in ("AWS-IAM-05", "AWS-LOG-04"):
            assert "v5.0.0" in cis_mapping.CIS_MAP[cid]["sections"], cid
    assert all(look(c, c.split("-")[0].replace("AZ", "Azure"))["confidence"] != "unknown control" for c in cs.CHECK_TEXT)


def test_new_check_mappings():
    look = cis_mapping.lookup
    expect = {"AWS-IAM-14": "1.5", "AWS-IAM-15": "1.15", "AWS-S3-06": "2.1.2", "AWS-NET-04": "5.2"}
    for cid, sec in expect.items():
        assert look(cid, "AWS")["section"] == sec and look(cid, "AWS")["version"] == "v5.0.0", cid
    assert look("AWS-NET-04", "AWS", "v3.0.0")["section"] == "5.1"
    assert look("GCP-IAM-05", "GCP")["section"] == "1.1"
    for cid in ("AWS-IAM-16", "AWS-NET-05", "GCP-IAM-06"):
        assert look(cid, cid[:3])["confidence"] == "not mapped"


def test_cis_export_keeps_paid_services_that_are_in_cis_but_drops_the_rest():
    seed_scans(("AWS",))
    rows = exports.control_rows(db.load_all_scans(), db.load_scan_runs())
    ids = {r["control_id"] for r in rows}
    assert "AWS-SVC-02" in ids                # Security Hub is CIS 4.16
    assert not ids & {"AWS-SVC-01", "AWS-S3-03", "AWS-IAM-16", "AWS-NET-05"}


# ---------------- item 9: new checks ----------------

def test_nacl_rule_order_decides_exposure():
    allow_all = {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": False, "CidrBlock": "0.0.0.0/0"}
    assert cc.nacl_open_admin({"Entries": [allow_all]}) == "22, 3389"
    deny22 = {"RuleNumber": 50, "Protocol": "6", "RuleAction": "deny", "Egress": False, "CidrBlock": "0.0.0.0/0",
              "PortRange": {"From": 22, "To": 22}}
    assert cc.nacl_open_admin({"Entries": [allow_all, deny22]}) == "3389"
    egress = {**allow_all, "Egress": True}
    assert cc.nacl_open_admin({"Entries": [egress]}) == ""
    v6 = {"RuleNumber": 101, "Protocol": "6", "RuleAction": "allow", "Egress": False, "Ipv6CidrBlock": "::/0",
          "PortRange": {"From": 3389, "To": 3389}}
    assert cc.nacl_open_admin({"Entries": [v6]}) == "3389"


def test_full_admin_policy_detection():
    assert cc.policy_is_full_admin({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    assert cc.policy_is_full_admin({"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}})
    assert not cc.policy_is_full_admin({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
    assert not cc.policy_is_full_admin({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})


def test_new_aws_checks():
    f = sample_facts("AWS")
    f["root"]["mfa"] = True
    by = lambda facts: {(r.control_id, r.resource): r for r in cs.evaluate_aws(facts)}  # noqa: E731
    f["root_virtual_mfa"] = True
    r = by(f)
    assert r[("AWS-IAM-14", "root (demo-000000000000)")].status == "fail"
    f["root_virtual_mfa"] = False
    assert by(f)[("AWS-IAM-14", "root (demo-000000000000)")].status == "pass"
    assert r[("AWS-IAM-15", "AdministratorAccess")].status == "fail"
    assert "attached 1 time(s); AWS managed" in r[("AWS-IAM-15", "AdministratorAccess")].evidence
    assert r[("AWS-IAM-16", "demo-empty-group")].status == "fail" and r[("AWS-IAM-16", "demo-developers")].status == "pass"
    assert r[("AWS-S3-06", "demo-private-bucket")].evidence == "MFA Delete not enabled"
    assert r[("AWS-NET-04", "acl-0 (us-east-1)")].evidence == "allows 22, 3389 in from the internet"
    assert r[("AWS-NET-05", "sg-web01 (us-east-1)")].status == "fail"
    assert r[("AWS-NET-05", "sg-demo0001 (us-east-1)")].status == "pass"
    f["attached_policies"] = [p for p in f["attached_policies"] if not p["full_admin"]]
    assert by(f)[("AWS-IAM-15", "all 1 attached policies")].status == "pass"


def test_new_gcp_checks():
    f = sample_facts("GCP")
    f["iam_bindings"] = [{"role": "roles/owner", "members": ["user:me@gmail.com"]},
                         {"role": "roles/viewer", "members": ["user:ann@corp.example"]},
                         {"role": "roles/storage.admin", "members": ["serviceAccount:ci@p.iam.gserviceaccount.com"]}]
    rows = cs.evaluate_gcp(f)
    by = {(r.control_id, r.resource): r for r in rows}
    assert by[("GCP-IAM-05", "me@gmail.com")].status == "fail" and by[("GCP-IAM-05", "ann@corp.example")].status == "pass"
    assert {r.resource for r in rows if r.control_id == "GCP-IAM-06" and r.status == "fail"} == {"roles/owner", "roles/viewer"}
    assert by[("GCP-IAM-02", "ci@p.iam.gserviceaccount.com")].status == "pass"
    assert by[("GCP-IAM-03", "me@gmail.com")].status == "fail"


def test_aws_connector_collects_per_resource_facts(monkeypatch):
    from moto import mock_aws
    import boto3
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    real = cc._scan_region
    monkeypatch.setattr(cc, "_scan_region", lambda ak, sk, r: real(ak, sk, r) if r == "us-east-1" else {"region": r, "errors": {}})
    with mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        arn = iam.create_policy(PolicyName="everything", PolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))["Policy"]["Arn"]
        iam.create_user(UserName="bob")
        iam.attach_user_policy(UserName="bob", PolicyArn=arn)
        iam.create_group(GroupName="nobody-here")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_security_group(GroupName="idle", Description="x")
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="lab")
        facts = cc.fetch_aws_facts()
    assert any(p["name"] == "everything" and p["full_admin"] for p in facts["attached_policies"])
    assert {"name": "nobody-here", "users": 0} in facts["groups"]
    region = facts["regions"]["us-east-1"]
    idle = next(g["id"] for g in region["sgs"] if g["name"] == "idle")
    assert idle in region["unused_sgs"] and region["nacls"] and region["vpcs"]
    assert facts["buckets"][0]["mfa_delete"] is False
    rows = cs.evaluate_aws(facts)
    assert any(r.control_id == "AWS-IAM-15" and r.resource == "everything" and r.status == "fail" for r in rows)
    assert any(r.control_id == "AWS-NET-05" and idle in r.resource and r.status == "fail" for r in rows)


# ---------------- items 10-12: advisories ----------------

def test_securebert_scores_every_advisory_not_a_60_item_shortlist(monkeypatch):
    import numpy as np
    from modules import threat_intel_securebert as sb
    monkeypatch.setattr(sb, "_embed", lambda t: np.array([1.0 + t.count("bucket"), 1.0 + len(t) % 7]))
    monkeypatch.setattr(sb, "_embed_many", lambda texts: [sb._embed(t) for t in texts])
    adv = [{"advisory_id": f"A{i}", "title": "t", "source": "NVD", "mitre_technique": "-",
            "text": f"advisory number {i} " + ("bucket " * (i % 3))} for i in range(150)]
    out = sb.score_advisories("public storage bucket", adv)
    assert len(out) == 150 and max(s.text_score for s in out) == 1.0 and min(s.text_score for s in out) == 0.0


def test_provider_product_not_in_inventory_is_below_a_campaign_against_your_cloud():
    stack = {"clouds": {"AWS"}, "services": {"AWS": {"s3", "iam"}}}
    prod = ti.applicability({"source": "NVD", "text": "An issue in AWS Wickr before 6.62 allows x."}, stack)
    camp = ti.applicability({"source": "AlienVault OTX", "title": "Campaign", "text": "actors target AWS accounts"}, stack)
    assert prod[0] == 0.4 and camp[0] == 0.6 and prod[0] > 0.35
    assert "an AWS product" in prod[1] and "a AWS" not in prod[1]
    assert ti._a("GCP") == "a" and ti._a("Azure") == "an"

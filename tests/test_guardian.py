import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from modules import cloud_connectors as cc, cis_scanner as cs, anomaly_hunt as ah, db  # noqa: E402
from modules import log_sources as ls, threat_feeds as tf, threat_intel as ti  # noqa: E402
from fixtures import SAMPLE_ADVISORIES, sample_facts, seed_scans  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    db.init_db()


# ---------------- pure logic ----------------

def test_unknown_is_never_a_pass_and_is_excluded_from_score():
    facts = {"account_id": "1", "region": "r", "errors": {"AWS-IAM-02": "denied"}, "root_mfa": None,
             "root_access_keys": False, "password_min_length": 14, "buckets": [],
             "cloudtrail_multiregion_logging": True, "open_sgs": [], "ebs_default_encryption": True}
    by_id = {f.control_id: f for f in cs.evaluate_aws(facts)}
    assert by_id["AWS-IAM-02"].status == "unknown" and by_id["AWS-IAM-02"].evidence == "denied"
    assert cs.risk_score(cs.evaluate_aws(facts)) == 0.0


def test_open_sgs_only_flags_admin_ports_and_all_traffic():
    sgs = [
        {"GroupId": "sg-web", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                                  "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
        {"GroupId": "sg-ssh", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                                  "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
        {"GroupId": "sg-v6", "IpPermissions": [{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]},
        {"GroupId": "sg-priv", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                                   "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
    ]
    assert {s["id"] for s in cc.open_sgs(sgs)} == {"sg-ssh", "sg-v6"}


def test_gcp_parse_ports():
    assert cc.parse_ports([{"ip_protocol": "tcp", "ports": ["22"]}]) == "22"
    assert cc.parse_ports([{"ip_protocol": "tcp", "ports": ["8000-9000"]}]) == ""
    assert cc.parse_ports([{"ip_protocol": "tcp", "ports": ["3000-4000"]}]) == "3000-4000"
    assert cc.parse_ports([{"ip_protocol": "all", "ports": []}]) == "all traffic"


def test_gcp_evaluator_unknown_firewall_when_api_disabled():
    f = {"project_id": "p", "errors": {"GCP-NET-01": "API not enabled"}, "buckets": [],
         "open_firewalls": None, "data_access_logs": False}
    by = {x.control_id: x for x in cs.evaluate_gcp(f)}
    assert by["GCP-NET-01"].status == "unknown" and by["GCP-LOG-01"].status == "fail"


# ---------------- simulated AWS (moto) ----------------

def test_aws_connector_against_simulated_account(monkeypatch):
    from moto import mock_aws
    import boto3
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    real = cc._scan_region
    monkeypatch.setattr(cc, "_scan_region", lambda ak, sk, r: real(ak, sk, r) if r == "us-east-1" else {"region": r, "errors": {}})
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="lab-public")
        s3.put_public_access_block(Bucket="lab-public", PublicAccessBlockConfiguration={
            "BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False, "RestrictPublicBuckets": False})
        s3.put_bucket_policy(Bucket="lab-public", Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::lab-public/*"}]}))
        s3.create_bucket(Bucket="lab-private")
        s3.put_public_access_block(Bucket="lab-private", PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        ec2 = boto3.client("ec2", region_name="us-east-1")
        sg = ec2.create_security_group(GroupName="lab-ssh", Description="x")["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        facts = cc.fetch_aws_facts()
        findings = cs.evaluate_aws(facts)
    status = {(f.control_id, f.resource): f.status for f in findings}
    assert status[("AWS-S3-01", "lab-public")] == "fail"
    assert status[("AWS-S3-01", "lab-private")] == "pass"
    assert any(c == "AWS-NET-01" and sg in r and st == "fail" for (c, r), st in status.items())
    assert status[("AWS-LOG-01", "CloudTrail")] == "fail"      # no trail exists in the simulated account
    assert facts["inventory"]["counts"]["S3 buckets"] == 2 and facts["account_id"]
    assert {s["name"] for s in facts["services"]} >= {"Amazon GuardDuty", "AWS Security Hub", "AWS Config"}


def test_aws_bad_credentials_raise_clear_error(monkeypatch):
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    monkeypatch.setattr(cc.creds, "_file", lambda: {})
    with pytest.raises(cc.ConnectorError, match="No AWS credentials"):
        cc.fetch_aws_facts()


# ---------------- log normalisation ----------------

def test_normalize_cloudtrail_skips_aws_service_and_bad_ips():
    base = {"EventId": "1", "EventName": "ListBuckets", "EventTime": datetime(2026, 9, 1, tzinfo=timezone.utc)}
    user = {**base, "CloudTrailEvent": json.dumps({"userIdentity": {"type": "IAMUser", "userName": "bob"},
                                                   "sourceIPAddress": "203.0.113.9", "awsRegion": "us-east-1"})}
    svc = {**base, "CloudTrailEvent": json.dumps({"userIdentity": {"type": "AWSService"}})}
    odd = {**base, "CloudTrailEvent": json.dumps({"userIdentity": {"type": "IAMUser", "userName": "bob"},
                                                  "sourceIPAddress": "signin.amazonaws.com"})}
    assert ls.normalize_cloudtrail(user)["ip"] == "203.0.113.9"
    assert ls.normalize_cloudtrail(svc) is None
    assert ls.normalize_cloudtrail(odd)["ip"] is None


def test_normalize_gcp_handles_nanosecond_timestamps():
    e = {"timestamp": "2026-09-01T10:00:00.123456789Z",
         "protoPayload": {"authenticationInfo": {"principalEmail": "a@b.c"}, "methodName": "SetIamPolicy",
                          "requestMetadata": {"callerIp": "198.51.100.4"}, "status": {"code": 7}}}
    n = ls.normalize_gcp(e)
    assert n["actor"] == "a@b.c" and n["error"] == "code 7" and n["time"].year == 2026


# ---------------- anomaly hunting ----------------

def _ev(t, actor="alice", name="GetObject", ip="203.0.113.5", region="us-east-1", error=None, root=False):
    return {"time": t, "actor": actor, "ip": ip, "region": region, "name": name, "service": "x",
            "error": error, "root": root, "raw": {"eventName": name, "responseElements": {"secret": "x"}}}


def _baseline():
    start = datetime(2026, 9, 1, 6, 0, tzinfo=timezone.utc)   # 10:00 Dubai, inside business hours
    evs = []
    for i in range(40):
        t = start + timedelta(minutes=10 * i)
        evs += [_ev(t), _ev(t + timedelta(seconds=30), name="ListBuckets")]
    return start, evs


def test_hunt_flags_burst_root_login_and_stoplogging():
    start, evs = _baseline()
    t = start + timedelta(hours=8)
    evs += [_ev(t + timedelta(seconds=i), actor="mallory", name="ListObjects", ip="198.51.100.77") for i in range(60)]
    evs += [_ev(t + timedelta(hours=1), actor="root", name="ConsoleLogin", root=True, ip="185.220.101.45")]
    evs += [_ev(t + timedelta(hours=2), actor="alice", name="StopLogging")]
    alerts, note, stats = ah.run_hunt_on_events(evs)
    titles = {a.title for a in alerts}
    assert "Root account console login" in titles
    assert "CloudTrail logging stopped" in titles
    assert any(a.actor == "mallory" and "isolation forest" in a.triggered_by for a in alerts)
    assert alerts[0].severity == "critical"
    assert all("responseElements" not in s for a in alerts for s in a.raw_event["samples"])
    assert stats["windows"] >= 15


def test_hunt_refuses_to_guess_on_thin_data():
    alerts, note, _ = ah.run_hunt_on_events([_ev(datetime(2026, 9, 1, tzinfo=timezone.utc))])
    assert alerts == [] and "at least" in note


def test_new_ip_only_after_actor_has_history():
    start, evs = _baseline()
    windows = ah.build_windows(evs)
    assert windows[0]["new_ip"] == 0
    evs.append(_ev(start + timedelta(hours=9), ip="198.51.100.200"))
    assert ah.build_windows(evs)[-1]["new_ip"] == 1


# ---------------- threat intel ----------------

def test_relevance_reflects_real_findings_and_rationale_is_shared_terms():
    findings = [{"cloud": "AWS", "domain": "Storage", "status": "fail", "description": "S3 bucket may be publicly accessible"}]
    advisories = [
        {"advisory_id": "A", "title": "S3 bucket data exfiltration", "source": "x", "mitre_technique": "-",
         "text": "Attackers exfiltrate data from publicly accessible S3 bucket storage"},
        {"advisory_id": "B", "title": "Printer firmware flaw", "source": "x", "mitre_technique": "-",
         "text": "Buffer overflow in office printer firmware allows remote code execution"}]
    scored = ti.score_advisories(ti.build_stack_profile(findings), advisories)
    assert scored[0].advisory_id == "A" and scored[0].relevance > scored[1].relevance
    assert scored[1].rationale_terms == []
    assert "bucket" in scored[0].rationale_terms


def test_precision_counts_all_disagree_as_zero_not_missing():
    s = [ti.ScoredAdvisory("A", "t", "s", "-", 0.5, []), ti.ScoredAdvisory("B", "t", "s", "-", 0.4, [])]
    assert ti.precision_at_k(s, {"A": "disagree", "B": "disagree"}) == (0.0, 2)
    assert ti.precision_at_k(s, {"A": "agree"}) == (0.5, 1)


# ---------------- feeds (mocked HTTP) ----------------

class _Resp:
    def __init__(self, data, status=200):
        self._d, self.status_code = data, status

    def json(self):
        return self._d

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(response=self)


def test_kev_parsing_and_cve_validation(monkeypatch):
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    data = {"vulnerabilities": [
        {"cveID": "CVE-2026-1234", "vendorProject": "Acme", "product": "Cloud", "vulnerabilityName": "RCE",
         "shortDescription": "bad", "requiredAction": "patch", "dateAdded": today},
        {"cveID": "javascript:alert(1)", "dateAdded": today},
        {"cveID": "CVE-2010-0001", "dateAdded": "2010-01-01"}]}
    monkeypatch.setattr(tf.requests, "get", lambda *a, **k: _Resp(data))
    items, msg = tf.fetch_kev()
    assert [i["advisory_id"] for i in items] == ["KEV:CVE-2026-1234"]


def test_otx_needs_key_and_uses_attack_ids(monkeypatch):
    monkeypatch.setattr(tf.creds, "get", lambda s, k: None)
    assert tf.fetch_otx()[0] == []
    monkeypatch.setattr(tf.creds, "get", lambda s, k: "KEY")
    pulse = {"results": [{"id": "abc123def456", "name": "AWS campaign", "description": "d", "tags": ["aws"],
                          "attack_ids": [{"id": "T1078", "name": "Valid Accounts"}], "modified": "2026-09-01T00:00:00"},
                         {"id": "../../evil", "name": "bad"}]}
    monkeypatch.setattr(tf.requests, "get", lambda *a, **k: _Resp(pulse))
    items, _ = tf.fetch_otx(queries=("aws",))
    assert len(items) == 1 and items[0]["mitre_technique"] == "T1078"


def test_feed_failure_returns_message_not_exception(monkeypatch):
    import requests

    def boom(*a, **k):
        raise requests.ConnectionError("x")
    monkeypatch.setattr(tf.requests, "get", boom)
    assert tf.fetch_kev() == ([], "network error (ConnectionError)")


def test_abuseipdb_skips_private_ips_without_a_request(monkeypatch):
    def nope(*a, **k):
        raise AssertionError("must not call the network for private IPs")
    monkeypatch.setattr(tf.requests, "get", nope)
    assert tf.abuseipdb_lookup("10.0.0.5")[0] is None
    assert tf.abuseipdb_lookup("127.0.0.1")[0] is None
    assert tf.abuseipdb_lookup("not-an-ip; rm -rf /")[0] is None


# ---------------- database ----------------

def test_db_roundtrip_and_feedback_upsert_and_injection_safety():
    f = cs.evaluate_aws(sample_facts("AWS"))
    db.save_scan("AWS", f, "live", "123", {"AWS-IAM-01": "x"})
    assert db.load_scan_runs()["AWS"]["source"] == "live"
    assert len(db.load_all_scans()["AWS"]) == len(f)
    evil = "x'); DROP TABLE expert_feedback;--"
    db.set_feedback(evil, "t", "agree")
    db.set_feedback(evil, "t", "disagree")
    assert db.get_all_feedback() == {evil: "disagree"}
    db.reset_scan_and_hunt_data()
    assert db.load_all_scans() == {} and db.get_all_feedback() == {evil: "disagree"}


def test_old_schema_is_backed_up_not_destroyed(tmp_path, monkeypatch):
    import sqlite3
    p = tmp_path / "old.db"
    with sqlite3.connect(p) as c:
        c.execute("CREATE TABLE expert_feedback (advisory_title TEXT PRIMARY KEY, verdict TEXT)")
    monkeypatch.setattr(db, "DB_PATH", p)
    db.init_db()
    assert p.with_suffix(".v0.bak").exists()


# ---------------- UI flows ----------------

def _app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=30)


def test_ui_demo_buttons_load_labelled_demo_data():
    """The in-app demo is available for presentations and is labelled DEMO wherever it appears."""
    at = _app()
    at.run()
    assert "Not connected" in " ".join(m.value for m in at.markdown)
    labels = [b.label for b in at.button]
    assert "Load demo data instead" in labels and "Load demo advisories" in labels and "Load quick demo alerts" in labels
    assert "Demo" in [o for r in at.radio for o in r.options]
    next(b for b in at.button if b.label == "Load demo data instead").click().run()
    assert not at.exception
    assert "Demo data only" in " ".join(m.value for m in at.markdown)


def test_ui_feedback_persists_and_all_disagree_shows_zero():
    seed_scans(("AWS",))
    db.save_advisories([{**d} for d in SAMPLE_ADVISORIES], {})
    at = _app()
    at.run()
    for b in [b for b in at.button if b.label == "Disagree"]:
        b.click().run()
    assert not at.exception
    fresh = _app()
    fresh.run()
    assert set(db.get_all_feedback().values()) == {"disagree"}      # recorded and kept across sessions
    vals = {m.label: m.value for m in fresh.metric}
    # the supervisor dropped expert ratings, so version 18 reports the probe measures instead of these
    assert "Precision@10" not in vals and "Expert agreement" not in vals


def test_ui_live_scan_failure_shows_error_and_stores_nothing(monkeypatch):
    monkeypatch.setattr(cc.creds, "is_configured", lambda s: s == "aws")
    def fail():
        raise cc.ConnectorError("AWS rejected the credentials: InvalidClientTokenId")
    monkeypatch.setitem(cc.FETCHERS, "AWS", fail)
    at = _app()
    at.run()
    [b for b in at.button if b.label == "Scan AWS"][0].click().run()
    assert any("rejected the credentials" in e.value for e in at.error)
    assert db.load_scan_runs() == {}                        # nothing is stored, no silent fallback


def test_ui_escapes_hostile_feed_text():
    db.save_advisories([{"advisory_id": "OTX:abc123def", "title": "<img src=x onerror=alert(1)>", "source": "OTX",
                         "mitre_technique": "-", "text": "aws s3 bucket", "url": "javascript:alert(1)", "published": ""}], {})
    db.save_scan("AWS", cs.evaluate_aws(sample_facts("AWS")), "live", "d", {})
    at = _app()
    at.run()
    assert not at.exception
    html = " ".join(m.value for m in at.markdown)
    assert "<img src=x" not in html and "&lt;img src=x" in html


def test_wipe_credentials_file(tmp_path, monkeypatch):
    from modules import creds
    p = tmp_path / "secrets.toml"
    p.write_text('[aws]\naccess_key_id = "AKIAREALKEY"\nsecret_access_key = "s"\n')
    monkeypatch.setattr(creds, "SECRETS_PATH", p)
    assert creds._file()["aws"]["access_key_id"] == "AKIAREALKEY"
    creds.wipe_file()
    assert creds._file()["aws"]["access_key_id"] == ""
    assert oct(p.stat().st_mode)[-3:] == "600"


# ---------------- LSTM ----------------

def test_lstm_backprop_matches_numerical_gradients():
    import numpy as np
    from modules.lstm_detector import LSTMPredictor
    rng = np.random.default_rng(0)
    m = LSTMPredictor(5, hidden=4, seed=1)
    X, Y = rng.normal(size=(6, 4, 5)), rng.normal(size=(6, 5))
    worst = 0.0
    for p, g in zip(m.params(), m.gradients(X, Y)):
        flat, gf = p.reshape(-1), g.reshape(-1)
        for k in rng.choice(len(flat), size=min(20, len(flat)), replace=False):
            old = flat[k]
            flat[k] = old + 1e-5
            lp = m.loss(X, Y)
            flat[k] = old - 1e-5
            lm = m.loss(X, Y)
            flat[k] = old
            num = (lp - lm) / 2e-5
            worst = max(worst, abs(num - gf[k]) / max(1e-8, abs(num) + abs(gf[k])))
    assert worst < 1e-5


def test_lstm_flags_a_sudden_burst_after_regular_behaviour():
    start, evs = _baseline()
    burst_time = start + timedelta(hours=8)
    evs += [_ev(burst_time + timedelta(seconds=i), name="ListObjects") for i in range(80)]
    alerts, note, stats = ah.run_hunt_on_events(evs, use_lstm=True)
    hit = [a for a in alerts if "lstm" in a.triggered_by]
    assert hit, note
    assert "Isolation Forest + LSTM" in note
    assert "lstm_prediction_error" in hit[0].raw_event


def test_lstm_skips_politely_when_data_is_thin():
    start, evs = _baseline()
    evs = evs[:40]                                  # about 20 windows: enough for the forest, not the LSTM
    alerts, note, _ = ah.run_hunt_on_events(evs, use_lstm=True)
    assert "LSTM skipped" in note


# ---------------- hints ----------------

def test_hints_cover_the_errors_seen_in_practice():
    from modules.hints import explain
    billing = "FAILED_PRECONDITION: Billing account for project '1' is not open. Billing must be enabled"
    assert "billing account" in explain(billing).lower()
    api = "403 Cloud Resource Manager API has not been used in project p before or it is disabled. cloudresourcemanager.googleapis.com"
    tip = explain(api, "my-proj")
    assert "gcloud services enable cloudresourcemanager.googleapis.com --project my-proj" in tip
    assert "Compute Engine also needs billing" in explain("compute.googleapis.com has not been used in project")
    assert "GuardianReadOnly" in explain("An error occurred (AccessDenied) when calling")
    assert "Active" in explain("InvalidClientTokenId: The security token included in the request is invalid")
    sub = ("An error occurred (SubscriptionRequiredException) when calling the ListDetectors operation: "
           "The AWS Access Key Id needs a subscription for the service")
    sub_tip = explain(sub)
    assert "never turned this service on" in sub_tip
    assert "GuardDuty" in sub_tip
    assert explain("something unrelated") == ""


# ---------------- SecureBERT pipeline (stand-in embeddings) ----------------

def test_securebert_reranks_shortlist_and_rescales(monkeypatch):
    import numpy as np
    from modules import threat_intel_securebert as sb
    vocab = ["bucket", "public", "storage", "printer", "firmware"]

    def fake_embed(text):
        t = text.lower()
        return np.array([1.0 + t.count(w) for w in vocab])
    monkeypatch.setattr(sb, "_embed", fake_embed)
    monkeypatch.setattr(sb, "_embed_many", lambda texts: [fake_embed(t) for t in texts])
    adv = [{"advisory_id": "A", "title": "a", "source": "s", "mitre_technique": "-",
            "text": "public storage bucket exposure bucket"},
           {"advisory_id": "B", "title": "b", "source": "s", "mitre_technique": "-",
            "text": "printer firmware bucket"}]
    out = sb.score_advisories("public storage bucket", adv)
    assert out[0].advisory_id == "A" and out[0].relevance == 1.0 and out[-1].relevance == 0.0


def test_securebert_unavailable_reports_install_hint(monkeypatch):
    from modules import threat_intel_securebert as sb
    monkeypatch.setattr(sb, "available", lambda: (False, "PyTorch and transformers are not installed."))
    ok, why = sb.available()
    assert not ok and "not installed" in why


def test_ui_securebert_choice_falls_back_to_tfidf_when_not_installed(monkeypatch):
    from modules import threat_intel_securebert as sb
    monkeypatch.setattr(sb, "available", lambda: (False, "PyTorch and transformers are not installed."))
    db.save_scan("AWS", cs.evaluate_aws(sample_facts("AWS")), "live", "d", {})
    db.save_advisories([{"advisory_id": "OTX:abcdef1", "title": "S3 bucket exposure", "source": "AlienVault OTX",
                         "mitre_technique": "-", "text": "public s3 bucket data exfiltration"}], {})
    at = _app()
    at.run()
    [r for r in at.radio if r.label.startswith("Scoring engine")][0].set_value("SecureBERT (optional)").run()
    assert not at.exception
    assert any("not installed" in w.value for w in at.warning)
    assert any(m.label.startswith("High priority") for m in at.metric)


def test_stack_profile_puts_failing_controls_first():
    f = [{"cloud": "AWS", "domain": "IAM", "status": "pass", "description": "ok control"},
         {"cloud": "AWS", "domain": "Storage", "status": "fail", "description": "S3 bucket may be publicly accessible"}]
    assert ti.build_stack_profile(f).startswith("S3 bucket may be publicly accessible")


# ---------------- real library shapes ----------------

def test_cloudtrail_reader_against_schema_validated_response(monkeypatch):
    import boto3
    from botocore.stub import Stubber
    client = boto3.client("cloudtrail", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
    detail = json.dumps({"userIdentity": {"type": "IAMUser", "userName": "bob"}, "sourceIPAddress": "203.0.113.9",
                         "awsRegion": "us-east-1", "eventName": "ListBuckets"})
    with Stubber(client) as stub:
        from botocore.stub import ANY
        stub.add_response("lookup_events", {"Events": []}, {          # pass 1: write events (none here)
            "LookupAttributes": [{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
            "StartTime": ANY, "EndTime": ANY})
        stub.add_response("lookup_events", {"Events": [
            {"EventId": "1", "EventName": "ListBuckets", "EventTime": datetime(2026, 9, 1, 10, tzinfo=timezone.utc),
             "EventSource": "s3.amazonaws.com", "Username": "bob", "CloudTrailEvent": detail},
            {"EventId": "2", "EventName": "X", "EventTime": datetime(2026, 9, 1, 10, 1, tzinfo=timezone.utc),
             "CloudTrailEvent": json.dumps({"userIdentity": {"type": "AWSService"}})}]})

        class _Sess:
            def client(self, name, region_name=None):
                return client
        monkeypatch.setattr(cc, "aws_session", lambda: (_Sess(), "us-east-1"))
        events = ls.fetch_aws_events(hours=1)
    assert len(events) == 1 and events[0]["actor"] == "bob" and events[0]["ip"] == "203.0.113.9"


def test_gcp_audit_log_types_are_read_from_protobuf_integers():
    pytest.importorskip("google.iam.v1")
    from google.iam.v1 import policy_pb2
    cfg = policy_pb2.Policy().audit_configs.add()
    cfg.audit_log_configs.add().log_type = policy_pb2.AuditLogConfig.LogType.DATA_READ
    cfg.audit_log_configs.add().log_type = policy_pb2.AuditLogConfig.LogType.DATA_WRITE
    assert {cc.log_type_name(c.log_type) for c in cfg.audit_log_configs} == {"DATA_READ", "DATA_WRITE"}


def test_gcp_firewall_objects_from_the_real_client_are_parsed():
    compute_v1 = pytest.importorskip("google.cloud.compute_v1")
    rule = compute_v1.Firewall(name="default-allow-ssh", direction="INGRESS", source_ranges=["0.0.0.0/0"],
                               allowed=[compute_v1.Allowed(I_p_protocol="tcp", ports=["22"])])
    assert cc.parse_ports([{"ip_protocol": a.I_p_protocol, "ports": list(a.ports)} for a in rule.allowed]) == "22"


# ================= second-generation coverage: wider scanner, inventory, simulation, dashboard parts =================

from modules import views as V, simulator as sim  # noqa: E402


def test_credential_report_parsing_flags_what_matters():
    now = datetime(2026, 10, 1, tzinfo=timezone.utc)
    rows = [
        {"user": "<root_account>", "password_last_used": "2026-09-25T10:00:00+00:00", "mfa_active": "false",
         "access_key_1_active": "false", "access_key_2_active": "false"},
        {"user": "alice", "password_enabled": "true", "mfa_active": "false", "password_last_used": "2026-05-01T00:00:00+00:00",
         "user_creation_time": "2025-01-01T00:00:00+00:00", "access_key_1_active": "true",
         "access_key_1_last_rotated": "2026-01-01T00:00:00+00:00", "access_key_1_last_used_date": "N/A",
         "access_key_2_active": "false"},
        {"user": "bot", "password_enabled": "false", "mfa_active": "false", "user_creation_time": "2026-09-20T00:00:00+00:00",
         "access_key_1_active": "true", "access_key_1_last_rotated": "2026-09-20T00:00:00+00:00",
         "access_key_1_last_used_date": "2026-09-30T00:00:00+00:00", "access_key_2_active": "false"}]
    parsed = cc.parse_credential_report(rows, now)
    assert parsed["root"] == {"mfa": False, "access_keys": False, "used_recently": True, "last_used_days": 5, "key_count": 0}
    alice = next(u for u in parsed["users"] if u["name"] == "alice")
    bot = next(u for u in parsed["users"] if u["name"] == "bot")
    assert alice["has_password"] and not alice["mfa"] and alice["stale"] and alice["keys"][0]["rotated_days"] > 90
    assert not bot["stale"] and bot["keys"][0]["rotated_days"] < 20


def test_policy_enforces_tls_detection():
    deny_http = {"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                                "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
    assert cc.policy_enforces_tls(deny_http)
    assert not cc.policy_enforces_tls({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Principal": "*"}]})


def test_regional_checks_give_one_row_per_resource_and_flag_unknown_regions():
    """Version 14: every security group, VPC and region setting is its own row (no 'N of 17 regions compliant'
    summary rows), unreadable regions are 'unknown', and a kind of resource that exists nowhere is 'na'."""
    sg = lambda i, d=False, o="": {"id": i, "name": "default" if d else i, "default": d, "vpc": "v", "open": o, "rules": 1 if d else 0}  # noqa: E731
    facts = {"account_id": "1", "errors": {}, "regions": {
        "r1": {"sgs": [sg("sg-d1", True), sg("sg-1", o="22"), sg("sg-2")], "vpcs": ["vpc-1"],
               "vpcs_without_flow_logs": ["vpc-1"], "ebs_default_encryption": False, "instances": [], "volumes": []},
        "r2": {"sgs": [sg("sg-d2", True)], "vpcs": ["vpc-2"], "vpcs_without_flow_logs": [],
               "ebs_default_encryption": True, "instances": [], "volumes": []},
        "r3": {"sgs": None, "vpcs": None, "vpcs_without_flow_logs": None, "ebs_default_encryption": None,
               "instances": None, "volumes": None, "errors": {"security_groups": "AccessDenied"}}}}
    f = cs.evaluate_aws(facts)
    net = [x for x in f if x.control_id == "AWS-NET-01"]
    assert sorted((x.resource, x.status) for x in net) == [
        ("security groups (r3)", "unknown"), ("sg-1 (r1)", "fail"), ("sg-2 (r1)", "pass"), ("sg-d1 (r1)", "pass"),
        ("sg-d2 (r2)", "pass")]
    assert "AccessDenied" in next(x.evidence for x in net if x.status == "unknown")
    assert next(x.evidence for x in net if x.status == "fail").endswith("open to the internet on 22")
    assert not any("regions compliant" in x.resource for x in f)
    assert sum(1 for x in f if x.control_id == "AWS-EBS-01" and x.status == "fail") == 1
    assert [x.status for x in f if x.control_id == "AWS-NET-02"].count("fail") == 2
    ec2 = [x for x in f if x.control_id == "AWS-EC2-01"]                  # r3 unreadable, so not 'na'
    assert sorted(x.status for x in ec2) == ["unknown"]


def test_unevaluated_native_services_become_findings_with_cost_warning():
    f = cs.evaluate_aws({"account_id": "1", "errors": {}, "services": [
        {"name": "Amazon GuardDuty", "status": "not enabled", "cost": "paid", "detail": ""},
        {"name": "IAM Access Analyzer", "status": "not enabled", "cost": "free", "detail": ""}]})
    by = {x.control_id: x for x in f}
    assert by["AWS-SVC-01"].status == "fail" and "paid" in by["AWS-SVC-01"].description
    assert by["AWS-IAM-12"].status == "fail" and "free" in by["AWS-IAM-12"].description


def test_gcp_iam_checks_and_unknown_when_apis_off():
    facts = {"project_id": "p", "errors": {"GCP-NET-01": "billing"}, "open_firewalls": None,
             "iam_bindings": [{"role": "roles/owner", "members": ["user:me@gmail.com"]},
                              {"role": "roles/editor", "members": ["serviceAccount:ci@p.iam.gserviceaccount.com"]},
                              {"role": "roles/storage.objectViewer", "members": ["allUsers"]}],
             "service_accounts": [{"email": "ci@p.iam.gserviceaccount.com", "user_keys": 1, "disabled": False}],
             "sinks": [{"name": "_Default", "filter": "x", "destination": "d"}], "data_access_logs": True, "buckets": []}
    by = {}
    for x in cs.evaluate_gcp(facts):
        by.setdefault(x.control_id, []).append(x.status)
    assert by["GCP-IAM-01"] == ["fail"] and by["GCP-IAM-02"] == ["fail"] and by["GCP-IAM-03"] == ["fail"]
    assert by["GCP-IAM-04"] == ["fail"] and by["GCP-LOG-02"] == ["fail"] and by["GCP-NET-01"] == ["unknown"]
    assert by["GCP-LOG-01"] == ["pass"]


def test_views_escape_every_dynamic_value():
    evil = "<img src=x onerror=alert(1)>"
    T_ = {"CARD": "#fff", "BORDER": "#ccc", "GOLD_L": "#a80", "MUTED": "#777", "TEXT": "#000", "GOLD": "#b80", "BG": "#fff"}
    html = V.table_html(["h" + evil], [[evil, V.badge(evil, "#f00"), V.Raw("<b>trusted</b>")]], T_)
    assert evil not in html and "&lt;img" in html and "<b>trusted</b>" in html
    assert evil not in V.count_cards({evil: evil}, T_)
    alert = {"mitre_technique": evil, "severity": "high", "raw_event": {"window_start_utc": "2026-09-01 10:00 UTC"}}
    assert evil not in V.mitre_grid([alert], T_) and evil not in V.timeline([alert], T_)
    assert evil not in V.services_html([{"name": evil, "status": evil, "cost": evil, "detail": evil}], T_)


def test_group_findings_puts_failures_first_and_counts():
    rows = [{"control_id": "A", "description": "a", "domain": "d", "severity": "low", "remediation": "r", "status": "pass"},
            {"control_id": "B", "description": "b", "domain": "d", "severity": "high", "remediation": "r", "status": "fail"},
            {"control_id": "B", "description": "b", "domain": "d", "severity": "high", "remediation": "r", "status": "pass"}]
    groups = V.group_findings(rows)
    assert [g["control_id"] for g in groups] == ["B", "A"]
    assert groups[0]["counts"] == {"fail": 1, "unknown": 0, "pass": 1, "na": 0}


def test_mitre_grid_marks_hits_and_keeps_quiet_techniques_visible():
    T_ = {"CARD": "#fff", "BORDER": "#ccc", "MUTED": "#777"}
    html = V.mitre_grid([{"mitre_technique": "T1562.008", "severity": "critical", "raw_event": {}}], T_)
    assert "Disable or Modify Cloud Logs" in html and "T1110" in html and "dashed" in html


def test_simulator_is_reproducible_and_labelled_as_simulated():
    e1, t1 = sim.simulate("AWS", 3, 5)
    e2, t2 = sim.simulate("AWS", 3, 5)
    assert len(e1) == len(e2) and [x["scenario"] for x in t1] == [x["scenario"] for x in t2]
    assert all(e["raw"].get("simulated") for e in e1[:50]) and len(t1) == 7


def test_detection_regression_on_simulated_attacks():
    """Regression guard, not an accuracy claim: the pipeline must keep finding the injected attacks without drowning them."""
    detected = total = good = alerts_n = 0
    for seed, cloud, lstm in ((7, "AWS", True), (8, "GCP", True), (9, "AWS", False), (10, "GCP", False)):
        events, truth = sim.simulate(cloud, 5, seed)
        alerts, _, _ = ah.run_hunt_on_events(events, use_lstm=lstm)
        r = sim.evaluate(alerts, truth)
        detected += r["detected"]
        total += r["total"]
        good += r["alerts"] - r["false_positive_alerts"]
        alerts_n += r["alerts"]
    assert detected / total >= 0.9 and good / alerts_n >= 0.85


def test_evaluate_counts_false_positives_and_missed_attacks():
    t0 = datetime(2026, 9, 1, 10, 0, tzinfo=timezone.utc)
    truth = [{"scenario": "S1", "actor": "a", "technique": "T1", "start": t0, "end": t0},
             {"scenario": "S2", "actor": "b", "technique": "T2", "start": t0, "end": t0}]
    mk = lambda actor, hh: {"actor": actor, "triggered_by": "rule", "raw_event": {"window_start_utc": f"2026-09-01 {hh} UTC"}}  # noqa: E731
    r = sim.evaluate([mk("a", "10:00"), mk("zzz", "03:00")], truth)
    assert r["detected"] == 1 and r["false_positive_alerts"] == 1 and r["recall"] == 0.5 and r["precision"] == 0.5


def test_new_identity_whose_first_activity_is_a_burst_is_flagged():
    start, evs = _baseline()
    t = start + timedelta(hours=8)
    evs += [_ev(t + timedelta(seconds=i), actor="stranger", name="ListObjects", ip="198.51.100.77") for i in range(60)]
    alerts, _, _ = ah.run_hunt_on_events(evs)
    assert any(a.actor == "stranger" for a in alerts)


def test_consecutive_windows_merge_into_one_incident():
    start, evs = _baseline()
    t = start + timedelta(hours=8)
    evs += [_ev(t + timedelta(seconds=i * 6), actor="alice", name="ListObjects") for i in range(100)]   # spans 2 windows
    alerts, _, _ = ah.run_hunt_on_events(evs)
    assert sum(1 for a in alerts if a.actor == "alice") == 1


def test_seed_script_creates_scannable_resources_and_deletes_everything(monkeypatch):
    from moto import mock_aws
    import boto3
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import seed_aws_lab as seed
    real = cc._scan_region
    monkeypatch.setattr(cc, "_scan_region", lambda ak, sk, r: real(ak, sk, r) if r == "us-east-1" else {"region": r, "errors": {}})
    monkeypatch.setattr(cc.creds, "get", lambda s, k: {"access_key_id": "testing", "secret_access_key": "testing",
                                                        "region": "us-east-1"}.get(k) if s == "aws" else None)
    with mock_aws():
        sess = boto3.Session(region_name="us-east-1")
        seed.create(sess, "us-east-1", with_dynamodb=False)
        seed.create(sess, "us-east-1", with_dynamodb=False)                 # idempotent
        findings = cs.evaluate_aws(cc.fetch_aws_facts())
        bad = {(f.control_id, f.resource.split(" ")[0]) for f in findings if f.status == "fail"}
        assert ("AWS-IAM-07", "guardian-lab-alice") in bad and ("AWS-IAM-11", "guardian-lab-bob") in bad
        assert any(c == "AWS-S3-01" and "open" in r for c, r in bad)
        seed.delete(sess, "us-east-1")
        seed.delete(sess, "us-east-1")                                       # harmless when nothing is left
        assert boto3.client("iam").list_users()["Users"] == [] and boto3.client("s3").list_buckets()["Buckets"] == []
        assert boto3.client("iam").list_roles()["Roles"] == []


def test_database_v2_file_is_backed_up_when_upgraded(tmp_path, monkeypatch):
    import sqlite3
    p = tmp_path / "old.db"
    with sqlite3.connect(p) as c:
        c.execute("CREATE TABLE scan_runs (cloud TEXT)")
        c.execute("PRAGMA user_version = 2")
    monkeypatch.setattr(db, "DB_PATH", p)
    db.init_db()
    assert p.with_suffix(".v2.bak").exists()
    assert db.load_inventory() == {}


def test_inventory_and_evaluation_roundtrip_through_the_database():
    facts = sample_facts("AWS")
    db.save_scan("AWS", cs.evaluate_aws(facts), "live", "d", {}, inventory=facts["inventory"])
    assert db.load_inventory()["AWS"]["data"]["counts"]["S3 buckets"] == 2
    db.save_anomalies("SIM-AWS", "sim", [], {"events": 1, "windows": 1, "seconds": 0.1}, "n", evaluation={"recall": 1.0})
    assert db.load_hunt_runs()["SIM-AWS"]["evaluation"] == {"recall": 1.0}


def test_ui_overview_inventory_and_simulation_lab():
    seed_scans(("AWS",))
    at = _app()
    at.run()
    assert not at.exception
    vals = {m.label: m.value for m in at.metric}
    assert int(vals["Assets discovered"]) > 0 and int(vals["Controls evaluated"]) >= 20
    [b for b in at.button if b.label == "Generate and hunt (simulated)"][0].click().run()
    assert not at.exception
    vals = {m.label: m.value for m in at.metric}
    assert vals["Attacks detected"].endswith("/7") and float(vals["Recall"]) >= 0.85
    html = " ".join(m.value for m in at.markdown)
    assert "SIMULATED" in html and "T1562.008" in html


def test_ui_all_tabs_exist():
    at = _app()
    at.run()
    assert [t.label for t in at.tabs] == ["Overview", "Connect", "Inventory", "Scan Results", "Threat Intelligence",
                                          "Threat Hunting", "Maturity Scorecard"]


# ================= fixes found by the first real scans =================

def test_live_user_listing_sees_users_the_stale_credential_report_misses(monkeypatch):
    from moto import mock_aws
    import boto3
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    real = cc._scan_region
    monkeypatch.setattr(cc, "_scan_region", lambda ak, sk, r: real(ak, sk, r) if r == "us-east-1" else {"region": r, "errors": {}})
    # AWS refreshes the report only every 4 hours: simulate a report that knows nothing about the new users
    stale_report = [{"user": "<root_account>", "mfa_active": "true", "access_key_1_active": "false",
                     "access_key_2_active": "false", "password_last_used": "N/A"}]
    monkeypatch.setattr(cc, "_credential_report", lambda iam: stale_report)
    with mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_user(UserName="fresh-alice")
        iam.create_login_profile(UserName="fresh-alice", Password="Xx!12345abcdefgh")
        iam.create_user(UserName="fresh-bot")
        iam.create_access_key(UserName="fresh-bot")
        facts = cc.fetch_aws_facts()
        findings = cs.evaluate_aws(facts)
    names = {u["name"]: u for u in facts["users"]}
    assert names["fresh-alice"]["has_password"] and not names["fresh-alice"]["mfa"]
    assert len(names["fresh-bot"]["keys"]) == 1
    assert any(f.control_id == "AWS-IAM-07" and f.resource == "fresh-alice" and f.status == "fail" for f in findings)


def test_live_user_lookup_failure_falls_back_to_report_and_says_so(monkeypatch):
    from moto import mock_aws
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    real = cc._scan_region
    monkeypatch.setattr(cc, "_scan_region", lambda ak, sk, r: real(ak, sk, r) if r == "us-east-1" else {"region": r, "errors": {}})
    monkeypatch.setattr(cc, "build_users_live", lambda iam, **k: (_ for _ in ()).throw(RuntimeError("AccessDenied: iam:GetLoginProfile")))
    with mock_aws():
        facts = cc.fetch_aws_facts()
    assert "credential report" in facts["errors"]["AWS-IAM-07"] and "AccessDenied" in facts["errors"]["AWS-IAM-07"]


def test_unreadable_service_status_carries_its_reason_into_the_finding():
    f = cs.evaluate_aws({"account_id": "1", "errors": {}, "services": [
        {"name": "Amazon GuardDuty", "status": "unknown", "cost": "paid",
         "detail": "AccessDeniedException: not authorized to perform guardduty:ListDetectors"}]})
    gd = next(x for x in f if x.control_id == "AWS-SVC-01")
    assert gd.status == "unknown" and "guardduty:ListDetectors" in gd.evidence
    from modules.hints import explain
    assert "GuardianReadOnly" in explain(gd.evidence)


def test_guardduty_severity_bands():
    assert cc._guardduty_severity(None) == "medium"
    assert cc._guardduty_severity(2.0) == "low"
    assert cc._guardduty_severity(5.0) == "medium"
    assert cc._guardduty_severity(7.5) == "high"
    assert cc._guardduty_severity(8.9) == "critical"


def test_access_analyzer_findings_are_read_not_just_counted():
    class _AA:
        def list_findings(self, analyzerArn, filter):
            return {"findings": [{"resourceType": "AWS::S3::Bucket", "resource": "arn:aws:s3:::demo-bucket",
                                  "isPublic": True, "id": "f1"}]}
    out = cc._access_analyzer_findings(_AA(), "arn:aws:access-analyzer:us-east-1:1:analyzer/x")
    assert out == [{"title": "AWS::S3::Bucket is reachable from outside the account", "severity": "high",
                   "resource": "arn:aws:s3:::demo-bucket", "detail": "f1"}]


def test_guardduty_findings_are_read_with_real_titles_and_severity():
    class _GD:
        def list_findings(self, DetectorId, FindingCriteria, MaxResults):
            return {"FindingIds": ["id1"]}

        def get_findings(self, DetectorId, FindingIds):
            return {"Findings": [{"Title": "Unusual console login", "Severity": 8.0, "Type": "UnauthorizedAccess:X",
                                  "Resource": {"ResourceType": "AccessKey"}}]}
    out = cc._guardduty_findings(_GD(), "det1")
    assert out == [{"title": "Unusual console login", "severity": "high", "resource": "AccessKey",
                   "detail": "UnauthorizedAccess:X"}]


def test_guardduty_findings_empty_when_no_ids_without_calling_get_findings():
    class _GD:
        def list_findings(self, DetectorId, FindingCriteria, MaxResults):
            return {"FindingIds": []}

        def get_findings(self, *a, **k):
            raise AssertionError("should not be called with no finding ids")
    assert cc._guardduty_findings(_GD(), "det1") == []


def test_security_hub_findings_are_read_with_title_severity_and_resource():
    class _SH:
        def get_findings(self, Filters, MaxResults):
            return {"Findings": [{"Title": "S3 Bucket has public read access", "Severity": {"Label": "HIGH"},
                                  "Resources": [{"Id": "arn:aws:s3:::demo"}], "ProductName": "Security Hub"}]}
    out = cc._security_hub_findings(_SH())
    assert out == [{"title": "S3 Bucket has public read access", "severity": "high",
                   "resource": "arn:aws:s3:::demo", "detail": "Security Hub"}]


def test_services_html_counts_native_findings_and_native_findings_html_lists_them():
    services = [{"name": "Amazon GuardDuty", "status": "enabled", "cost": "paid", "detail": "", "findings":
                [{"title": "Unusual console login", "severity": "high", "resource": "AccessKey", "detail": ""}]},
               {"name": "AWS Config", "status": "not enabled", "cost": "paid", "detail": "", "findings": None}]
    html = V.services_html(services, {"BORDER": "#000", "MUTED": "#888"})
    assert ">1<" in html   # GuardDuty's open-findings count
    assert ">-<" in html   # AWS Config: findings is None, not checked
    detail = V.native_findings_html(services, {"BORDER": "#000", "MUTED": "#888"})
    assert "Unusual console login" in detail and "AccessKey" in detail
    assert V.native_findings_html([{"name": "x", "status": "not enabled", "cost": "", "detail": "", "findings": None}],
                                  {"BORDER": "#000", "MUTED": "#888"}) != ""   # falls back to the empty message, not a crash


def test_own_scanner_reads_are_set_aside_but_its_writes_still_alert():
    start, evs = _baseline()
    t = start + timedelta(hours=8)
    evs += [_ev(t + timedelta(seconds=i), actor="guardian-scanner", name="DescribeSecurityGroups") for i in range(150)]
    # version 17: untagged reads only count as GUARDIAN's when they come before the scanner's first tagged call
    tagged = _ev(t + timedelta(hours=1), actor="guardian-scanner", name="ListBuckets")
    tagged["agent"] = "GUARDIAN/22 Boto3/1.35"
    evs.append(tagged)
    noisy, _, _ = ah.run_hunt_on_events(evs)
    quiet, note, stats = ah.run_hunt_on_events(evs, own_actors={"guardian-scanner"})
    assert any(a.actor == "guardian-scanner" for a in noisy)
    assert not any(a.actor == "guardian-scanner" for a in quiet)
    assert stats["own_scan_events_ignored"] == 151 and "set aside" in note
    evs.append(_ev(t + timedelta(minutes=30), actor="guardian-scanner", name="CreateAccessKey"))
    still, _, _ = ah.run_hunt_on_events(evs, own_actors={"guardian-scanner"})
    assert any(a.actor == "guardian-scanner" and a.title == "New access key created" for a in still)


def test_rules_still_fire_when_there_are_too_few_windows_for_the_models():
    t = datetime(2026, 9, 1, 6, 0, tzinfo=timezone.utc)
    evs = [_ev(t), _ev(t + timedelta(minutes=10), name="StopLogging"),
           _ev(t + timedelta(minutes=20), actor="bob", name="google.iam.v1.IAMPolicy.SetIamPolicy")]
    alerts, note, stats = ah.run_hunt_on_events(evs)
    assert {a.title for a in alerts} == {"CloudTrail logging stopped", "IAM policy changed"}
    assert "only the high-confidence rules and evidence rules ran" in note and stats["models_ran"] is False

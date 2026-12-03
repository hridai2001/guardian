"""Control-level scoring, check wording, new checks (KMS rotation, CloudTrail S3 data events, inline
user policies, GCP log metrics and alerts), service status wording, stack-aware advisory priority, inferred ATT&CK
techniques, all-region CloudTrail hunting, borderline and same-provider alert handling, and the in-app demo."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from modules import anomaly_hunt as ah, cis_mapping, cis_scanner as cs, cloud_connectors as cc, db
from modules import log_sources as ls, scoring, threat_feeds as tf, threat_intel as ti, views as V
from fixtures import SAMPLE_ADVISORIES, sample_facts, seed_scans

THEME = dict(BG="#000", CARD="#111", BORDER="#333", TEXT="#eee", MUTED="#999", GOLD="#c9a84c", GOLD_L="#e5c76b", TAB_ON="#fff")


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    db.init_db()


def _app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=60)


def _rows(findings, cloud="AWS"):
    return [{**f.__dict__, "cloud": cloud} for f in findings]


# ---------------- the demo lives inside the app only ----------------

def test_demo_lives_inside_the_app_only():
    root = Path(__file__).resolve().parent.parent
    assert not (root / "demo").exists() and not (root / "tools" / "build_static_demo.py").exists()
    assert not (root / "tools" / "static_demo").exists()
    text = (root / "app.py").read_text(encoding="utf-8")
    for needle in ("Load demo data instead", "Load demo advisories", "Load quick demo alerts"):
        assert needle in text


def test_demo_advisories_survive_a_feed_refresh_and_are_labelled():
    from modules.threat_intel import DEMO_ADVISORIES
    db.save_advisories([{**d} for d in DEMO_ADVISORIES], {})
    db.save_advisories([{"advisory_id": "NVD:CVE-2026-1", "title": "n", "source": "NVD", "mitre_technique": "-", "text": "y"}], {})
    ids = {a["advisory_id"] for a in db.load_advisories()}
    assert {"DEMO:1", "NVD:CVE-2026-1"} <= ids
    from modules import exports
    from modules.threat_intel import score_advisories
    advs = db.load_advisories()
    rows = exports.advisory_rows(score_advisories("s3 bucket iam", advs), advs, {}, "TF-IDF")
    assert {r["data_source"] for r in rows} >= {"demo", "live feed"}


# ---------------- control-level scoring ----------------

def test_seventeen_regional_failures_are_one_control():
    rows = [{"cloud": "AWS", "control_id": "AWS-EBS-01", "description": "EBS default encryption is disabled",
             "domain": "Storage", "severity": "medium", "status": "fail", "resource": f"EBS ({r})"} for r in range(17)]
    rows.append({"cloud": "AWS", "control_id": "AWS-S3-01", "description": "S3 bucket may be publicly accessible",
                 "domain": "Storage", "severity": "critical", "status": "pass", "resource": "b"})
    ctrl = scoring.control_summary(rows)
    assert len(ctrl) == 2
    ebs = next(c for c in ctrl if c["control_id"] == "AWS-EBS-01")
    assert ebs["status"] == "fail" and ebs["failing_resources"] == 17 and ebs["check"] == "EBS encryption by default is enabled"
    hd = scoring.headline(ctrl)
    assert hd["failed"] == 1 and hd["failing_resources"] == 17 and hd["evaluated"] == 2
    assert scoring.domain_scores(ctrl)["Storage"] == {"passed": 1, "evaluated": 2, "score": 50}


def test_control_with_an_unreadable_region_and_no_failure_is_unknown_not_pass():
    rows = [{"cloud": "AWS", "control_id": "AWS-EC2-01", "description": "d", "domain": "Compute", "severity": "medium",
             "status": s, "resource": r} for s, r in (("pass", "16 of 17 regions compliant"), ("unknown", "instances (x)"))]
    assert scoring.control_summary(rows)[0]["status"] == "unknown"
    assert scoring.domain_scores(scoring.control_summary(rows)) == {}


def test_control_severity_follows_the_worst_failing_resource():
    rows = [{"cloud": "GCP", "control_id": "GCP-NET-01", "description": "Firewall rule open to the internet on admin ports",
             "domain": "Network", "severity": "high", "status": "pass", "resource": "a"},
            {"cloud": "GCP", "control_id": "GCP-NET-01", "description": "Firewall rule open to the internet on 22",
             "domain": "Network", "severity": "critical", "status": "fail", "resource": "allow-ssh"}]
    c = scoring.control_summary(rows)[0]
    assert c["severity"] == "critical" and c["description"].endswith("on 22")


def test_risk_counts_each_control_once():
    one = [{"cloud": "AWS", "control_id": "A", "description": "", "domain": "Network", "severity": "low",
            "status": "fail", "resource": str(i)} for i in range(50)]
    other = [{"cloud": "AWS", "control_id": "B", "description": "", "domain": "IAM", "severity": "low",
              "status": "pass", "resource": "x"}]
    assert scoring.control_risk(scoring.control_summary(one + other)) == 5.0


# ---------------- check wording ----------------

@pytest.mark.parametrize("cloud", ["AWS", "GCP", "Azure"])
def test_every_control_the_evaluators_produce_has_a_check_text_and_a_cis_entry(cloud):
    facts = sample_facts(cloud)
    if cloud == "GCP":
        facts["log_metrics"], facts["alert_policies"] = [], []
    if cloud == "AWS":
        for r in facts["regions"].values():
            r["kms_keys"] = []
    ids = {f.control_id for f in cs.EVALUATORS[cloud](facts)}
    assert ids <= set(cs.CHECK_TEXT), ids - set(cs.CHECK_TEXT)
    missing = {i for i in ids if cis_mapping.lookup(i, cloud)["confidence"] == "unknown control"}
    assert missing <= {"GCP-IAM-01"}, missing        # GCP-IAM-01 has never had a confirmed CIS section


def test_a_passing_row_reads_as_the_compliant_state():
    assert cs.check_text("AWS-IAM-02") == "Root account has MFA enabled"
    assert cs.check_text("UNKNOWN-1", "fallback text") == "fallback text"


# ---------------- new AWS checks ----------------

class _FakeKms:
    def __init__(self, keys):
        self.keys = keys

    def get_paginator(self, name):
        data = {"list_aliases": [{"Aliases": [{"AliasName": "alias/app", "TargetKeyId": "k1"}]}],
                "list_keys": [{"Keys": [{"KeyId": k["KeyId"]} for k in self.keys]}]}[name]

        class _P:
            def paginate(self_inner):
                return data
        return _P()

    def describe_key(self, KeyId):
        return {"KeyMetadata": next(k for k in self.keys if k["KeyId"] == KeyId)}

    def get_key_rotation_status(self, KeyId):
        return {"KeyRotationEnabled": next(k for k in self.keys if k["KeyId"] == KeyId).get("rot", False)}


def test_kms_reads_only_rotatable_customer_keys():
    keys = [{"KeyId": "k1", "KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"},
            {"KeyId": "k2", "KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS", "rot": True},
            {"KeyId": "k3", "KeyManager": "AWS", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"},
            {"KeyId": "k4", "KeyManager": "CUSTOMER", "KeyState": "PendingDeletion", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"},
            {"KeyId": "k5", "KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "RSA_2048", "Origin": "AWS_KMS"}]
    out = cc.kms_customer_keys(_FakeKms(keys))
    assert [(k["id"], k["alias"], k["rotation"]) for k in out] == [("k1", "alias/app", False), ("k2", "", True)]


@pytest.mark.parametrize("selectors,expected", [
    ({"EventSelectors": [{"DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]}, "all"),
    ({"EventSelectors": [{"DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3:::b1/"]}]}]}, "some"),
    ({"EventSelectors": [{"ReadWriteType": "All", "DataResources": []}]}, "none"),
    ({"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]},
                                                     {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}]}]}, "all"),
    ({"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]}, "none"),
])
def test_s3_data_event_coverage(selectors, expected):
    assert cc.s3_data_event_coverage(selectors) == expected


def test_new_aws_checks_evaluate():
    f = sample_facts("AWS")
    f["users"][0].update({"managed_policies": 1, "inline_policies": 1})
    f["users"][1].update({"managed_policies": 0, "inline_policies": 0})
    f["trails"][0]["s3_data_events"] = "none"
    for r in f["regions"].values():
        r["kms_keys"] = []
    f["regions"]["us-east-1"]["kms_keys"] = [{"id": "k1", "alias": "alias/app", "state": "Enabled", "rotation": False}]
    by = {(x.control_id, x.resource): x for x in cs.evaluate_aws(f)}
    assert by[("AWS-IAM-13", "demo-alice")].status == "fail" and by[("AWS-IAM-13", "demo-ci")].status == "pass"
    assert by[("AWS-IAM-10", "demo-alice")].evidence == "1 managed and 1 inline policies attached directly"
    assert by[("AWS-LOG-06", "demo-trail")].status == "fail"
    assert by[("AWS-KMS-01", "alias/app (us-east-1)")].status == "fail"
    assert [k for k in by if k[0] == "AWS-KMS-01"] == [("AWS-KMS-01", "alias/app (us-east-1)")]   # no summary rows
    for r in f["regions"].values():
        r["kms_keys"] = []
    kms = [x for x in cs.evaluate_aws(f) if x.control_id == "AWS-KMS-01"]
    assert [x.status for x in kms] == ["na"] and "no customer-managed KMS keys" in kms[0].evidence


def test_older_saved_scans_do_not_invent_new_check_results():
    ids = {x.control_id for x in cs.evaluate_aws(sample_facts("AWS"))}
    assert not ids & {"AWS-IAM-13", "AWS-LOG-06", "AWS-KMS-01"}


# ---------------- GCP log metrics and alerts ----------------

OWNER = cc.GCP_MONITORING_FILTERS["GCP-MON-01"]


def test_monitoring_coverage_matches_cis_filters_ignoring_spacing_and_needs_an_enabled_alert():
    metrics = [{"name": "owner-changes", "filter": "  " + OWNER.replace(" AND ", "\nAND ").lower()},
               {"name": "fw", "filter": cc.GCP_MONITORING_FILTERS["GCP-MON-04"]}]
    policies = [{"name": "p1", "enabled": True, "filters": ['metric.type="logging.googleapis.com/user/owner-changes"']},
                {"name": "p2", "enabled": False, "filters": ['metric.type="logging.googleapis.com/user/fw"']}]
    cov = cc.monitoring_coverage(metrics, policies)
    assert cov["GCP-MON-01"] == {"metrics": ["owner-changes"], "alerted": ["owner-changes"]}
    assert cov["GCP-MON-04"] == {"metrics": ["fw"], "alerted": []}
    assert cov["GCP-MON-08"] == {"metrics": [], "alerted": []}
    assert cc.monitoring_coverage(metrics, None)["GCP-MON-01"]["alerted"] is None


def test_gcp_monitoring_findings():
    f = sample_facts("GCP")
    f["log_metrics"] = [{"name": "owner-changes", "filter": OWNER},
                        {"name": "fw", "filter": cc.GCP_MONITORING_FILTERS["GCP-MON-04"]}]
    f["alert_policies"] = [{"name": "p", "enabled": True, "filters": ['metric.type="logging.googleapis.com/user/owner-changes"']}]
    by = {x.control_id: x for x in cs.evaluate_gcp(f)}
    assert by["GCP-MON-01"].status == "pass" and "has an alert policy" in by["GCP-MON-01"].evidence
    assert by["GCP-MON-04"].status == "fail" and "no enabled alert policy" in by["GCP-MON-04"].evidence
    assert by["GCP-MON-08"].status == "fail" and by["GCP-MON-08"].evidence.startswith("no log-based metric uses the CIS filter")
    f["log_metrics"] = None
    assert {x.status for x in cs.evaluate_gcp(f) if x.control_id.startswith("GCP-MON")} == {"unknown"}


class _Resp:
    def __init__(self, code, body, text=""):
        self.status_code, self._body, self.text = code, body, text

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def test_gcp_rest_list_pages_and_retries_with_a_quota_project():
    calls = []

    class _S:
        def get(self, url, params=None, headers=None, timeout=None):
            calls.append((params, dict(headers or {})))
            if not headers:
                return _Resp(403, {}, "requires a quota project")
            if not params:
                return _Resp(200, {"metrics": [{"name": "a"}], "nextPageToken": "t"})
            return _Resp(200, {"metrics": [{"name": "b"}]})
    assert [m["name"] for m in cc._gcp_list(_S(), "u", "metrics", "proj")] == ["a", "b"]
    assert calls[-1][1] == {"x-goog-user-project": "proj"}


# ---------------- service status wording ----------------

def test_subscription_required_means_not_enabled_with_a_plain_note():
    from botocore.exceptions import ClientError
    exc = ClientError({"Error": {"Code": "SubscriptionRequiredException", "Message": "needs a subscription"}}, "ListDetectors")
    svc = cc._service_from_error("Amazon GuardDuty", "paid", "Threat detection", exc)
    assert svc["status"] == "not enabled" and svc["detail"] == "Threat detection"
    assert svc["note"].startswith("Not activated") and "SubscriptionRequiredException" in svc["error"]
    html = V.services_html([svc], THEME)
    assert "Not activated" in html and "An error occurred" not in html
    f = sample_facts("AWS")
    f["services"] = [svc]
    gd = next(x for x in cs.evaluate_aws(f) if x.control_id == "AWS-SVC-01")
    assert gd.status == "fail" and "SubscriptionRequiredException" in gd.evidence


def test_older_saved_services_hide_the_raw_error():
    old = {"name": "Amazon GuardDuty", "status": "unknown", "cost": "paid", "findings": None,
           "detail": "An error occurred (SubscriptionRequiredException) when calling the ListDetectors operation"}
    html = V.services_html([old], THEME)
    assert "An error occurred" not in html and "Not activated" in html


def test_timeline_with_one_alert_draws_a_bar_not_a_block():
    html = V.timeline([{"severity": "medium", "raw_event": {"window_start_utc": "2026-10-22 10:55 UTC"}}], THEME)
    assert html.count("title=") >= 24 and "max-width:40px" in html


# ---------------- threat intelligence ----------------

STACK = {"clouds": {"AWS", "GCP"}, "services": {"AWS": {"S3", "IAM"}, "GCP": {"IAM"}}}


@pytest.mark.parametrize("adv,subject", [
    ({"source": "NVD", "text": "Spinnaker is an open source, multi-cloud continuous delivery platform. AWS"}, "Spinnaker"),
    ({"source": "NVD", "text": "Camaleon CMS versions 2.4 through 2.9 allow ... in the AWS S3 uploader."}, "Camaleon CMS"),
    ({"source": "NVD", "text": "Missing cryptographic key commitment in the AWS SDK for Ruby may allow x."}, "AWS SDK for Ruby"),
    ({"source": "NVD", "text": "OpenBao's AWS Plugin generates AWS access credentials based on IAM policies."}, "OpenBao's AWS Plugin"),
    ({"source": "NVD", "text": "Azure Networking Elevation of Privilege Vulnerability"}, "Azure Networking"),
    ({"source": "NVD", "text": "A flaw was found in Undertow. A remote attacker can do things."}, "Undertow"),
    ({"source": "CISA KEV", "vendor": "Google", "product": "Chromium V8", "text": "x"}, "Google Chromium V8"),
    ({"source": "CISA KEV", "title": "CVE-2026-1: Cisco Secure Firewall - Cisco thing", "text": "x"}, "Cisco Secure Firewall"),
    ({"source": "AlienVault OTX", "text": "AWS credential theft campaign"}, ""),
])
def test_subject_of(adv, subject):
    assert ti.subject_of(adv) == subject


@pytest.mark.parametrize("adv,score", [
    ({"source": "NVD", "vendor": "Amazon", "product": "Amazon S3", "text": "x"}, 1.0),
    ({"source": "AlienVault OTX", "title": "Campaign", "text": "attackers steal AWS IAM keys"}, 0.8),
    ({"source": "NVD", "text": "Missing key commitment in the AWS SDK for Ruby may allow x."}, 0.4),
    ({"source": "AlienVault OTX", "title": "LLMjacking", "text": "abuse of Google Cloud billing"}, 0.6),
    ({"source": "AlienVault OTX", "title": "x", "text": "a wordpress campaign"}, 0.35),
    ({"source": "NVD", "text": "Spinnaker is a delivery platform that reads AWS metadata."}, 0.2),
    ({"source": "NVD", "text": "Google Chromium V8 out of bounds write", "vendor": "Google", "product": "Chromium V8"}, 0.2),
    ({"source": "NVD", "text": "Azure Monitor Agent allows things.", "vendor": "Microsoft", "product": "Azure Monitor Agent"}, 0.15),
])
def test_applicability_scale(adv, score):
    assert ti.applicability(adv, STACK)[0] == score


def test_stack_is_built_from_inventory_counts_and_enabled_apis():
    stack = ti.build_stack({"AWS": [], "GCP": []},
                           {"AWS": {"data": {"counts": {"S3 buckets": 3, "EC2 instances": 0, "IAM users": 4}}},
                            "GCP": {"data": {"counts": {}, "enabled_services": ["bigquery.googleapis.com"]}}})
    assert stack["services"]["AWS"] == {"S3", "IAM"} and stack["services"]["GCP"] == {"BigQuery"}


@pytest.mark.parametrize("text,tech", [
    ("SSRF lets an attacker read the instance metadata service credentials", "T1552.005"),
    ("LiteLLM PyPI package compromised to steal cloud credentials", "T1195.002"),
    ("Path traversal in the web console", "T1190"),
    ("Google Chromium V8 out of bounds write", "T1189"),
    ("Improper privilege management in the agent", "T1068"),
    ("a quiet changelog entry", "-"),
])
def test_infer_technique(text, tech):
    assert ti.infer_technique(text) == tech


def test_priority_puts_an_in_stack_advisory_above_a_third_party_one_with_more_shared_words():
    advs = [{"advisory_id": "NVD:CVE-2026-1", "title": "t1", "source": "NVD", "mitre_technique": "-",
             "text": "Spinnaker is a platform. IAM credentials authentication privilege escalation access keys MFA bucket."},
            {"advisory_id": "NVD:CVE-2026-2", "title": "t2", "source": "NVD", "mitre_technique": "-",
             "text": "Public bucket exposure through leaked access keys.", "vendor": "Amazon", "product": "Amazon S3"}]
    text = ti.score_advisories("IAM credentials authentication privilege escalation access keys MFA bucket", advs)
    assert text[0].advisory_id == "NVD:CVE-2026-1"
    ranked = ti.prioritise(text, advs, STACK)
    assert ranked[0].advisory_id == "NVD:CVE-2026-2" and ranked[0].applicability == 1.0
    sp = ranked[1]
    assert sp.relevance == round(ti.TEXT_WEIGHT * sp.text_score + ti.STACK_WEIGHT * 0.2, 2)
    assert sp.mitre_technique == "T1068" and sp.mitre_origin == "inferred"


def test_nvd_cpe_vendor_and_product():
    cve = {"configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:google:cloud_shell:*:*:*:*:*:*:*:*"}]}]}]}
    assert tf.cpe_vendor_product(cve) == ("Google", "Cloud Shell")
    assert tf.cpe_vendor_product({}) == ("", "")


def test_overview_and_threat_intel_show_the_same_ranking():
    seed_scans(("AWS",))
    db.save_advisories([{**d} for d in SAMPLE_ADVISORIES], {})
    at = _app()
    at.run()
    assert not at.exception
    overview = next(m.value for m in at.markdown if "Why it applies" in m.value)
    first_ti = next(m.value for m in at.markdown if m.value.startswith("<strong>") and "TEST" in m.value)
    title = first_ti.split("</strong>")[0].replace("<strong>", "")
    assert overview.index(title) < min(overview.index(d["title"]) for d in SAMPLE_ADVISORIES if d["title"] != title)


# ---------------- threat hunting ----------------

def test_aws_hunt_reads_every_region_and_reports_caps_and_failures():
    class _CT:
        def __init__(self, reg):
            self.reg = reg

        def get_paginator(self, name):
            reg = self.reg

            class _P:
                def paginate(self_inner, **kw):
                    if reg == "eu-west-1":
                        raise RuntimeError("AccessDenied")
                    n = 3 if reg == "sa-east-1" else 1
                    detail = json.dumps({"userIdentity": {"type": "IAMUser", "userName": "eve"}, "awsRegion": reg})
                    return [{"Events": [{"EventId": f"{reg}-{i}", "EventName": "RunInstances",
                                         "EventTime": datetime(2026, 9, 1, 10, i, tzinfo=timezone.utc),
                                         "CloudTrailEvent": detail} for i in range(n)]}]
            return _P()

    class _EC2:
        def describe_regions(self):
            return {"Regions": [{"RegionName": r} for r in ("us-east-1", "eu-west-1", "sa-east-1")]}

    class _Sess:
        def client(self, name, region_name=None):
            return _EC2() if name == "ec2" else _CT(region_name)

    import modules.cloud_connectors as ccm
    orig = ccm.aws_session
    ccm.aws_session = lambda: (_Sess(), "ap-southeast-1")
    try:
        info = {}
        events = ls.fetch_aws_events(hours=1, max_events=3, info=info)
    finally:
        ccm.aws_session = orig
    assert {e["region"] for e in events} == {"us-east-1", "sa-east-1"} and len(events) == 4
    assert info["regions_read"] == ["sa-east-1", "us-east-1"] and info["regions_capped"] == ["sa-east-1"]
    note = ls.describe_fetch(info)
    assert "2 regions" in note and "sa-east-1" in note and "Could not read eu-west-1" in note


def _events(actor, ips_by_window):
    base = datetime(2026, 10, 1, 9, 0, tzinfo=timezone.utc)
    out = []
    for i, ip in enumerate(ips_by_window):
        for j in range(3):
            out.append({"time": base + timedelta(minutes=5 * i, seconds=j), "actor": actor, "ip": ip, "region": "us",
                        "name": "ListBuckets" if j else "GetCallerIdentity", "service": "s", "error": None, "root": False, "raw": {}})
    return out


def test_new_ip_windows_remember_the_actors_earlier_addresses():
    ws = ah.build_windows(_events("alice", ["2001:db8::1"] * 6 + ["203.0.113.7"]), "UTC")
    assert ws[-1]["new_ip"] == 1 and ws[-1]["known_ips"] == ["2001:db8::1"]
    assert ws[2]["known_ips"] == []


def test_borderline_model_score_is_rated_low(monkeypatch):
    class _Forest:
        def __init__(self, **kw):
            pass

        def fit(self, X):
            self.n = len(X)
            return self

        def decision_function(self, X):
            import numpy as np
            return np.array([0.1] * (self.n - 1) + [-0.005])

        def predict(self, X):
            import numpy as np
            return np.array([1] * (self.n - 1) + [-1])
    monkeypatch.setattr(ah, "IsolationForest", _Forest)
    alerts, _, _ = ah.run_hunt_on_events(_events("alice", ["198.51.100.1"] * 20 + ["203.0.113.7"]), tz_name="UTC")
    a = next(x for x in alerts if x.src_ip == "203.0.113.7")
    assert a.severity == "low" and a.raw_event["borderline"] is True
    assert any("borderline model score" in e for e in a.raw_event["evidence"])


def test_same_provider_review_and_rerate():
    alert = {"src_ip": "203.0.113.200", "raw_event": {"evidence": ["source IP never seen for this actor"],
                                                       "actor_known_ips": ["2001:db8::1", "198.51.100.201"]}}
    reps = {"203.0.113.200": {"score": 0, "isp": "Example Telecom One"},
            "2001:db8::1": {"score": 0, "isp": "Example Telecom One"},
            "198.51.100.201": {"score": 0, "isp": "Example Telecom Two"}}
    sev, why = ah.same_provider_review(alert, reps)
    assert sev == "low" and "1 address(es)" in why
    assert ah.same_provider_review(alert, {**reps, "203.0.113.200": {"score": 80, "isp": "Example Telecom One"}}) is None
    assert ah.same_provider_review({**alert, "raw_event": {"evidence": [], "actor_known_ips": ["2001:db8::1"]}}, reps) is None
    ev = ah.AnomalyEvent("Activity from a previously unseen source IP", "d", "T1078.004", -0.003, "medium",
                         {"evidence": ["source IP never seen for this actor"]}, "203.0.113.200", "a", "isolation forest")
    db.save_anomalies("GCP", "live", [ev], {"events": 1, "windows": 1, "seconds": 0.0}, "n")
    aid = db.load_anomalies()[0]["id"]
    db.rerate_anomaly(aid, "low", why)
    db.rerate_anomaly(aid, "low", why)                      # idempotent
    got = db.load_anomalies()[0]
    assert got["severity"] == "low" and got["raw_event"]["evidence"].count(why) == 1 and "re-rated low" in got["detail"]


def test_ui_demo_advisories_and_alerts_load_and_render():
    at = _app()
    at.run()
    for label in ("Load demo advisories", "Load quick demo alerts"):
        next(b for b in at.button if b.label == label).click().run()
        assert not at.exception, label
    assert any("DEMO" in m.value for m in at.markdown)
    assert len(db.load_anomalies()) == 4 and {e["source"] for e in db.load_anomalies()} == {"demo"}

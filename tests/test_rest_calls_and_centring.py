"""Every GCP call over tagged REST (no gRPC client libraries), AWS service-linked roles and ScoutSuite
set aside in the hunt (and the scanner-user rule narrowed), UTC times in exports, root-use evidence from CloudTrail,
one-row-per-CIS-section export, a plain Compute Engine message, centred SecureBERT similarity, merged recurring
OTX pulses, and wider ATT&CK inference."""
import json
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from modules import anomaly_hunt as ah, cis_scanner as cs, cloud_connectors as cc, db, exports
from modules import log_sources as ls, threat_feeds as tf, threat_intel as ti
from fixtures import sample_facts, seed_scans


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    db.init_db()


# ---------------- item 1: GCP over tagged REST ----------------

class _Resp:
    def __init__(self, code, body):
        self.status_code, self._body = code, body
        self.text = json.dumps(body)
        self.content = self.text.encode()

    def json(self):
        return self._body


class _FakeGoogle:
    """Answers the REST calls fetch_gcp_facts / fetch_gcp_events make, and records each one with its headers."""
    def __init__(self, routes):
        self.routes, self.calls = routes, []
        self.headers = {"User-Agent": f"{cc.GUARDIAN_UA} python-requests/2.34"}

    def request(self, method, url, params=None, json=None, headers=None, timeout=None):
        self.calls.append((method, url, params, json))
        for frag, resp in self.routes:
            if frag in url:
                return resp(params, json) if callable(resp) else resp
        return _Resp(404, {"error": {"message": f"no route for {url}"}})

    get = None


def test_gcp_scan_uses_only_rest_and_parses_every_api(monkeypatch):
    compute_off = _Resp(403, {"error": {"message": "Compute Engine API has not been used in project p before or it is "
                                                   "disabled. Enable it by visiting compute.googleapis.com"}})
    fake = _FakeGoogle([
        ("/storage/v1/b/lab/iam", _Resp(200, {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]})),
        ("/storage/v1/b", _Resp(200, {"items": [{"name": "lab", "iamConfiguration": {"uniformBucketLevelAccess":
                                                                                      {"enabled": False}},
                                                 "versioning": {"enabled": True}}]})),
        ("compute.googleapis.com", compute_off),
        (":getIamPolicy", _Resp(200, {"bindings": [{"role": "roles/owner", "members": ["user:me@gmail.com"]}],
                                      "auditConfigs": [{"service": "allServices", "auditLogConfigs": [
                                          {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}]})),
        ("/keys", _Resp(200, {"keys": [{"name": "k1"}]})),
        ("/serviceAccounts", _Resp(200, {"accounts": [{"email": "ci@p.iam.gserviceaccount.com"}]})),
        ("/sinks", _Resp(200, {"sinks": [{"name": "_Default", "filter": "NOT x", "destination": "d"}]})),
        ("serviceusage", _Resp(200, {"services": [{"config": {"name": "iam.googleapis.com"}}]})),
        ("/metrics", _Resp(200, {"metrics": []})),
        ("alertPolicies", _Resp(200, {"alertPolicies": []})),
    ])
    fake.get = lambda url, params=None, headers=None, timeout=None: fake.request("GET", url, params, None, headers)
    monkeypatch.setattr(cc, "gcp_credentials", lambda: ("p", object()))
    monkeypatch.setattr(cc, "gcp_rest_session", lambda creds: fake)
    f = cc.fetch_gcp_facts()
    assert f["buckets"] == [{"name": "lab", "public": True, "uniform_access": False, "versioning": True}]
    assert f["data_access_logs"] is True and f["iam_bindings"][0]["role"] == "roles/owner"
    assert f["service_accounts"] == [{"email": "ci@p.iam.gserviceaccount.com", "disabled": False, "user_keys": 1}]
    assert f["sinks"][0]["name"] == "_Default" and f["inventory"]["enabled_services"] == ["iam.googleapis.com"]
    # Compute Engine API not enabled -> no firewall rules can exist -> a known, empty answer, not unknown
    assert f["open_firewalls"] == [] and f["compute_disabled"] is True and "GCP-NET-01" not in f["errors"]
    assert f["inventory"]["hardware_error"].startswith("Compute Engine API is not enabled for this project")
    assert all(url.startswith("https://") for _, url, _, _ in fake.calls)
    rows = {r.control_id: r for r in cs.evaluate_gcp(f)}
    assert rows["GCP-STO-01"].status == "fail" and rows["GCP-IAM-04"].status == "fail"


def test_no_google_client_libraries_are_imported_any_more():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for p in [root / "app.py", *(root / "modules").glob("*.py")]:
        text = p.read_text(encoding="utf-8")
        assert "from google.cloud" not in text and "google.api_core" not in text, p.name


def test_gcp_hunt_reads_entries_over_rest_with_paging():
    entry = lambda i: {"insertId": f"id{i}", "timestamp": "2026-10-22T10:00:00Z",  # noqa: E731
                       "protoPayload": {"methodName": "GetIamPolicy", "serviceName": "s",
                                        "authenticationInfo": {"principalEmail": "me@x"},
                                        "requestMetadata": {"callerSuppliedUserAgent": "GUARDIAN/15 x"}}}

    def page(params, body):
        if body.get("pageToken"):
            return _Resp(200, {"entries": [entry(3)]})
        return _Resp(200, {"entries": [entry(1), entry(2)], "nextPageToken": "t"})
    fake = _FakeGoogle([("entries:list", page)])
    orig_c, orig_s = cc.gcp_credentials, cc.gcp_rest_session
    cc.gcp_credentials, cc.gcp_rest_session = (lambda: ("p", object())), (lambda c: fake)
    try:
        info = {}
        events = ls.fetch_gcp_events(24, info=info)
    finally:
        cc.gcp_credentials, cc.gcp_rest_session = orig_c, orig_s
    assert [e["raw"]["insertId"] for e in events] == ["id1", "id2", "id3"] and info["gcp_entries_read"] == 3
    assert fake.calls[0][3]["resourceNames"] == ["projects/p"] and fake.calls[0][3]["orderBy"] == "timestamp desc"


def test_gcp_friendly_message_only_rewrites_the_compute_case():
    assert cc.gcp_friendly("403 GET https://compute.googleapis.com/x: Compute Engine API has not been used").startswith(
        "Compute Engine API is not enabled")
    assert cc.gcp_friendly("some other error") == "some other error"


# ---------------- items 2 and 3: service roles and ScoutSuite ----------------

def _evt(name, actor="me", agent="", role=False):
    return {"time": datetime(2026, 10, 22, 10, 0, tzinfo=timezone.utc), "actor": actor, "ip": None, "region": "",
            "name": name, "service": "s", "error": None, "root": False, "agent": agent, "service_role": role, "raw": {}}


def test_service_linked_roles_are_recognised():
    ident = {"type": "AssumedRole",
             "arn": "arn:aws:sts::1:assumed-role/AWSServiceRoleForAccessAnalyzer/access-analyzer",
             "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::1:role/aws-service-role/access-analyzer.amazonaws.com/x"}}}
    assert ls.is_service_linked_role(ident)
    assert not ls.is_service_linked_role({"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/admin/me"})


def test_hunt_sets_aside_service_roles_and_scoutsuite_and_no_longer_hides_scoutsuite_behind_the_scanner_user():
    events = [_evt("GetBucketAcl", "arn:aws:sts::1:assumed-role/AWSServiceRoleForAccessAnalyzer/x", "access-analyzer.amazonaws.com", True),
              _evt("DescribeInstances", "scanner", "Scout-Suite/5.14.0 md/Botocore#1.43"),
              _evt("ListServiceAccounts", "me@gmail.com", "Scout Suite/5.14.0 (https://github.com/nccgroup/ScoutSuite)"),
              _evt("DescribeVpcs", "scanner", "Boto3/1.43.117 md/Botocore#1.43.117"),       # an older, untagged GUARDIAN scan
              _evt("DescribeVpcs", "scanner", "Boto3/1.43.117 GUARDIAN/15"),
              _evt("PutBucketPolicy", "scanner", "Scout-Suite/5.14.0"),                    # a write: always kept
              _evt("ListBuckets", "me", "Mozilla/5.0")]
    events[4]["time"] += timedelta(minutes=1)     # the untagged read must precede the first tagged one
    _, note, stats = ah.run_hunt_on_events(events, set_aside_own=True, own_actors={"scanner"})
    assert stats["service_role_events_ignored"] == 1 and stats["own_scan_events_ignored"] == 2
    assert stats["scanner_tool_events_ignored"] == {"ScoutSuite": 2} and stats["events"] == 2
    assert "2 read-only calls made by ScoutSuite were set aside" in note and "service-linked roles" in note
    _, _, stats = ah.run_hunt_on_events(events)
    assert stats["service_role_events_ignored"] == 1 and stats["events"] == 6     # service roles always set aside


# ---------------- item 4: UTC ----------------

def test_cloudtrail_times_are_converted_to_utc():
    dubai = timezone(timedelta(hours=4))
    e = ls.normalize_cloudtrail({"EventId": "1", "EventName": "ListUsers",
                                 "EventTime": datetime(2026, 10, 22, 22, 59, tzinfo=dubai),
                                 "CloudTrailEvent": json.dumps({"userIdentity": {"type": "IAMUser", "userName": "s"}})})
    assert e["time"].utcoffset() == timedelta(0) and e["time"].hour == 18
    assert e["service_role"] is False


# ---------------- item 5: root use from CloudTrail ----------------

def test_root_activity_comes_from_cloudtrail_event_history():
    now = datetime.now(timezone.utc)

    class _CT:
        def get_paginator(self, _):
            return self

        def paginate(self, **kw):
            assert kw["LookupAttributes"] == [{"AttributeKey": "Username", "AttributeValue": "root"}]
            return [{"Events": [{"EventTime": now - timedelta(minutes=14), "EventName": "ConsoleLogin"},
                                {"EventTime": now - timedelta(days=3), "EventName": "CreateAnalyzer"}]}]

    class _Sess:
        def client(self, *_a, **_k):
            return _CT()
    seen = cc.root_activity_from_cloudtrail(_Sess(), ["ap-southeast-1"])
    assert seen["event"] == "ConsoleLogin" and (now - seen["time"]).seconds < 3600


def test_root_use_evidence_cites_cloudtrail_and_the_report_age():
    f = sample_facts("AWS")
    f["root"].update({"last_used_days": 0, "report_last_used_days": 11, "report_generated": "2026-10-22 14:51 UTC",
                      "cloudtrail_checked": True, "cloudtrail_last": {"days": 0, "event": "ConsoleLogin",
                                                                      "time": "2026-10-22 18:45 UTC"}})
    r = next(x for x in cs.evaluate_aws(f) if x.control_id == "AWS-IAM-06")
    assert r.evidence == ("root last used within the last 24 hours (CloudTrail: no sign-in in 30 days; latest root event ConsoleLogin at "
                          "2026-10-22 18:45 UTC; IAM credential report generated 2026-10-22 14:51 UTC: 11 days ago)")
    f["root"]["cloudtrail_signin"] = "2026-10-22 18:45 UTC"
    f["root"]["cloudtrail_last"] = {"days": 0, "event": "ListManagedNotificationEvents", "time": "2026-10-22 18:58 UTC"}
    r = next(x for x in cs.evaluate_aws(f) if x.control_id == "AWS-IAM-06")
    assert "CloudTrail: last sign-in 2026-10-22 18:45 UTC; latest root event ListManagedNotificationEvents at " \
           "2026-10-22 18:58 UTC" in r.evidence


# ---------------- item 6: one row per CIS section ----------------

def test_section_export_merges_controls_that_share_a_section_and_splits_double_sections():
    seed_scans(("AWS", "GCP"))
    rows = exports.section_rows(db.load_all_scans(), db.load_scan_runs())
    keys = [(r["provider"], r["cis_version"], r["cis_section"]) for r in rows]
    assert len(keys) == len(set(keys))                                  # one row per section
    by = {(r["provider"], r["cis_section"], r["cis_version"]): r for r in rows}
    s114 = by[("AWS", "1.14", "v5.0.0")]
    assert s114["guardian_controls"] == "AWS-IAM-10" and s114["status"] == "fail"
    s1115 = by[("AWS", "1.15", "v5.0.0")]
    assert set(s1115["guardian_controls"].split("; ")) == {"AWS-IAM-11", "AWS-IAM-15"}
    assert by[("AWS", "5.3", "v5.0.0")]["guardian_controls"] == by[("AWS", "5.4", "v5.0.0")]["guardian_controls"] == "AWS-NET-01"
    retired = [r for r in rows if r["in_reference_version"] == "no"]
    assert {r["cis_version"] for r in retired} == {"v1.2.0", "v1.4.0"}
    aws = [r for r in rows if r["provider"] == "AWS"]
    assert aws[-len([r for r in retired if r["provider"] == "AWS"]):] == [r for r in retired if r["provider"] == "AWS"]
    assert not any(r["guardian_controls"] in ("AWS-SVC-01", "AWS-NET-05") for r in rows)


# ---------------- item 8: centred SecureBERT similarity ----------------

def test_centring_separates_advisories_that_raw_cosine_bunches_together():
    from modules import threat_intel_securebert as sb
    shared = np.full(8, 10.0)                                           # the common direction of every embedding
    topic = lambda i: np.eye(8)[i]                                       # noqa: E731
    vecs = [shared + topic(0), shared + topic(1), shared + topic(2), shared + topic(3)]
    profile = shared + topic(0)
    raw = [sb._cos(v, profile) for v in vecs]
    centred = sb.centred_cosines(vecs, profile)
    assert max(raw) - min(raw) < 0.02                                   # raw: all near-identical
    assert centred[0] > 0.9 and max(centred[1:]) < 0.0                  # centred: the matching topic stands out
    assert sb.centred_cosines([vecs[0]], profile) == [pytest.approx(raw[0])]


def test_securebert_export_keeps_both_similarities(monkeypatch):
    from modules import threat_intel_securebert as sb
    monkeypatch.setattr(sb, "_embed", lambda t: np.array([10.0 + t.count("bucket"), 10.0 + t.count("printer"), 10.0]))
    monkeypatch.setattr(sb, "_embed_many", lambda texts: [sb._embed(t) for t in texts])
    adv = [{"advisory_id": f"A{i}", "title": "t", "source": "NVD", "mitre_technique": "-",
            "text": ("bucket " * i) + ("printer " * (3 - i))} for i in range(4)]
    out = sb.score_advisories("bucket bucket bucket", adv)
    assert all(s.similarity_raw is not None for s in out) and out[0].advisory_id == "A3"
    rows = exports.advisory_rows(out, adv, {}, "securebert")
    assert {"text_similarity", "text_similarity_raw"} <= set(rows[0])


# ---------------- item 9: recurring OTX pulses ----------------

def test_recurring_pulses_keep_only_the_newest_edition():
    items = [{"advisory_id": f"OTX:{i}", "title": t, "published": p, "text": "x"} for i, (t, p) in enumerate([
        ("Phishing | Oct 22, 2026 | Part 106/566", "2026-10-21"), ("Phishing | Oct 23, 2026 | Part 53/566", "2026-10-22"),
        ("AWS Credentials File Grab Hosts for 2026-09-21", "2026-09-22"),
        ("AWS Credentials File Grab Hosts for 2026-10-21", "2026-10-22"),
        ("GravityRAT - Malware Domain Feed V2", "2026-10-19"), ("GravityRAT - Malware Domain Feed V2", "2026-10-19"),
        ("New BlackX UEFI bootkit exploiting Baton Drop", "2026-10-22")])]
    out = tf.merge_recurring(items)
    titles = sorted(i["title"] for i in out)
    assert titles == ["AWS Credentials File Grab Hosts for 2026-10-21", "GravityRAT - Malware Domain Feed V2",
                      "New BlackX UEFI bootkit exploiting Baton Drop", "Phishing | Oct 23, 2026 | Part 53/566"]
    assert all(i.get("editions") == 2 for i in out if "BlackX" not in i["title"])
    assert "2 editions merged" in next(i for i in out if i["title"].startswith("AWS Credentials"))["text"]


# ---------------- item 10: wider ATT&CK inference ----------------

@pytest.mark.parametrize("text,technique", [
    ("AWS Credentials File Grab Hosts for 2026-10-21", "T1552.001"),
    ("New BlackX UEFI bootkit exploiting Baton Drop", "T1542.003"),
    ("Siemens Software Center Uncontrolled Search Path Element Vulnerability", "T1574"),
    ("Check Point Multiple Products Improper Certificate Validation Vulnerability", "T1557"),
    ("Improper access control in Azure Monitor Agent allows an authorized attacker to elevate privileges locally", "T1068"),
    ("Linux Kernel Race Condition Vulnerability", "T1068"),
    ("DNSBin - Malware Domain Feed V2", "T1583.001"),
    ("Payload_Delivery | Oct 23, 2026 | Part 3/4", "T1105"),
    ("SolarWinds Serv-U Uncontrolled Resource Consumption Vulnerability", "T1499"),
    ("Arista patches new VeloCloud Orchestrator zero-day exploited in attacks", "T1190"),
    ("Daemon Tools Lite Embedded Malicious Code Vulnerability", "T1195.002"),
    ("Oracle WebLogic Server Unspecified Vulnerability", "-"),          # vague: left unmapped on purpose
])
def test_more_advisories_get_a_technique(text, technique):
    assert ti.infer_technique(text) == technique
    from modules.mitre import describe
    if technique != "-":
        assert describe(technique)[0] != "Other"

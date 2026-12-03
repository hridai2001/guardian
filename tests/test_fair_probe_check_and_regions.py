"""The lab activity is not hidden as GUARDIAN's own scan, root sign-ins are searched in every
region, "identity or permission changes" counts write calls only, a fair probe check (paraphrased probes, ten clean
decoys, ranks against the real feed only, three engines), high priority needs applicability, evaluation runs are saved
(schema 6), the advisory export carries a second engine, the GCP firewall check knows a disabled Compute API, Access
Analyzer is checked in every region, the read-limit reach is reported, the ScoutSuite comparison export, and the lab
script's GCP mode uses REST."""
import ast
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from modules import anomaly_hunt as ah, cis_scanner as cs, cloud_connectors as cc, db, exports
from modules import log_sources as ls, probes, threat_feeds as tf, threat_intel as ti, tool_compare as tc
from fixtures import SAMPLE_ADVISORIES, sample_facts, seed_scans

ROOT = Path(__file__).resolve().parent.parent


def _app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(ROOT / "app.py"), default_timeout=90)


def _evt(name, actor, agent, minute, second=0, error=None):
    return {"time": datetime(2026, 10, 23, 8, minute, second, tzinfo=timezone.utc), "actor": actor, "ip": "203.0.113.5",
            "region": "us-east-1", "name": name, "service": "s", "error": error, "root": False, "agent": agent,
            "service_role": False, "raw": {}}


# ---------------- item 2: untagged calls by the scanner user ----------------

def test_untagged_scanner_reads_are_set_aside_only_before_its_first_tagged_call():
    scanner, boto, tag = "guardian-lab-scanner", "Boto3/1.40 md/Botocore#1.40", f"{cc.GUARDIAN_UA} Boto3/1.40"
    events = [_evt("DescribeInstances", scanner, boto, 1),      # before the first tagged call: an older GUARDIAN scan -> aside
              _evt("ListUsers", scanner, tag, 5),               # tagged GUARDIAN call -> aside
              _evt("ListBuckets", scanner, boto, 20),           # after: not GUARDIAN (lab script, Pacu...) -> kept
              _evt("GetBucketPolicy", scanner, boto, 21, error="NoSuchBucket")]
    tagged = ah.first_tagged_times(events)
    assert tagged == {scanner: events[1]["time"]}
    assert ah.is_guardian_read(events[0], {scanner}, tagged) and not ah.is_guardian_read(events[2], {scanner}, tagged)
    _, _, stats = ah.run_hunt_on_events(events, own_actors={scanner}, set_aside_own=True)
    assert stats["own_scan_events_ignored"] == 2 and stats["events"] == 2


def test_with_no_tagged_call_in_the_look_back_untagged_calls_are_never_set_aside():
    """A stolen scanner key used from a boto3 tool must stay visible even when GUARDIAN has not run lately."""
    scanner = "guardian-lab-scanner"
    events = [_evt("ListBuckets", scanner, "Boto3/1.40 Pacu", m) for m in range(30)]
    _, _, stats = ah.run_hunt_on_events(events, own_actors={scanner}, set_aside_own=True)
    assert stats["own_scan_events_ignored"] == 0 and stats["events"] == 30


def test_lab_activity_is_analysed_counted_and_marked_in_the_events_export():
    scanner, lab = "guardian-lab-scanner", "Boto3/1.40 guardian-lab-activity/17"
    events = [_evt("ListUsers", scanner, cc.GUARDIAN_UA, 0)] + [_evt("ListBuckets", scanner, lab, 10, s) for s in range(40)]
    _, note, stats = ah.run_hunt_on_events(events, own_actors={scanner}, set_aside_own=True)
    assert stats["lab_activity_events"] == 40 and stats["events"] == 40 and stats["own_scan_events_ignored"] == 1
    assert "40 calls by the lab activity script were analysed" in note
    assert "lab_activity_call" in exports.EVENT_FIELDS


def test_lab_script_tags_both_clouds_and_no_longer_needs_google_client_libraries():
    src = (ROOT / "tools" / "generate_lab_activity.py").read_text()
    tree = ast.parse(src)
    imports = {(n.module or "") for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | \
        {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any(m.startswith("google.cloud") for m in imports)
    assert 'LAB_UA = "guardian-lab-activity/22"' in src and "user_agent_extra=LAB_UA" in src
    assert 'session.headers["User-Agent"] = f"{LAB_UA}' in src
    assert ah.LAB_UA_TAG in "guardian-lab-activity/17"


# ---------------- item 4: privilege events are writes ----------------

def test_identity_reads_are_not_counted_as_identity_or_permission_changes():
    reads = [_evt(n, "root", "Mozilla/5.0", 1, i) for i, n in
             enumerate(["ListAccessKeys", "GetLoginProfile", "GetPolicyVersion", "ListUserPolicies", "GetAccessKeyLastUsed"])]
    w = ah.build_windows(reads, "UTC")[0]
    assert w["privilege_events"] == 0 and "identity or permission changes" not in ah._evidence(w)
    writes = reads + [_evt("CreateAccessKey", "root", "Mozilla/5.0", 1, 30), _evt("DeleteLoginProfile", "root", "x", 1, 31)]
    w2 = ah.build_windows(writes, "UTC")[0]
    assert w2["privilege_events"] == 2 and "identity or permission changes" in ah._evidence(w2)


# ---------------- item 10: how far back a capped region reaches ----------------

def test_capped_regions_report_how_far_back_their_read_history_reaches(monkeypatch):
    def ct_event(i, ro, minute):
        return {"EventId": f"e{ro}{i}", "EventName": "DescribeVpcs" if ro else "CreateUser",
                "EventTime": datetime(2026, 10, 22, 21, minute, tzinfo=timezone.utc),
                "CloudTrailEvent": json.dumps({"userIdentity": {"type": "IAMUser", "userName": "a"}})}

    class _CT:
        def get_paginator(self, _):
            return self

        def paginate(self, LookupAttributes, StartTime, EndTime, PaginationConfig):
            if LookupAttributes[0]["AttributeValue"] == "false":
                return [{"Events": [ct_event(0, False, 0)]}]
            return [{"Events": [ct_event(i, True, 59 - i) for i in range(PaginationConfig["MaxItems"])]}]

    class _EC2:
        def describe_regions(self):
            return {"Regions": [{"RegionName": "ap-southeast-1"}]}

    class _Sess:
        def client(self, name, region_name=None):
            return _EC2() if name == "ec2" else _CT()
    monkeypatch.setattr(cc, "aws_session", lambda: (_Sess(), "ap-southeast-1"))
    info = {}
    ls.fetch_aws_events(hours=72, max_events=10, info=info)
    assert info["read_reached"]["ap-southeast-1"] == datetime(2026, 10, 22, 21, 50, tzinfo=timezone.utc)
    note = ls.describe_fetch(info)
    assert "limit of 10" in note and "ap-southeast-1 back to 2026-10-22 21:50 UTC" in note
    assert "Raise the read-only limit" in note


# ---------------- item 3: root sign-in in every region ----------------

def test_root_sign_in_recorded_in_another_region_is_found_and_named():
    now = datetime.now(timezone.utc)
    signin_at = now - timedelta(hours=13, minutes=10)
    looked = []

    class _CT:
        def __init__(self, region):
            self.region = region

        def get_paginator(self, _):
            return self

        def paginate(self, LookupAttributes, **_):
            looked.append(self.region)
            if self.region != "us-west-2":
                return [{"Events": []}]
            if LookupAttributes[0]["AttributeKey"] == "Username":
                return [{"Events": [{"EventTime": signin_at, "EventName": "ConsoleLogin"}]}]
            return [{"Events": [{"EventTime": signin_at, "EventName": "ConsoleLogin",
                                 "CloudTrailEvent": json.dumps({"userIdentity": {"type": "Root"}})}]}]

    class _Sess:
        def client(self, _name, region_name=None):
            return _CT(region_name)
    seen = cc.root_activity_from_cloudtrail(_Sess(), ["ap-southeast-1", "us-west-2", "eu-west-1"])
    assert set(looked) == {"ap-southeast-1", "us-west-2", "eu-west-1", "us-east-1"}
    assert seen["signin"]["region"] == "us-west-2" and seen["region"] == "us-west-2"
    f = sample_facts("AWS")
    t = signin_at.strftime("%Y-%m-%d %H:%M UTC")
    f["root"].update({"last_used_days": 0, "report_last_used_days": 0, "report_generated": "2026-10-23 08:45 UTC",
                      "cloudtrail_checked": True, "cloudtrail_regions": 17, "cloudtrail_signin": t,
                      "cloudtrail_signin_region": "us-west-2",
                      "cloudtrail_last": {"days": 0, "hours": 13, "event": "ConsoleLogin", "region": "us-west-2", "time": t}})
    r = next(x for x in cs.evaluate_aws(f) if x.control_id == "AWS-IAM-06")
    assert r.evidence.startswith(f"root last used {t}, 13 hours before this scan")
    assert f"CloudTrail (17 regions searched): last sign-in {t} in us-west-2" in r.evidence
    assert "today" not in r.evidence


# ---------------- item 8: GCP firewall when Compute Engine is off ----------------

def test_gcp_firewall_check_is_not_applicable_when_compute_engine_is_disabled():
    f = sample_facts("GCP")
    f.update({"open_firewalls": [], "firewall_count": 0, "compute_disabled": True})
    rows = [x for x in cs.evaluate_gcp(f) if x.control_id == "GCP-NET-01"]
    assert len(rows) == 1 and rows[0].status == "na" and "Compute Engine API is not enabled" in rows[0].evidence


# ---------------- item 9: Access Analyzer in every region ----------------

def test_access_analyzer_is_checked_region_by_region():
    f = sample_facts("AWS")
    rows = [x for x in cs.evaluate_aws(f) if x.control_id == "AWS-IAM-12"]
    assert len(rows) == len(f["regions"])
    assert {x.resource for x in rows if x.status == "pass"} == {"IAM Access Analyzer (us-east-1)"}
    assert sum(x.status == "fail" for x in rows) == len(f["regions"]) - 1
    for d in f["regions"].values():          # facts saved by an older build: falls back to the home-region service
        d.pop("access_analyzer")
    old = [x for x in cs.evaluate_aws(f) if x.control_id == "AWS-IAM-12"]
    assert len(old) == 1 and "home region" in old[0].evidence


# ---------------- item 6: high priority needs applicability ----------------

def test_high_priority_needs_the_advisory_to_apply_to_the_stack():
    s = ti.ScoredAdvisory("A", "x", "NVD", "-", 0.6, [], applicability=0.2)
    assert not ti.is_high(s)
    s.applicability = 0.6                       # names a cloud you use: high priority under the lower floor, not under the default
    assert ti.is_high(s, ti.HIGH_APPLICABILITY_V18) and not ti.is_high(s)
    s.applicability = 0.8                       # names a service the inventory contains
    assert ti.is_high(s)
    s.relevance = 0.59
    assert not ti.is_high(s)


# ---------------- items 1 and 5: the fair probe check ----------------

def test_paraphrased_probes_and_decoys_share_no_words_with_the_controls():
    descs = {}
    for cloud in ("AWS", "GCP"):
        for f in cs.EVALUATORS[cloud](sample_facts(cloud)):
            descs.setdefault(f.control_id, []).append(f.description)
    assert probes.vocabulary_problems(descs) == []
    assert set(probes.PARAPHRASES) == set(probes.PROBES) and len(probes.DECOYS) == 10
    # the check itself catches a collision
    assert probes._stems("publicly accessible buckets") & probes.control_vocabulary("AWS-S3-01")


def test_probes_cover_every_failing_control_in_both_sets():
    rows = [{**r.__dict__, "cloud": "AWS"} for r in cs.evaluate_aws(sample_facts("AWS"))]
    built = probes.build_probes(rows)
    lex = [p for p in built if p["probe_set"] == "lexical"]
    para = [p for p in built if p["probe_set"] == "paraphrased"]
    failing = {r["control_id"] for r in rows if r["status"] == "fail"} & set(probes.PROBES)
    assert {p["control_id"] for p in lex} == failing == {p["control_id"] for p in para}   # no cap of 8 any more
    assert sum(p["kind"] == "decoy" for p in built) == 10
    assert all(set(a) == {"advisory_id", "source", "mitre_technique", "url", "published", "title", "text"}
               for a in probes.as_advisories(built))


def test_probe_ranks_are_against_the_real_feed_only():
    seed_scans(("AWS",))
    scans = db.load_all_scans()
    rows = [r for v in scans.values() for r in v]
    built = probes.build_probes(rows)
    advs = [{**a} for a in SAMPLE_ADVISORIES] + probes.as_advisories(built)
    stack = ti.build_stack(scans, db.load_inventory())
    for name, scored in (("tfidf", ti.score_advisories(ti.build_stack_profile(rows), advs)),
                         ("tfidf-matched", ti.score_advisories_matched(ti.profile_parts(rows), advs))):
        res = probes.evaluate(ti.prioritise(scored, advs, stack), built, name)
        assert all(1 <= r["text_rank"] <= len(SAMPLE_ADVISORIES) + 1 and r["out_of"] == len(SAMPLE_ADVISORIES) + 1
                   for r in res["rows"])
        assert [sm["probe_set"] for sm in res["summary"]] == ["lexical", "paraphrased"]
        assert all(k in res["summary"][0] for k in probes.SUMMARY_FIELDS)
        if name == "tfidf-matched":
            assert all(r["matched_finding"] for r in res["rows"] if r["kind"] == "relevant")


def test_matched_tfidf_runs_the_securebert_pipeline():
    rows = [{**r.__dict__, "cloud": "AWS"} for r in cs.evaluate_aws(sample_facts("AWS"))]
    parts = ti.profile_parts(rows)
    advs = [{**a, "source": src} for a, src in zip(SAMPLE_ADVISORIES * 4, ["NVD"] * 6 + ["CISA KEV"] * 6)]
    for i, a in enumerate(advs):
        a["advisory_id"] = f"X:{i}"
    out = ti.score_advisories_matched(parts, advs)
    assert len(out) == 12 and max(s.text_score for s in out) == 1.0 and min(s.text_score for s in out) == 0.0
    assert all(s.extra["matched_finding"] in parts for s in out)
    assert ti.score_advisories_matched([], advs) == []


# ---------------- item 7: evaluation runs, schema 6, two-engine export ----------------

def test_schema_5_database_is_upgraded_and_keeps_its_data(tmp_path, monkeypatch):
    p = tmp_path / "old.db"
    with sqlite3.connect(p) as c:
        c.execute("CREATE TABLE advisories (advisory_id TEXT PRIMARY KEY, title TEXT)")
        c.execute("INSERT INTO advisories VALUES ('NVD:1', 'kept')")
        c.execute("PRAGMA user_version = 5")
    monkeypatch.setattr(db, "DB_PATH", p)
    db.init_db()
    with sqlite3.connect(p) as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 6 == db.SCHEMA_VERSION
        assert c.execute("SELECT title FROM advisories").fetchone()[0] == "kept"
    assert (tmp_path / "old.v5.bak").exists()
    db.save_eval_run("probe_check", "tfidf", [{"probe_set": "lexical", "text_mrr": 0.3}], [{"probe": "PROBE:x"}])
    db.save_eval_run("length_check", "tfidf", {"all": 0.29, "NVD": 0.56})
    runs = db.load_eval_runs()
    assert [r["kind"] for r in runs] == ["length_check", "probe_check"] and runs[1]["detail"] == [{"probe": "PROBE:x"}]
    rows = exports.eval_rows(runs)
    assert {"run_id", "kind", "engine", "ran_at", "probe_set", "metric", "value"} == set(rows[0])
    assert any(r["metric"] == "text_mrr" and r["value"] == 0.3 and r["probe_set"] == "lexical" for r in rows)


def test_advisory_export_carries_a_second_engine_and_the_high_priority_flag():
    seed_scans(("AWS",))
    scans = db.load_all_scans()
    rows = [r for v in scans.values() for r in v]
    advs = [{**a} for a in SAMPLE_ADVISORIES]
    stack = ti.build_stack(scans, db.load_inventory())
    a = ti.prioritise(ti.score_advisories(ti.build_stack_profile(rows), advs), advs, stack)
    b = ti.prioritise(ti.score_advisories_matched(ti.profile_parts(rows), advs), advs, stack)
    out = exports.advisory_rows(a, advs, {}, "tfidf", b, "tfidf-matched")
    assert set(exports.ADVISORY_FIELDS) <= set(out[0]) | {"cvss"}
    assert all(r["other_engine"] == "tfidf-matched" and r["other_engine_rank"] for r in out)
    assert all(r["high_priority"] in ("yes", "no") for r in out)
    assert exports.advisory_rows(a, advs, {}, "tfidf")[0]["other_engine"] == ""


# ---------------- item 11: ScoutSuite comparison ----------------

def _scoutsuite_file(folder: Path, when: str, flagged_bucket_items):
    res = {"provider_code": "aws", "account_id": "1", "last_run": {"time": when}, "services": {
        "s3": {"findings": {
            "s3-bucket-no-versioning": {"checked_items": 2, "flagged_items": len(flagged_bucket_items),
                                        "items": flagged_bucket_items, "display_path": None, "path": "s3.buckets.id",
                                        "compliance": None, "description": "Bucket without Versioning"},
            "s3-bucket-no-default-encryption": {"checked_items": 2, "flagged_items": 1, "path": "s3.buckets.id",
                                                "items": ["s3.buckets.b1.default_encryption"], "compliance": None,
                                                "description": "Bucket without Default Encryption"}}},
        "iam": {"findings": {
            "iam-root-account-no-mfa": {"checked_items": 1, "flagged_items": 0, "items": [],
                                        "path": "iam.credential_reports.id",
                                        "compliance": [{"name": "CIS", "reference": "1.13", "version": "1.2.0"}],
                                        "description": "Root Account without MFA"}}}}}
    d = folder / "scoutsuite-results"
    d.mkdir(parents=True)
    (d / "scoutsuite_results_aws-1.js").write_text("scoutsuite_results =\n" + json.dumps(res))


def test_scoutsuite_comparison_pairs_rules_with_controls(tmp_path):
    _scoutsuite_file(tmp_path / "old", "2026-10-01 10:00:00+0400", [])
    _scoutsuite_file(tmp_path / "new", "2026-10-23 13:35:27+0400",
                     ["s3.buckets.b1.versioning", "s3.buckets.b1.versioning_status", "s3.buckets.b2.versioning"])
    found = tc.find_reports(str(tmp_path))
    assert list(found) == ["AWS"] and "/new/" in found["AWS"]
    scan = [{"control_id": "AWS-S3-03", "status": "fail", "resource": "b1"},
            {"control_id": "AWS-S3-03", "status": "pass", "resource": "b2"},
            {"control_id": "AWS-IAM-02", "status": "pass", "resource": "root"},
            {"control_id": "AWS-SVC-01", "status": "fail", "resource": "GuardDuty"}]
    rows = {(r["guardian_controls"], r["scoutsuite_rules"]): r
            for r in tc.compare("AWS", scan, tc.read_results(found["AWS"]))}
    ver = rows[("AWS-S3-03", "s3-bucket-no-versioning")]
    assert ver["agreement"] == "both flag" and ver["scoutsuite_flagged"] == 2 and ver["guardian_failed"] == 1
    mfa = rows[("AWS-IAM-02", "iam-root-account-no-mfa")]
    assert mfa["agreement"] == "both clean" and mfa["scoutsuite_cis"] == "CIS 1.2.0 1.13"
    assert rows[("AWS-SVC-01", "")]["agreement"] == "not checked by ScoutSuite"
    assert rows[("", "s3-bucket-no-default-encryption")]["agreement"] == "not checked by GUARDIAN: ScoutSuite flagged"
    assert tc.summary(list(rows.values()))["AWS"]["both flag"] == 1


def test_compare_button_in_the_app_writes_the_comparison(tmp_path):
    seed_scans(("AWS",))
    _scoutsuite_file(tmp_path / "sc", "2026-10-23 13:35:27+0400", ["s3.buckets.b1.versioning"])
    at = _app()
    at.run()
    at.text_input(key="sc_dir").set_value(str(tmp_path / "sc")).run()
    next(b for b in at.button if b.label == "Compare and export (saves a file)").click().run()
    assert not at.exception
    assert any(p.name.startswith("tool_comparison_scoutsuite_") for p in (tmp_path / "exports").iterdir())
    assert db.load_eval_runs("tool_comparison")


def test_probe_check_in_the_app_saves_its_runs_and_exports_them(tmp_path):
    seed_scans(("AWS",))
    db.save_advisories([{**d} for d in SAMPLE_ADVISORIES], {})
    at = _app()
    at.run()
    next(b for b in at.button if b.label == "Run probe check").click().run()
    assert not at.exception
    assert any("paraphrased" in m.value for m in at.markdown)
    kinds = [(r["kind"], r["engine"]) for r in db.load_eval_runs()]
    assert ("probe_check", "tfidf") in kinds and ("probe_check", "tfidf-matched") in kinds and \
        ("length_check", "tfidf") in kinds
    assert not [a for a in db.load_advisories() if a["advisory_id"].startswith("PROBE:")]
    next(b for b in at.button if b.label == "Export every saved evaluation run").click().run()
    assert any(p.name.startswith("evaluation_runs_") for p in (tmp_path / "exports").iterdir())


# ---------------- item 12: NVD count ----------------

def test_nvd_counts_a_cve_matched_by_two_keywords_once(monkeypatch):
    class _R:
        def raise_for_status(self):
            pass

        def json(self):
            return {"vulnerabilities": [{"cve": {"id": "CVE-2026-0001", "descriptions": [{"lang": "en", "value": "x"}],
                                                 "metrics": {}, "published": "2026-10-20"}}]}
    monkeypatch.setattr(tf.requests, "get", lambda *a, **k: _R())
    monkeypatch.setattr(tf.time, "sleep", lambda *_: None)
    items, msg = tf.fetch_nvd(keywords=("AWS", "Google Cloud"))
    assert len(items) == 1 and msg.startswith("1 recently modified CVEs") and "(1 matched more than one keyword)" in msg


@pytest.mark.parametrize("ua", [cc.GUARDIAN_UA])
def test_version_tag_is_18(ua):
    assert ua == "GUARDIAN/22"

"""Two-pass CloudTrail reading (writes first), ScoutSuite's unlabelled gRPC calls, feeds that fail keep
their advisories, SecureBERT compared per failing control on equal-length summaries with per-feed normalisation and a
length check, the probe check, and the root user's last sign-in in the evidence."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pytest

from modules import anomaly_hunt as ah, cis_scanner as cs, cloud_connectors as cc, db
from modules import log_sources as ls, probes, threat_intel as ti
from fixtures import SAMPLE_ADVISORIES, sample_facts, seed_scans


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    db.init_db()


def _app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=60)


# ---------------- item 1: writes first ----------------

def test_cloudtrail_reads_write_events_before_read_events_so_scanners_cannot_crowd_them_out(monkeypatch):
    calls = []

    def ct_event(i, name, ro):
        return {"EventId": f"{name}-{i}", "EventName": name, "EventTime": datetime(2026, 10, 20, 10, i % 60, tzinfo=timezone.utc),
                "CloudTrailEvent": json.dumps({"userIdentity": {"type": "IAMUser", "userName": "alice"},
                                               "awsRegion": "ap-southeast-1", "readOnly": ro})}

    class _CT:
        def get_paginator(self, _):
            return self

        def paginate(self, LookupAttributes, StartTime, EndTime, PaginationConfig):
            flag = LookupAttributes[0]["AttributeValue"]
            calls.append((flag, PaginationConfig["MaxItems"]))
            if flag == "false":
                return [{"Events": [ct_event(i, "CreateAccessKey", False) for i in range(3)]}]
            return [{"Events": [ct_event(i, "DescribeVpcs", True) for i in range(PaginationConfig["MaxItems"])]}]

    class _EC2:
        def describe_regions(self):
            return {"Regions": [{"RegionName": "ap-southeast-1"}]}

    class _Sess:
        def client(self, name, region_name=None):
            return _EC2() if name == "ec2" else _CT()
    monkeypatch.setattr(cc, "aws_session", lambda: (_Sess(), "ap-southeast-1"))
    info = {}
    events = ls.fetch_aws_events(hours=168, max_events=5, info=info)
    assert calls == [("false", ls.WRITE_CAP), ("true", 5)]
    assert sum(e["name"] == "CreateAccessKey" for e in events) == 3 and len(events) == 8
    assert info["writes_by_region"] == {"ap-southeast-1": 3} and info["regions_capped"] == ["ap-southeast-1"]
    note = ls.describe_fetch(info)
    assert "All 3 write events in the look-back were read first" in note and "Write events were all read" in note


# ---------------- item 2: ScoutSuite's gRPC companions ----------------

def _evt(name, actor, agent, minute, second=0):
    return {"time": datetime(2026, 10, 22, 19, minute, second, tzinfo=timezone.utc), "actor": actor, "ip": None,
            "region": "", "name": name, "service": "s", "error": None, "root": False, "agent": agent,
            "service_role": False, "raw": {}}


def test_unlabelled_grpc_reads_during_a_scoutsuite_run_are_attributed_to_it():
    me, scout, grpc = "me@gmail.com", "Scout Suite/5.14.0 (https://github.com/nccgroup/ScoutSuite)", \
        "grpc-python/1.85.0rc1 grpc-c/58.0.0 (linux; chttp2)"
    events = [_evt("GetIamPolicy", me, scout, 40),
              _evt("google.monitoring.v3.AlertPolicyService.ListAlertPolicies", me, grpc, 40, 30),   # companion
              _evt("google.logging.v2.MetricsServiceV2.ListLogMetrics", me, grpc, 41, 50),          # companion
              _evt("google.logging.v2.MetricsServiceV2.ListLogMetrics", me, grpc, 50),              # 10 min later
              _evt("ListAlertPolicies", "other@x", grpc, 40, 10),                                   # other person
              _evt("SetIamPolicy", me, grpc, 40, 20),                                               # a write
              _evt("ListSinks", me, f"{cc.GUARDIAN_UA} {grpc}", 40, 5)]                             # GUARDIAN
    comp = ah.scanner_companions(events)
    assert sorted(comp) == [1, 2] and set(comp.values()) == {"ScoutSuite"}
    _, note, stats = ah.run_hunt_on_events(events, set_aside_own=True)
    assert stats["scanner_tool_events_ignored"] == {"ScoutSuite": 3} and stats["scanner_companion_events"] == {"ScoutSuite": 2}
    assert "including 2 unlabelled gRPC calls made during its runs" in note


# ---------------- item 3: failed feeds keep their advisories ----------------

def test_a_feed_that_fails_keeps_its_previous_advisories():
    otx = {"advisory_id": "OTX:aaa", "title": "pulse", "source": "AlienVault OTX", "mitre_technique": "-", "text": "x"}
    nvd = {"advisory_id": "NVD:CVE-1", "title": "cve", "source": "NVD", "mitre_technique": "-", "text": "y"}
    db.save_advisories([otx, nvd], {"AlienVault OTX": (True, "1 pulse", 1), "NVD": (True, "1", 1)})
    nvd2 = {**nvd, "advisory_id": "NVD:CVE-2"}
    db.save_advisories([nvd2], {"AlienVault OTX": (False, "no OTX API key configured", 0), "NVD": (True, "1", 1)})
    ids = {a["advisory_id"] for a in db.load_advisories()}
    assert ids == {"OTX:aaa", "NVD:CVE-2"}                      # OTX kept, NVD replaced
    hold = db.feed_holdings()
    assert hold["AlienVault OTX"]["count"] == 1 and hold["AlienVault OTX"]["fetched_at"]


def test_loading_demo_advisories_no_longer_wipes_live_ones():
    nvd = {"advisory_id": "NVD:CVE-1", "title": "cve", "source": "NVD", "mitre_technique": "-", "text": "y"}
    db.save_advisories([nvd], {"NVD": (True, "1", 1)})
    db.save_advisories([{**d} for d in ti.DEMO_ADVISORIES], {})
    assert {"NVD:CVE-1", "DEMO:1"} <= {a["advisory_id"] for a in db.load_advisories()}


def test_threat_intel_tab_warns_when_a_feed_returned_nothing():
    seed_scans(("AWS",))
    otx = {"advisory_id": "OTX:aaa", "title": "pulse", "source": "AlienVault OTX", "mitre_technique": "-", "text": "x"}
    db.save_advisories([otx], {"AlienVault OTX": (True, "1 pulse", 1)})
    db.save_advisories([], {"AlienVault OTX": (False, "no OTX API key configured", 0)})
    at = _app()
    at.run()
    assert not at.exception
    assert any("Its 1 advisories from the last successful refresh" in w.value for w in at.warning)


# ---------------- item 4: SecureBERT redesign ----------------

def test_profile_parts_are_one_statement_per_failing_control():
    rows = [{"cloud": "AWS", "description": "S3 bucket may be publicly accessible", "status": "fail"},
            {"cloud": "AWS", "description": "S3 bucket may be publicly accessible", "status": "fail"},
            {"cloud": "GCP", "description": "x", "status": "pass"}]
    assert ti.profile_parts(rows) == ["AWS: S3 bucket may be publicly accessible"]
    assert ti.profile_parts([{"cloud": "GCP", "description": "x", "status": "pass"}]) == [ti.CLOUD_TERMS["GCP"]]


def test_advisory_summary_is_title_plus_first_sentence_and_capped():
    adv = {"title": "CVE-2026-1 (CVSS 9.8): Bad thing", "text": "CVE-2026-1 (CVSS 9.8): Bad thing The first sentence. "
           "A second sentence. " + "long " * 500}
    s = ti.advisory_summary(adv)
    assert s.startswith("CVE-2026-1 (CVSS 9.8): Bad thing. The first sentence.") and "second" not in s
    assert len(ti.advisory_summary({"title": "t", "text": "word " * 500}).split()) <= 60


def test_per_feed_normalisation_removes_a_feed_offset_and_pools_probes():
    vals = [0.9, 1.0, 1.1, 0.95, 1.05] + [-0.1, 0.0, 0.1, -0.05, 0.05] + [0.5]
    srcs = ["NVD"] * 5 + ["CISA KEV"] * 5 + ["PROBE"]
    z = ti.normalise_within_feeds(vals, srcs)
    assert abs(np.mean(z[:5])) < 1e-9 and abs(np.mean(z[5:10])) < 1e-9          # each feed centred on itself
    assert z[2] == pytest.approx(z[7])                                          # same position in its feed, same z
    assert -1 < z[10] < 1                                                       # probe scored against all real items


def test_securebert_matches_each_advisory_to_its_closest_failing_control(monkeypatch):
    from modules import threat_intel_securebert as sb
    topics = {"bucket": 0, "mfa": 1, "ssh": 2, "printer": 3}

    def embed(t):
        v = np.full(6, 5.0)                    # shared direction, like a real anisotropic model
        for word, k in topics.items():
            v[k] += t.lower().count(word)
        v[5] += len(t) / 100                   # a length signal the summary step must neutralise
        return v
    monkeypatch.setattr(sb, "_embed", embed)
    monkeypatch.setattr(sb, "_embed_many", lambda texts: [embed(t) for t in texts])
    advs = [{"advisory_id": "A", "title": "Public bucket leak", "source": "NVD", "mitre_technique": "-",
             "text": "Public bucket leak. A bucket was exposed."},
            {"advisory_id": "B", "title": "Console MFA bypass", "source": "NVD", "mitre_technique": "-",
             "text": "Console MFA bypass. Users without mfa were phished."},
            {"advisory_id": "C", "title": "Printer firmware flaw", "source": "NVD", "mitre_technique": "-",
             "text": "Printer firmware flaw. " + "The printer driver has a long description. " * 40}]
    parts = ["AWS: S3 bucket may be publicly accessible", "AWS: IAM user with a console password has no MFA"]
    out = {s.advisory_id: s for s in sb.score_advisories("profile", advs, parts=parts)}
    assert out["A"].extra["matched_finding"] == parts[0] and out["B"].extra["matched_finding"] == parts[1]
    assert out["C"].text_score < min(out["A"].text_score, out["B"].text_score)   # long but irrelevant ranks last


def test_length_check_reports_correlation_per_feed():
    class S:
        def __init__(self, i, src, score):
            self.advisory_id, self.source, self.text_score = i, src, score
    advs = [{"advisory_id": str(i), "text": "x" * (10 * i)} for i in range(10)]
    scored = [S(str(i), "NVD", i / 10) for i in range(10)]
    lb = ti.length_bias(scored, advs)
    assert lb["NVD"] == pytest.approx(1.0) and lb["all"] == pytest.approx(1.0)


# ---------------- item 5: probe check ----------------

def test_probes_follow_the_failing_controls_and_include_decoys():
    rows = cs.evaluate_aws(sample_facts("AWS"))
    rows = [{**r.__dict__, "cloud": "AWS"} for r in rows]
    built = probes.build_probes(rows)
    rel = [p for p in built if p["kind"] == "relevant"]
    assert rel and all(p["control_id"] in probes.PROBES for p in rel)
    assert {p["probe_set"] for p in rel} == {"lexical", "paraphrased"}           # two probe sets
    failing = {r["control_id"] for r in rows if r["status"] == "fail"}
    assert all(p["control_id"] in failing for p in rel)
    assert sum(p["kind"] == "decoy" for p in built) == len(probes.DECOYS)
    assert all(p["source"] == "PROBE" and p["advisory_id"].startswith("PROBE:") for p in built)


def test_probe_evaluation_with_tfidf_puts_relevant_probes_above_decoys():
    seed_scans(("AWS",))
    scans = db.load_all_scans()
    rows = [r for v in scans.values() for r in v]
    built = probes.build_probes(rows)
    advs = [{**a} for a in SAMPLE_ADVISORIES] + probes.as_advisories(built)
    stack = ti.build_stack(scans, db.load_inventory())
    scored = ti.prioritise(ti.score_advisories(ti.build_stack_profile(rows), advs), advs, stack)
    res = probes.evaluate(scored, built, "tfidf")
    s = res["summary"][0]                                   # one summary per probe set, lexical first
    assert s["probe_set"] == "lexical" and s["out_of"] == len(SAMPLE_ADVISORIES) + 1
    assert s["relevant_probes"] == len([p for p in built if p["probe_set"] == "lexical"])
    rel = [r["text_rank"] for r in res["rows"] if r["probe_set"] == "lexical"]
    assert np.median(rel) < s["best_decoy_text_rank"]


def test_probe_check_runs_in_the_app_and_never_stores_probes(tmp_path):
    seed_scans(("AWS",))
    db.save_advisories([{**d} for d in SAMPLE_ADVISORIES], {})
    at = _app()
    at.run()
    next(b for b in at.button if b.label == "Run probe check").click().run()
    assert not at.exception
    assert any("Text MRR" in m.value for m in at.markdown)
    assert not [a for a in db.load_advisories() if a["advisory_id"].startswith("PROBE:")]
    next(b for b in at.button if b.label == "Export probe check (saves two files)").click().run()
    names = [p.name for p in (tmp_path / "exports").iterdir()]
    assert any(n.startswith("probe_check_ranks_") for n in names) and any(n.startswith("probe_check_summary_") for n in names)


# ---------------- item 6: root sign-in ----------------

def test_root_sign_in_is_found_even_behind_many_newer_root_events():
    now = datetime.now(timezone.utc)

    class _CT:
        def get_paginator(self, _):
            return self

        def paginate(self, LookupAttributes, **kw):
            if LookupAttributes[0]["AttributeKey"] == "Username":          # 50 newest root events, no sign-in among them
                return [{"Events": [{"EventTime": now - timedelta(minutes=i), "EventName": "ListManagedNotificationEvents"}
                                    for i in range(50)]}]
            return [{"Events": [
                {"EventTime": now - timedelta(hours=2), "EventName": "ConsoleLogin",
                 "CloudTrailEvent": json.dumps({"userIdentity": {"type": "Root"}})},
                {"EventTime": now - timedelta(minutes=5), "EventName": "ConsoleLogin",
                 "CloudTrailEvent": json.dumps({"userIdentity": {"type": "IAMUser", "userName": "alice"}})}]}]

    class _Sess:
        def client(self, *_a, **_k):
            return _CT()
    seen = cc.root_activity_from_cloudtrail(_Sess(), ["ap-southeast-1"])
    assert seen["event"] == "ListManagedNotificationEvents"
    assert abs((now - timedelta(hours=2) - seen["signin"]["time"]).total_seconds()) < 1     # alice's login ignored

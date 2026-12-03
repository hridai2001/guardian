"""Tests for the research exports, CloudTrail folder ingestion and the schema 3 -> 4 upgrade."""
import csv
import gzip
import io
import json
import os
import sqlite3
import sys
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from modules import anomaly_hunt as ah, cis_mapping, db, exports, ingest  # noqa: E402
from modules import threat_feeds as tf, threat_intel as ti  # noqa: E402
from fixtures import SAMPLE_ADVISORIES, seed_scans  # noqa: E402


@pytest.fixture(autouse=True)
def sandbox(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(exports, "EXPORT_DIR", tmp_path / "exports")
    monkeypatch.setattr(ingest, "SPOOL_DIR", tmp_path / "exports" / "ingested")
    db.init_db()


# ---------------------------------------------------------------- synthetic CloudTrail corpus

START = datetime(2026, 3, 1, tzinfo=timezone.utc)
_n = [0]


def rec(when, user, name="ListBuckets", ip="203.0.113.5", itype="IAMUser", err=None, src="s3.amazonaws.com",
        eid=None, **ident):
    _n[0] += 1
    identity = {"type": itype, "userName": user, "arn": f"arn:aws:iam::111122223333:user/{user}", **ident}
    if user is None:
        identity.pop("userName")
    r = {"eventVersion": "1.05", "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": src,
         "eventName": name, "awsRegion": "us-east-1", "sourceIPAddress": ip, "userIdentity": identity,
         "requestParameters": {"bucketName": "b"}, "responseElements": {"secret": "do-not-leak"},
         "eventID": eid or f"id-{_n[0]}"}
    if err:
        r["errorCode"] = err
    return r


def corpus():
    recs = []
    for day in range(4):
        for slot in range(0, 16):                                    # alice and bob, every 30 min in office hours
            t = START + timedelta(days=day, hours=9, minutes=30 * slot)
            recs.append(rec(t, "alice", "ListBuckets", ip="203.0.113.5"))
            recs.append(rec(t + timedelta(minutes=1), "bob", "GetObject", ip="203.0.113.6"))
    t = START + timedelta(days=3, hours=3)                          # night: burst from a brand-new identity and IP
    for i in range(60):
        recs.append(rec(t + timedelta(seconds=i * 2), "mallory", "ListObjects", ip="198.51.100.7"))
    recs.append(rec(t + timedelta(minutes=30), None, "ConsoleLogin", ip="198.51.100.8", itype="Root",
                    src="signin.amazonaws.com", arn="arn:aws:iam::111122223333:root"))
    recs.append(rec(t, "svc", "AssumeRole", itype="AWSService"))   # must be set aside
    return recs


def put_gz(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt") as fh:
        json.dump({"Records": records}, fh)


def build_folder(root, records, per_file=40):
    for i in range(0, len(records), per_file):
        put_gz(root / f"2026/03/{i // per_file:04d}.json.gz", records[i:i + per_file])
    return root


# ---------------------------------------------------------------- ingestion

def test_folder_ingest_reads_gz_plain_nested_and_tar_and_survives_bad_files(tmp_path):
    recs = corpus()
    root = tmp_path / "flaws"
    build_folder(root, recs[:200])
    (root / "plain.json").write_text(json.dumps({"Records": recs[200:230]}))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:               # a still-packed archive
        data = json.dumps({"Records": recs[230:]}).encode()
        info = tarfile.TarInfo("logs/../../evil/x.json")             # hostile member name: must never touch disk
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    (root / "packed.tar.gz").write_bytes(buf.getvalue())
    (root / "corrupt.json.gz").write_bytes(b"\x1f\x8b not really gzip")
    (root / "notjson.json").write_text("{nope")
    (root / "norecords.json").write_text(json.dumps({"hello": 1}))
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"Records": [rec(START, "intruder")]}))
    (root / "link.json").symlink_to(outside)                          # symlinks must not be followed
    events, s = ingest.load_cloudtrail_folder(str(root), 10_000, "T-FILES")
    assert s["files_failed"] == 3 and len(s["failures"]) == 3
    assert s["skipped_service"] == 1 and s["kept"] == len(recs) - 1
    assert all(e["actor"] != "intruder" for e in events)
    assert not (tmp_path / "evil").exists() and not (tmp_path.parent / "evil").exists()
    assert s["identity_types"]["Root"] == 1 and s["distinct_actors"] >= 4
    assert s["first_event"] < s["last_event"] and not s["truncated"]
    # same shape as the live pull
    assert set(events[0]) == {"time", "actor", "ip", "region", "name", "service", "error", "root", "service_role", "agent",
                              "raw"}
    assert events[0]["time"].tzinfo is not None


def test_duplicates_are_dropped_and_the_event_cap_is_reported(tmp_path):
    r = [rec(START + timedelta(minutes=i), "alice", eid="same") for i in range(5)] + \
        [rec(START + timedelta(minutes=10 + i), "alice") for i in range(20)]
    build_folder(tmp_path / "d", r, per_file=10)
    events, s = ingest.load_cloudtrail_folder(str(tmp_path / "d"), 10, "T-FILES")
    assert s["duplicates"] == 4 and s["truncated"] and len(events) == 10


def test_decompression_bomb_is_refused_not_loaded(tmp_path, monkeypatch):
    root = tmp_path / "b"
    put_gz(root / "ok.json.gz", [rec(START, "alice")])
    with gzip.open(root / "bomb.json.gz", "wb") as fh:
        fh.write(b"[" + b"0," * 2_000_000 + b"0]")
    monkeypatch.setattr(ingest, "MAX_FILE_BYTES", 100_000)
    events, s = ingest.load_cloudtrail_folder(str(root), 1000, "T-FILES")
    assert len(events) == 1 and s["files_failed"] == 1


def test_clear_errors_for_missing_empty_and_useless_folders(tmp_path):
    with pytest.raises(ingest.IngestError, match="not found"):
        ingest.load_cloudtrail_folder(str(tmp_path / "nope"))
    (tmp_path / "empty").mkdir()
    with pytest.raises(ingest.IngestError, match="No CloudTrail files"):
        ingest.load_cloudtrail_folder(str(tmp_path / "empty"))
    (tmp_path / "junk").mkdir()
    (tmp_path / "junk" / "a.json").write_text("{}")
    with pytest.raises(ingest.IngestError, match="none held usable"):
        ingest.load_cloudtrail_folder(str(tmp_path / "junk"))


def test_actor_falls_back_through_principal_and_account_for_anonymous_callers():
    e, _ = ingest.normalize_record({"eventTime": "2026-03-01T00:00:00Z", "eventName": "GetObject",
                                    "userIdentity": {"type": "AWSAccount", "principalId": "ANON", "accountId": "9"}})
    assert e["actor"] == "ANON" and e["ip"] is None
    e, _ = ingest.normalize_record({"eventTime": "2026-03-01T00:00:00Z", "userIdentity": {"type": "AWSAccount", "accountId": "9"},
                                    "sourceIPAddress": "not an ip"})
    assert e["actor"] == "9" and e["ip"] is None
    assert ingest.normalize_record({"eventTime": "yesterday"}) == (None, "bad")
    assert ingest.normalize_record("x") == (None, "bad")


# ---------------------------------------------------------------- same pipeline as live logs

def test_files_run_through_the_same_models_and_rules_and_export_everything(tmp_path):
    recs = corpus()
    build_folder(tmp_path / "f", recs)
    events, _ = ingest.load_cloudtrail_folder(str(tmp_path / "f"), 10_000, "AWS-FILES")
    alerts, note, stats = ah.run_hunt_on_events(events, tz_name="UTC", use_lstm=True)
    assert stats["models_ran"] and "Isolation Forest" in note
    titles = {a.title for a in alerts}
    assert "Root account console login" in titles
    mal = [a for a in alerts if a.actor == "mallory"]
    assert mal and "first activity from this identity is a burst" in " ".join(mal[0].raw_event["evidence"])
    assert all(a.actor not in ("alice", "bob") for a in alerts)         # routine office-hours work stays quiet
    assert "do-not-leak" not in json.dumps([a.raw_event for a in alerts])   # responseElements are stripped
    db.save_anomalies("AWS-FILES", "files", alerts, stats, note)
    # alert export
    runs, stored = db.load_hunt_runs(), db.load_anomalies()
    p = exports.write_csv("alerts", exports.ALERT_FIELDS, exports.alert_rows(stored, runs))
    rows = list(csv.DictReader(open(p, encoding="utf-8")))
    assert len(rows) == len(alerts) and {"anomaly_score", "window_start_utc", "raw_event_json", "reviewer_label"} <= set(rows[0])
    assert json.loads(rows[0]["raw_event_json"])["window_starts_epoch"]
    # all-events export: every ingested event, and the flagged ones are exactly those inside alerted windows
    path, n = exports.write_all_events_csv("AWS-FILES", stored)
    assert n == len(events)
    out = list(csv.DictReader(open(path, encoding="utf-8")))
    assert len(out) == len(events) and out[0]["raw_json"].startswith("{")
    flagged_actors = {r["actor"] for r in out if r["flagged"] == "1"}
    assert "mallory" in flagged_actors and "alice" not in flagged_actors
    root_rows = [r for r in out if r["identity_type"] == "Root"]
    assert root_rows and root_rows[0]["flagged"] == "1" and root_rows[0]["alert_technique"] == "T1078.004"
    assert sum(int(r["flagged"]) for r in out) >= len(alerts)


def test_live_style_events_with_dict_raw_are_spooled_and_exported():
    events = [{"time": START + timedelta(minutes=i), "actor": "a", "ip": "203.0.113.1", "region": "r", "name": "ListBuckets",
               "service": "s3.amazonaws.com", "error": None, "root": False,
               "raw": {"userIdentity": {"type": "IAMUser"}, "eventName": "ListBuckets"}} for i in range(3)]
    assert ingest.spool_events("AWS", events) == 3
    path, n = exports.write_all_events_csv("AWS", [])
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    assert n == 3 and rows[0]["identity_type"] == "IAMUser" and rows[0]["flagged"] == "0"
    assert exports.write_all_events_csv("never-ingested", []) == (None, 0)


def test_a_failed_ingest_never_leaves_a_half_written_spool(tmp_path):
    with pytest.raises(RuntimeError):
        with ingest.Spool("X") as sp:
            sp.write({"time": START, "actor": "a", "ip": None, "region": None, "name": "n", "service": "s",
                      "error": None, "root": False, "raw": "{}"})
            raise RuntimeError("boom")
    assert not ingest.spool_path("X").exists() and not list(ingest.SPOOL_DIR.glob("*.tmp"))


# ---------------------------------------------------------------- exports

def test_cell_blocks_spreadsheet_formulas_but_leaves_numbers_and_dashes_alone():
    assert exports.cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and exports.cell("@x") == "'@x"
    assert exports.cell("-cmd|calc") == "'-cmd|calc"
    assert exports.cell("-") == "-" and exports.cell("-0.024") == "-0.024" and exports.cell(None) == ""
    assert exports.cell(-0.024) == -0.024 and exports.cell("normal") == "normal"


def test_scan_export_has_the_requested_columns_and_the_data_source(tmp_path):
    seed_scans(("AWS",))
    rows = exports.findings_rows(db.load_all_scans(), db.load_scan_runs())
    p = exports.write_csv("scan", exports.FINDING_FIELDS, rows)
    out = list(csv.DictReader(open(p, encoding="utf-8")))
    assert len(out) == len(db.load_all_scans()["AWS"])
    assert {"provider", "control_id", "resource", "severity", "status", "check"} <= set(out[0])
    assert {r["status"] for r in out} <= {"pass", "fail", "unknown", "na"} and {r["data_source"] for r in out} == {"live"}
    assert p.parent == tmp_path / "exports"
    passing = next(r for r in out if r["control_id"] == "AWS-IAM-01")
    assert passing["check"] == "Root account has no active access keys"


def test_control_export_has_one_row_per_cis_control(tmp_path):
    """The per-control export is for comparison with other CIS tools, so controls outside CIS are left out (they
    stay in the per-resource export); every row names the benchmark version its section number belongs to."""
    seed_scans(("AWS",))
    scans = db.load_all_scans()
    rows = exports.control_rows(scans, db.load_scan_runs())
    ids = {r["control_id"] for r in scans["AWS"]}
    outside = {c for c in ids if cis_mapping.lookup(c, "AWS")["confidence"] == "not mapped"}
    assert outside and {"AWS-SVC-01", "AWS-S3-03"} <= outside
    assert {r["control_id"] for r in rows} == ids - outside
    assert len(exports.control_rows(scans, db.load_scan_runs(), cis_only=False)) == len(ids)
    assert all(r["cis_version"] and r["cis_section"] for r in rows)
    root_use = next(r for r in rows if r["control_id"] == "AWS-IAM-06")
    assert (root_use["cis_version"], root_use["cis_section"]) == ("v5.0.0", "1.6")
    assert "v3.0.0 1.7" in root_use["cis_other_versions"]
    net02 = next(r for r in rows if r["control_id"] == "AWS-NET-02")
    assert net02["status"] == "fail" and net02["resources_failed"] == 4 and net02["resources_checked"] == 4


def test_advisory_export_lists_every_scored_advisory_with_rank_cvss_and_engine():
    items = [{"advisory_id": "NVD:CVE-2026-0001", "title": "CVE-2026-0001 (CVSS 9.8): S3 bucket public access", "source": "NVD",
              "mitre_technique": "-", "text": "public S3 bucket exposure", "url": "https://x", "published": "2026-01-01",
              "cvss": 9.8, "cvss_version": "3.1"},
             {"advisory_id": "KEV:CVE-2026-0002", "title": "KEV thing", "source": "CISA KEV", "mitre_technique": "-",
              "text": "Linux kernel privilege escalation", "url": "", "published": "2026-01-02"},
             {"advisory_id": "OTX:abcdef1", "title": "d", "source": "AlienVault OTX", "mitre_technique": "T1537",
              "text": "IAM admin policy", "url": "", "published": ""}]
    db.save_advisories(items, {})
    db.set_feedback("NVD:CVE-2026-0001", "t", "agree", 0.5, 1, "tfidf")
    scored = ti.score_advisories("public S3 bucket IAM", db.load_advisories())
    rows = exports.advisory_rows(scored, db.load_advisories(), db.get_all_feedback(), "tfidf")
    assert [r["rank"] for r in rows] == [1, 2, 3] and len(rows) == len(items)
    by = {r["advisory_id"]: r for r in rows}
    assert by["NVD:CVE-2026-0001"]["cvss"] == 9.8 and by["NVD:CVE-2026-0001"]["expert_verdict"] == "agree"
    assert by["KEV:CVE-2026-0002"]["cvss"] is None and by["OTX:abcdef1"]["data_source"] == "live feed"
    assert all(r["advisory_text"] and r["engine"] == "tfidf" for r in rows)
    p = exports.write_csv("adv", exports.ADVISORY_FIELDS, rows)
    assert list(csv.DictReader(open(p, encoding="utf-8")))[0]["advisory_id"] == rows[0]["advisory_id"]


def test_refreshing_feeds_does_not_wipe_a_cvss_lookup_made_earlier():
    base = {"advisory_id": "KEV:CVE-2026-0002", "title": "k", "source": "CISA KEV", "mitre_technique": "-", "text": "t"}
    db.save_advisories([dict(base)], {})
    db.save_cvss("KEV:CVE-2026-0002", 8.1, "3.1")
    db.save_advisories([dict(base)], {})
    a = db.load_advisories()[0]
    assert a["cvss"] == 8.1 and a["cvss_version"] == "3.1"


def test_feedback_export_records_the_score_shown_at_rating_time_and_labels_older_ratings():
    db.set_feedback("A", "alpha", "agree", 0.42, 3, "tfidf")
    db.set_feedback("B", "beta", "disagree")                      # rated before scores were recorded
    db.set_feedback("C", "gamma", "agree")
    rows = exports.feedback_rows(db.load_feedback_rows(), {"B": (0.1, 9, "tfidf")})
    by = {r["advisory_id"]: r for r in rows}
    assert by["A"]["relevance"] == 0.42 and by["A"]["relevance_origin"] == "recorded_at_rating" and by["A"]["rank"] == 3
    assert by["B"]["relevance"] == 0.1 and by["B"]["relevance_origin"] == "recomputed_at_export"
    assert by["C"]["relevance"] is None and by["C"]["relevance_origin"] == "unavailable"
    assert {r["verdict"] for r in rows} == {"agree", "disagree"}
    p = exports.write_csv("fb", exports.FEEDBACK_FIELDS, rows)
    assert list(csv.DictReader(open(p, encoding="utf-8")))[0]["advisory_id"] == "A"


def test_sql_injection_text_survives_feedback_with_new_columns():
    evil = "x'); DROP TABLE expert_feedback;--"
    db.set_feedback(evil, "t", "agree", 0.3, 1, "tfidf")
    assert db.load_feedback_rows()[0]["advisory_id"] == evil


# ---------------------------------------------------------------- CVSS lookups

def test_cvss_prefers_v31_then_v40_then_v30_then_v2():
    m = {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}], "cvssMetricV40": [{"cvssData": {"baseScore": 8.0}}],
         "cvssMetricV31": [{"cvssData": {"baseScore": 9.1}}]}
    assert tf.cvss_from_metrics(m) == (9.1, "3.1")
    del m["cvssMetricV31"]
    assert tf.cvss_from_metrics(m) == (8.0, "4.0")
    assert tf.cvss_from_metrics({"cvssMetricV2": m["cvssMetricV2"]}) == (5.0, "2.0")
    assert tf.cvss_from_metrics({}) == (None, "") and tf.cvss_from_metrics(None) == (None, "")
    assert tf.cvss_from_metrics({"cvssMetricV31": [{"cvssData": {}}]}) == (None, "")


def test_fetch_cvss_validates_the_id_first_and_handles_network_failure(monkeypatch):
    calls = []

    class R:
        def __init__(self, body): self.body = body
        def raise_for_status(self): pass
        def json(self): return self.body

    def fake_get(url, **kw):
        calls.append(kw["params"])
        return R({"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}}]})
    monkeypatch.setattr(tf.requests, "get", fake_get)
    assert tf.fetch_cvss("CVE-2024-12345") == (7.5, "3.1", "ok")
    assert tf.fetch_cvss("CVE-1; DROP") == (None, "", "not a CVE id") and len(calls) == 1
    monkeypatch.setattr(tf.requests, "get", lambda *a, **k: (_ for _ in ()).throw(tf.requests.ConnectionError()))
    score, ver, msg = tf.fetch_cvss("CVE-2024-12345")
    assert score is None and "network error" in msg


# ---------------------------------------------------------------- upgrade from the version already in use

def test_existing_v3_database_is_upgraded_in_place_keeping_feedback_and_backfilling_cvss(tmp_path, monkeypatch):
    p = tmp_path / "v3.db"
    with sqlite3.connect(p) as c:
        c.executescript("""
            CREATE TABLE advisories (advisory_id TEXT PRIMARY KEY, title TEXT NOT NULL, source TEXT NOT NULL,
                mitre_technique TEXT NOT NULL, text TEXT NOT NULL, url TEXT NOT NULL DEFAULT '',
                published TEXT NOT NULL DEFAULT '', fetched_at TEXT NOT NULL DEFAULT (datetime('now')));
            CREATE TABLE expert_feedback (advisory_id TEXT PRIMARY KEY, title TEXT NOT NULL,
                verdict TEXT NOT NULL CHECK (verdict IN ('agree','disagree')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now')));
            INSERT INTO advisories (advisory_id,title,source,mitre_technique,text) VALUES
                ('NVD:CVE-2026-1','CVE-2026-1 (CVSS 7.5): thing','NVD','-','t'), ('KEV:CVE-2026-2','no score','CISA KEV','-','t');
            INSERT INTO expert_feedback (advisory_id,title,verdict) VALUES ('NVD:CVE-2026-1','thing','agree');
            PRAGMA user_version = 3;""")
    monkeypatch.setattr(db, "DB_PATH", p)
    db.init_db()
    db.init_db()                                              # idempotent
    assert p.with_suffix(".v3.bak").exists()
    ad = {a["advisory_id"]: a for a in db.load_advisories()}
    assert ad["NVD:CVE-2026-1"]["cvss"] == 7.5 and ad["KEV:CVE-2026-2"]["cvss"] is None
    fb = db.load_feedback_rows()
    assert fb[0]["verdict"] == "agree" and fb[0]["relevance"] is None          # the user's earlier rating survived
    assert sqlite3.connect(p).execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    db.set_feedback("NVD:CVE-2026-1", "thing", "disagree", 0.2, 2, "tfidf")
    assert db.load_feedback_rows()[0]["relevance"] == 0.2


# ---------------------------------------------------------------- through the real UI

def _app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=90)


def test_ui_folder_ingest_then_export_buttons_write_files(tmp_path):
    build_folder(tmp_path / "logs", corpus())
    at = _app()
    at.run()
    at.text_input(key="ct_folder").set_value(str(tmp_path / "logs")).run()
    [b for b in at.button if b.label == "Ingest folder and hunt"][0].click().run()
    assert not at.exception
    runs = db.load_hunt_runs()
    assert "AWS-FILES" in runs and runs["AWS-FILES"]["source"] == "files" and runs["AWS-FILES"]["events"] > 100
    assert "Files:" in runs["AWS-FILES"]["message"] and "Isolation Forest" in runs["AWS-FILES"]["message"]
    assert any(a["cloud"] == "AWS-FILES" for a in db.load_anomalies())
    assert "HISTORICAL FILES" in " ".join(m.value for m in at.markdown)
    [b for b in at.button if b.label.startswith("Export alerts and all ingested events")][0].click().run()
    assert not at.exception
    names = sorted(p.name for p in (tmp_path / "exports").iterdir() if p.is_file())
    assert any(n.startswith("threat_hunting_alerts_AWS-FILES") and n.endswith(".csv") for n in names)
    assert any(n.startswith("threat_hunting_alerts_AWS-FILES") and n.endswith(".json") for n in names)
    assert any(n.startswith("all_ingested_events_AWS-FILES") for n in names)


def test_ui_bad_folder_and_bad_timezone_show_errors_not_crashes(tmp_path):
    at = _app()
    at.run()
    at.text_input(key="ct_folder").set_value(str(tmp_path / "missing")).run()
    [b for b in at.button if b.label == "Ingest folder and hunt"][0].click().run()
    assert not at.exception and any("Folder not found" in e.value for e in at.error)
    build_folder(tmp_path / "ok", corpus())
    at.text_input(key="ct_folder").set_value(str(tmp_path / "ok")).run()
    [t for t in at.text_input if t.label == "Timezone"][0].set_value("Mars/Base").run()
    [b for b in at.button if b.label == "Ingest folder and hunt"][0].click().run()
    assert not at.exception and any("not a timezone" in e.value for e in at.error)
    assert "AWS-FILES" not in db.load_hunt_runs()


def test_ui_scan_intel_and_feedback_exports(tmp_path):
    seed_scans(("AWS",))
    db.save_advisories([{**d} for d in SAMPLE_ADVISORIES], {})
    at = _app()
    at.run()
    [b for b in at.button if b.label == "Export for research (saves three files)"][0].click().run()
    assert not at.exception and any("Saved" in s.value for s in at.success)
    assert "Text similarity: TF-IDF" in " ".join(c.value for c in at.caption)
    [b for b in at.button if b.label == "Agree"][0].click().run()
    fb = db.load_feedback_rows()
    assert len(fb) == 1 and fb[0]["relevance"] is not None and fb[0]["rank"] == 1 and fb[0]["engine"] == "tfidf"
    [b for b in at.button if b.label == "Export advisories (saves a file)"][0].click().run()
    [b for b in at.button if b.label == "Export expert feedback (saves a file)"][0].click().run()
    assert not at.exception
    names = [p.name for p in (tmp_path / "exports").iterdir() if p.is_file()]
    for stem in ("scan_findings_", "scan_controls_", "scan_cis_sections_", "threat_intel_advisories_", "expert_feedback_"):
        assert any(n.startswith(stem) for n in names), (stem, names)
    adv = next(p for p in (tmp_path / "exports").iterdir() if p.name.startswith("threat_intel_advisories_"))
    rows = list(csv.DictReader(open(adv, encoding="utf-8")))
    assert [r["rank"] for r in rows][:3] == ["1", "2", "3"] and rows[0]["engine"] == "tfidf"


def test_lstm_trains_on_a_sample_when_there_are_too_many_sequences_but_scores_every_window():
    from modules import lstm_detector as ld
    import numpy as np
    rng = np.random.default_rng(0)
    wins = [{"actor": f"a{i % 3}", **{f: float(rng.integers(0, 5)) for f in ah.FEATURES}} for i in range(240)]
    full, thr_full, note_full = ld.score_windows(wins, ah.FEATURES, epochs=5)
    part, thr_part, note_part = ld.score_windows(wins, ah.FEATURES, epochs=5, max_train=50)
    assert set(part) == set(full) and len(part) == 237                 # every window with a predecessor is scored
    assert "random sample of 50 of 237" in note_part and note_full == "LSTM scored."
    again, _, _ = ld.score_windows(wins, ah.FEATURES, epochs=5, max_train=50)
    assert again == part                                               # seeded, so repeatable


def test_securebert_engine_tag_states_the_exact_weights(monkeypatch):
    from modules import threat_intel_securebert as sb
    monkeypatch.setattr(sb, "_model", None)
    monkeypatch.setattr(sb, "MODEL_REVISION", "main")
    assert not sb.is_pinned() and sb.loaded_commit() is None
    assert sb.engine_tag() == "securebert@main(unpinned,loaded=unknown)"
    h = "a" * 40

    class M:                                         # what transformers attaches when it loads from the hub
        class config:
            _commit_hash = h
    monkeypatch.setattr(sb, "_model", M)
    assert sb.engine_tag() == f"securebert@main(unpinned,loaded={h})"
    monkeypatch.setattr(sb, "MODEL_REVISION", h)
    assert sb.is_pinned() and sb.engine_tag() == f"securebert@{h}"
    M.config._commit_hash = "not-a-hash"
    monkeypatch.setattr(sb, "MODEL_REVISION", "main")
    assert sb.loaded_commit() is None                # junk is never recorded as a revision


def test_a_bad_revision_in_the_environment_is_ignored_not_trusted(monkeypatch):
    import importlib
    from modules import threat_intel_securebert as sb
    monkeypatch.setenv("GUARDIAN_SECUREBERT_REVISION", "main; rm -rf /")
    assert importlib.reload(sb).MODEL_REVISION == sb._PINNED_REVISION
    monkeypatch.setenv("GUARDIAN_SECUREBERT_REVISION", "B" * 40)
    assert importlib.reload(sb).MODEL_REVISION == "b" * 40
    monkeypatch.delenv("GUARDIAN_SECUREBERT_REVISION")
    importlib.reload(sb)


def test_securebert_ships_pinned_by_default():
    """The app must not silently run against a moving 'main' branch out of the box."""
    import importlib
    from modules import threat_intel_securebert as sb
    importlib.reload(sb)
    assert sb.is_pinned()
    assert sb.MODEL_REVISION == sb._PINNED_REVISION
    assert sb._COMMIT.match(sb.MODEL_REVISION)


def test_version_4_database_is_upgraded_and_keeps_its_rows(tmp_path, monkeypatch):
    """A schema 4 database is upgraded in place with a backup; nothing it holds, demo rows included, is deleted."""
    p = tmp_path / "v4.db"
    monkeypatch.setattr(db, "DB_PATH", p)
    db.init_db()
    seed_scans(("AWS",))
    db.save_scan("GCP", [], "demo", "demo fixtures", {}, inventory={"counts": {}})
    db.save_advisories([{"advisory_id": "DEMO:1", "title": "d", "source": "DEMO", "mitre_technique": "-", "text": "x"},
                        {"advisory_id": "NVD:CVE-2026-1", "title": "n", "source": "NVD", "mitre_technique": "-", "text": "y"}], {})
    with sqlite3.connect(p) as c:                         # make it look like an older build wrote it
        c.execute("ALTER TABLE advisories DROP COLUMN vendor")
        c.execute("ALTER TABLE advisories DROP COLUMN product")
        c.execute("PRAGMA user_version = 4")
    db.init_db()
    assert p.with_suffix(".v4.bak").exists()
    assert set(db.load_scan_runs()) == {"AWS", "GCP"} and set(db.load_inventory()) == {"AWS", "GCP"}
    assert {a["advisory_id"] for a in db.load_advisories()} == {"DEMO:1", "NVD:CVE-2026-1"}
    assert sqlite3.connect(p).execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION

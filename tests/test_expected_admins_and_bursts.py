"""Expected administrators for the IAM-change rule, and burst rules over sliding 5-minute spans.

The allowlist logic is tested on synthetic identities only. The one test that touches real data (the two Stratus episodes)
does not tune anything: it runs the unchanged hunt with the author's list and with an empty list and reports the difference, and it
is skipped when the data is not on this machine."""

import gzip
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from modules import anomaly_hunt as ah
from modules import stratus_labels

T0 = datetime(2026, 11, 4, 14, 0, 0, tzinfo=timezone.utc)      # a window boundary (14:00:00)
ADMIN = "admin@example.test"
ROGUE = "rogue-sa@example-project.iam.gserviceaccount.com"
ROOT = Path(__file__).resolve().parent.parent


def ev(name, actor, at, error=None, root=False):
    return {"time": at, "actor": actor, "ip": "203.0.113.5", "region": "global", "name": name, "service": "iam",
            "error": error, "root": root, "agent": "", "raw": {"eventName": name}}


def background(actor, windows=20, per=2, start=T0 - timedelta(hours=3)):
    """Quiet history: `per` reads in each of `windows` windows, so the actor's normal volume is small."""
    return [ev("GetIamPolicy", actor, start + timedelta(minutes=5 * k, seconds=10 + s)) for k in range(windows)
            for s in range(per)]


def iam_change(actor, at, error=None):
    return [ev("SetIamPolicy", actor, at, error=error)]


def hunt(events, admins=()):
    alerts, _, stats = ah.run_hunt_on_events(events, tz_name="UTC", expected_admins=frozenset(admins))
    return alerts, stats


def iam_alert(alerts, actor):
    found = [a for a in alerts if a.actor == actor and any(h.get("base_rule") == "IAM policy changed"
                                                           for h in a.raw_event["rule_hits"])]
    assert len(found) == 1, [a.title for a in alerts]
    return found[0]


# ---------------------------------------------------------------- expected administrators

def test_allowlist_file_parsing(tmp_path):
    f = tmp_path / "admins.txt"
    f.write_text("# expected administrators\n\n  Admin@Example.TEST  # the author\nsecond@example.test\n", encoding="utf-8")
    assert ah.load_expected_administrators(f) == frozenset({"admin@example.test", "second@example.test"})
    assert ah.load_expected_administrators(tmp_path / "missing.txt") == frozenset()


def test_tests_never_see_the_real_list():
    assert ah.load_expected_administrators() == frozenset()


def test_listed_identity_is_relabelled_and_drops_one_step():
    events = background(ADMIN) + iam_change(ADMIN, T0 + timedelta(minutes=2))
    a = iam_alert(hunt(events, [ADMIN])[0], ADMIN)
    assert a.title == "IAM policy changed (expected administrator)"
    assert a.severity == "medium"
    hit = next(h for h in a.raw_event["rule_hits"] if h.get("base_rule") == "IAM policy changed")
    assert hit["expected_admin"] is True and hit["base_severity"] == "high" and hit["severity"] == "medium"


def test_matching_is_case_insensitive():
    events = background(ADMIN) + iam_change(ADMIN, T0 + timedelta(minutes=2))
    assert iam_alert(hunt(events, ["ADMIN@Example.Test"])[0], ADMIN).severity == "medium"


def test_unlisted_identity_keeps_full_severity_exactly_as_before():
    """Plain rule logic: the allowlist only matches listed identities, so an unlisted one is untouched."""
    events = background(ROGUE) + iam_change(ROGUE, T0 + timedelta(minutes=2))
    with_list, _ = hunt(events, [ADMIN])
    without, _ = hunt(events, [])
    a = iam_alert(with_list, ROGUE)
    assert a.title == "IAM policy changed" and a.severity == "high"
    assert [(x.title, x.severity, x.actor) for x in with_list] == [(x.title, x.severity, x.actor) for x in without]


def test_both_identities_in_one_hunt():
    events = background(ADMIN) + background(ROGUE) + iam_change(ADMIN, T0 + timedelta(minutes=2)) + \
        iam_change(ROGUE, T0 + timedelta(minutes=2))
    alerts, stats = hunt(events, [ADMIN])
    assert iam_alert(alerts, ADMIN).severity == "medium"
    assert iam_alert(alerts, ROGUE).severity == "high"
    assert stats["expected_administrators"] == 1


def test_refused_attempt_by_listed_identity_drops_two_steps():
    events = background(ADMIN) + iam_change(ADMIN, T0 + timedelta(minutes=2), error="PERMISSION_DENIED")
    a = iam_alert(hunt(events, [ADMIN])[0], ADMIN)
    assert a.title == "Attempted (refused): IAM policy changed (expected administrator)"
    assert a.severity == "low"


def test_other_rules_are_not_affected_by_the_list():
    events = background(ADMIN) + [ev("CreateServiceAccountKey", ADMIN, T0 + timedelta(minutes=2))]
    alerts, _ = hunt(events, [ADMIN])
    a = next(x for x in alerts if x.actor == ADMIN)
    assert a.title == "Service account key created" and a.severity == "high"


def test_label_survives_merging_windows():
    events = background(ADMIN) + iam_change(ADMIN, T0 + timedelta(minutes=2)) + \
        iam_change(ADMIN, T0 + timedelta(minutes=7))
    a = iam_alert(hunt(events, [ADMIN])[0], ADMIN)
    assert a.raw_event.get("windows_merged", 1) == 2
    assert a.title == "IAM policy changed (expected administrator)" and a.severity == "medium"
    hit = next(h for h in a.raw_event["rule_hits"] if h.get("base_rule") == "IAM policy changed")
    assert hit["count"] == 2 and hit["expected_admin"] is True


def test_labelled_episode_detection_and_mttd_do_not_depend_on_the_list():
    """A synthetic labelled episode by the listed identity: detected either way, with the same MTTD; only the severity
    of the covering alert changes."""
    start = T0 + timedelta(minutes=1, seconds=4)
    events = background(ADMIN) + [ev("CreateServiceAccount", ADMIN, start), ev("SetIamPolicy", ADMIN, start + timedelta(seconds=2))]
    episode = [{"cloud": "GCP", "technique": "synthetic", "start": start, "end": start + timedelta(seconds=3)}]
    spooled = [{"epoch": int(e["time"].timestamp()), "actor": e["actor"], "event_name": e["name"]} for e in events]
    rows = {}
    for name, admins in (("listed", [ADMIN]), ("empty", [])):
        alerts, _ = hunt(events, admins)
        saved = [{"actor": a.actor, "title": a.title, "severity": a.severity, "triggered_by": a.triggered_by,
                  "raw_event": a.raw_event} for a in alerts]
        rows[name] = stratus_labels.evaluate(episode, spooled, saved)[0]
    assert rows["listed"]["detected"] == rows["empty"]["detected"] == 1
    assert rows["listed"]["mttd_seconds"] == rows["empty"]["mttd_seconds"]
    assert (rows["listed"]["alert_severity"], rows["empty"]["alert_severity"]) == ("medium", "high")


def _real_spool_events(cloud):
    path = ROOT / "exports" / "ingested" / f"{cloud}.jsonl.gz"
    if not path.exists():
        return None
    out = []
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            out.append({"time": datetime.fromisoformat(r["time"]), "actor": r["actor"], "ip": r["ip"], "region": r["region"],
                        "name": r["event_name"], "service": r["event_source"], "error": r["error_code"],
                        "root": r["root"], "agent": r.get("user_agent", ""), "raw": r["raw_json"],
                        "epoch": r["epoch"], "event_name": r["event_name"]})
    return out


def test_real_stratus_episodes_report_the_true_outcome():
    """Not tuning: the real list and the unchanged rule. Both real GCP episodes were run under the author's own login, which is the
    listed administrator, so their covering alert drops from high to medium while detection and MTTD stay the same."""
    labels = ROOT / "data" / "stratus_labels.txt"
    real_admins = ah.load_expected_administrators(ROOT / "data" / "expected_administrators.txt")
    events = _real_spool_events("GCP")
    if not labels.exists() or not real_admins or not events:
        pytest.skip("real Stratus labels, expected-administrator list or GCP spool not on this machine")
    episodes = [e for e in stratus_labels.parse(labels.read_text(encoding="utf-8"))["episodes"] if e["cloud"] == "GCP"]
    oldest = min(e["epoch"] for e in events)
    if not episodes or any(int(e["start"].timestamp()) < oldest for e in episodes):
        pytest.skip("the labelled episodes are no longer in the spooled look-back")
    result = {}
    for name, admins in (("listed", real_admins), ("empty", frozenset())):
        alerts, _, _ = ah.run_hunt_on_events(events, set_aside_own=True, expected_admins=admins)
        saved = [{"actor": a.actor, "title": a.title, "severity": a.severity, "triggered_by": a.triggered_by,
                  "raw_event": a.raw_event} for a in alerts]
        result[name] = stratus_labels.evaluate(episodes, events, saved)
    for listed, empty in zip(result["listed"], result["empty"]):
        assert listed["detected"] == empty["detected"] == 1
        assert listed["mttd_seconds"] == empty["mttd_seconds"]
        assert empty["alert_severity"] == "high" and listed["alert_severity"] == "medium"
        assert listed["alert_actor"].lower() in real_admins


# ---------------------------------------------------------------- bursts over sliding spans

def burst(actor, first, n, step=0.4, error=None):
    return [ev("ListBuckets", actor, first + timedelta(seconds=k * step), error=error) for k in range(n)]


def volume_alerts(alerts, actor):
    return [a for a in alerts if a.actor == actor and any(h["rule"] == "Evidence rule: volume burst"
                                                          for h in a.raw_event["rule_hits"])]


def test_thresholds_unchanged():
    assert (ah.VOLUME_BURST_CALLS, ah.VOLUME_BURST_RATIO) == (100, 10)
    assert (ah.FAILED_BURST_CALLS, ah.FAILED_BURST_RATIO, ah.FIRST_BURST_CALLS) == (10, 0.5, 30)


def test_burst_split_across_a_boundary_is_caught():
    """A lab case: 150 calls split 62 / 88 across a window boundary."""
    actor = "reader@example.test"
    first = T0 - timedelta(seconds=62 * 0.4 - 0.1)                 # 62 calls before 14:00:00, 88 after
    events = background(actor) + burst(actor, first, 150)
    windows = [w for w in ah.build_windows(events, "UTC") if w["actor"] == actor and w["event_count"] > 2]
    assert sorted(w["event_count"] for w in windows) == [62, 88]   # no fixed window reaches 100
    alerts, _ = hunt(events)
    found = volume_alerts(alerts, actor)
    assert len(found) == 1
    hit = next(h for h in found[0].raw_event["rule_hits"] if h["rule"] == "Evidence rule: volume burst")
    assert hit["sliding"] is True and hit["count"] == 150 and "across 2 windows" in hit["reason"]
    starts = set(found[0].raw_event["window_starts_epoch"])
    assert {int((T0 - timedelta(minutes=5)).timestamp()), int(T0.timestamp())} <= starts


def test_split_burst_below_threshold_still_does_not_alert():
    actor = "reader@example.test"
    events = background(actor) + burst(actor, T0 - timedelta(seconds=20), 99)
    assert volume_alerts(hunt(events)[0], actor) == []


def test_burst_inside_one_window_gives_one_alert_as_before():
    actor = "reader@example.test"
    events = background(actor) + burst(actor, T0 + timedelta(seconds=30), 150)
    found = volume_alerts(hunt(events)[0], actor)
    assert len(found) == 1
    hits = [h for h in found[0].raw_event["rule_hits"] if h["rule"] == "Evidence rule: volume burst"]
    assert len(hits) == 1 and hits[0]["count"] == 150 and hits[0]["sliding"] is False


def test_two_bursts_ten_minutes_apart_are_two_spans():
    actor = "reader@example.test"
    events = background(actor) + burst(actor, T0 + timedelta(seconds=30), 120) + \
        burst(actor, T0 + timedelta(minutes=10, seconds=30), 120)
    windows = ah.build_windows(events, "UTC")
    spans = [w["span_bursts"]["volume"] for w in windows if w.get("span_bursts", {}).get("volume")]
    assert [s["calls"] for s in spans] == [120, 120]


def test_failed_call_burst_split_across_a_boundary_is_caught():
    actor = "prober@example.test"
    events = background(actor) + burst(actor, T0 - timedelta(seconds=3), 12, step=0.5, error="AccessDenied")
    windows = [w for w in ah.build_windows(events, "UTC") if w["error_events"]]
    assert sorted(w["error_events"] for w in windows) == [6, 6]
    alerts, _ = hunt(events)
    assert any(h["rule"] == "Evidence rule: failed-call burst" and h["sliding"]
               for a in alerts if a.actor == actor for h in a.raw_event["rule_hits"])


def test_never_weaker_than_fixed_windows():
    """Property check on random activity: every window that met a fixed-window burst condition still raises that
    evidence rule."""
    rng = random.Random(21)
    for trial in range(30):
        events = []
        for a in range(3):
            actor = f"user{a}@example.test"
            events += background(actor, windows=rng.randint(5, 30), per=rng.randint(1, 3))
            for _ in range(rng.randint(0, 3)):
                at = T0 + timedelta(seconds=rng.randint(0, 3600))
                events += burst(actor, at, rng.randint(20, 220), step=rng.choice([0.2, 1.0, 2.5]),
                                error=rng.choice([None, "AccessDenied"]))
        for w in ah.build_windows(events, "UTC"):
            rules = {h["rule"] for h in ah._evidence_rules(w)}
            if w["event_count"] >= 100 and w["count_ratio"] >= 10:
                assert "Evidence rule: volume burst" in rules
            if w["error_events"] >= 10 and w["error_ratio"] >= 0.5:
                assert "Evidence rule: failed-call burst" in rules
            if w["history"] < ah.MIN_HISTORY and w["event_count"] >= 30:
                assert "Evidence rule: new identity starts with a burst" in rules


def test_span_slots_let_labelled_scoring_cover_both_windows():
    actor = "reader@example.test"
    first = T0 - timedelta(seconds=62 * 0.4 - 0.1)
    events = background(actor) + burst(actor, first, 150)
    alerts, _ = hunt(events)
    saved = [{"actor": a.actor, "title": a.title, "severity": a.severity, "triggered_by": a.triggered_by,
              "raw_event": a.raw_event} for a in alerts]
    late = T0 + timedelta(seconds=5)                                   # an episode wholly in the second window
    episode = [{"cloud": "GCP", "technique": "synthetic", "start": late, "end": late + timedelta(seconds=10)}]
    spooled = [{"epoch": int(e["time"].timestamp()), "actor": e["actor"], "event_name": e["name"]} for e in events]
    assert stratus_labels.evaluate(episode, spooled, saved)[0]["detected"] == 1


def test_cycle_records_the_list_without_its_contents(tmp_path, monkeypatch):
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import thesis_cycle
    f = tmp_path / "admins.txt"
    f.write_text("admin@example.test\n", encoding="utf-8")
    monkeypatch.setattr(ah, "EXPECTED_ADMINS_FILE", f)
    rec = thesis_cycle.expected_admins_record()
    assert rec["entries"] == 1 and len(rec["sha256"]) == 64 and "admin@example.test" not in json.dumps(rec)
    monkeypatch.setattr(ah, "EXPECTED_ADMINS_FILE", tmp_path / "none.txt")
    assert thesis_cycle.expected_admins_record()["entries"] == 0


# ---------------------------------------------------------------- final_reports/ builder

def _fake_cycle(tmp_path, monkeypatch, failed="none"):
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import build_final_reports as bf
    root = tmp_path / "proj"
    exp = root / "exports"
    exp.mkdir(parents=True)
    scout = root / "scoutsuite_run" / "cycle_x"
    for c in ("aws", "gcp", "azure"):
        (scout / c).mkdir(parents=True)
        (scout / c / f"{c}.html").write_text("<html></html>")
    log = root / "cycle.log"
    log.write_text("=== 2026-11-04T14:00:00Z uptime 1.0s START preflight\n"
                   f"=== cycle finished 2026-11-04T14:30:00Z. ScoutSuite reports: scoutsuite_run/cycle_x. Failed steps: {failed}\n")
    kinds = [k.format(c=c) for c in bf.CLOUDS for k, _ in bf.PER_CLOUD] + [k for k, _ in bf.AWS_FLAWS] + \
        [k for k, _ in bf.STRATUS] + [k for k, _ in bf.ALL_CLOUDS] + ["misconfiguration_detection_rate"]
    for k in kinds:
        (exp / f"{k}_20261104_140500.csv").write_text("provider,cloud,x\nAWS,GCP,1\n")
        (exp / f"{k}_20261104_130000.csv").write_text("provider,cloud,x\nOLD,OLD,0\n")    # before the cycle: never used
        if "alerts" in k:
            (exp / f"{k}_20261104_140500.json").write_text("{}")
    (exp / "cycle_results.json").write_text(json.dumps({"scan": {}, "stratus": {"summary": [], "episodes": []}}))
    monkeypatch.setattr(bf, "ROOT", root)
    monkeypatch.setattr(bf, "EXPORTS", exp)
    return bf, log, root


def test_final_reports_use_only_this_cycle_and_never_overwrite(tmp_path, monkeypatch):
    bf, log, root = _fake_cycle(tmp_path, monkeypatch)
    out = root / "final_reports"
    b = bf.build(log, out)
    assert (out / "INDEX.md").exists() and (out / "SHA256SUMS").exists()
    for c in bf.CLOUDS:
        assert (out / c / "SUMMARY.md").exists() and (out / c / "scoutsuite").is_dir()
    assert all("130000" not in rel for rel, *_ in b.index)
    assert (out / "AWS" / "all_ingested_events_AWS-FILES_20261104_140500.csv.gz").exists()
    assert "OLD" not in (out / "GCP" / "stratus_detection_summary_20261104_140500.csv").read_text()
    for p in [out, *out.rglob("*")]:
        assert (p.stat().st_mode & 0o777) == (0o700 if p.is_dir() else 0o600), p
    with pytest.raises(bf.Refused):
        bf.build(log, out)


def test_final_reports_refuse_a_cycle_with_failed_steps(tmp_path, monkeypatch):
    bf, log, root = _fake_cycle(tmp_path, monkeypatch, failed="clock-end")
    with pytest.raises(bf.Refused, match="clock-end"):
        bf.build(log, root / "final_reports")
    assert not (root / "final_reports").exists()


def test_final_reports_refuse_when_an_export_is_missing(tmp_path, monkeypatch):
    bf, log, root = _fake_cycle(tmp_path, monkeypatch)
    for p in (root / "exports").glob("threat_map_GCP_*"):
        p.unlink()
    with pytest.raises(bf.Refused, match="threat_map_GCP"):
        bf.build(log, root / "final_reports")
    assert not (root / "final_reports").exists() and not (root / "final_reports.partial").exists()


def test_summary_never_prints_empty_brackets_for_a_missing_lab_resource(tmp_path):
    from types import SimpleNamespace
    from tools import build_final_reports as bfr
    b = SimpleNamespace(start="S", end="E", out=tmp_path, index=[])
    results = {"truth": {"GCP": {"detected": 1, "verified": 1, "rate": 1.0, "planted": 2, "items": [
        ["Public bucket", "not present", ""], ["Editor SA", "detected", "ScoutSuite iam-primitive-role-in-use"]]}}}
    text = bfr.summary_md("GCP", results, b)
    assert "()" not in text
    assert "Public bucket: not present (the lab resource does not exist now" in text
    assert "Editor SA: detected (ScoutSuite iam-primitive-role-in-use)" in text

"""Threat Map: grouping, escaping, folding of large result sets, export and the UI switch."""
import csv
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from modules import anomaly_hunt as ah, db, exports, threat_map  # noqa: E402

T = dict(BG="#08152A", CARD="#0F2038", BORDER="#1B3A5C", TEXT="#F0EAD6", MUTED="#7a9cbc", GOLD="#D4AF37", GOLD_L="#F7DFA0")


@pytest.fixture(autouse=True)
def sandbox(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(exports, "EXPORT_DIR", tmp_path / "exports")
    db.init_db()


def alert(actor, tech, sev="high", cloud="AWS", source="live", when="2026-03-01 10:00 UTC", merged=1, i=[0]):
    i[0] += 1
    return {"id": i[0], "cloud": cloud, "source": source, "title": "t", "detail": "d", "mitre_technique": tech,
            "anomaly_score": -0.1, "severity": sev, "src_ip": None, "actor": actor, "triggered_by": "rule",
            "detected_at": "2026-03-01 11:00:00",
            "raw_event": {"window_start_utc": when, "windows_merged": merged, "evidence": []}}


def test_grouping_counts_severity_windows_and_totals():
    alerts = [alert("alice", "T1098", "high", when="2026-03-01 10:00 UTC", merged=3),
              alert("alice", "T1098", "critical", when="2026-03-02 09:00 UTC"),
              alert("alice", "T1580", "low"), alert("bob", "T1098", "medium", cloud="GCP", source="sim"),
              alert("", "T1078.004", "high")]
    rows = threat_map.group_alerts(alerts)
    top = rows[0]
    assert (top["actor"], top["technique"], top["alerts"], top["windows"]) == ("alice", "T1098", 2, 4)
    assert top["critical"] == 1 and top["high"] == 1 and top["worst_severity"] == "critical"
    assert top["first_window_utc"] == "2026-03-01 10:00 UTC" and top["last_window_utc"] == "2026-03-02 09:00 UTC"
    assert top["actor_total"] == 3 and top["technique_total"] == 3 and top["tactic"] == "Persistence"
    by = {(r["actor"], r["technique"]): r for r in rows}
    assert by[("bob", "T1098")]["datasets"] == "GCP" and by[("bob", "T1098")]["data_sources"] == "sim"
    assert ("(unknown)", "T1078.004") in by                       # blank actor is not silently dropped
    assert sum(r["alerts"] for r in rows) == len(alerts)          # nothing lost or double counted
    assert threat_map.group_alerts([]) == [] and threat_map.render([], T) == ""


def test_unmapped_technique_is_reported_as_other_not_hidden():
    r = threat_map.group_alerts([alert("a", "T9999")])[0]
    assert r["tactic"] == "Other" and r["technique_name"] == "T9999"


def test_render_escapes_hostile_actor_names_and_techniques():
    evil = "<img src=x onerror=alert(1)>"
    html = threat_map.render([alert(evil, "T1098"), alert("x", "<script>alert(2)</script>")], T)
    assert "<img src=x" not in html and "<script>" not in html and "onerror=alert" not in html.replace("&lt;img src=x onerror=alert(1)&gt;", "")
    assert "&lt;img" in html and "&lt;script&gt;" in html


def test_a_large_result_set_is_folded_to_a_readable_grid():
    techs = [f"T{9000 + i}" for i in range(20)]                    # 20 techniques
    alerts = [alert(f"actor{a:02d}", techs[(a + k) % 20]) for a in range(60) for k in range(3)]   # 60 actors, 180 alerts
    html = threat_map.render(alerts, T, top_actors=15)
    assert "60 actors" not in html and "45 other actors" in html and "other (8)" in html
    assert sum(1 for a in range(60) if f"actor{a:02d}" in html) == 15      # only the top 15 are listed by name
    cards = threat_map.render(alerts, T, 10)
    assert "50 other actors" in cards
    assert ">180<" in html                                         # total alerts shown
    # grid row for each shown actor + header + 'others' row, not one row per alert
    assert html.count("grid-template-columns:minmax(190px") == 1 + 15 + 1


def test_export_matches_the_numbers_on_screen_and_blocks_formula_actor_names(tmp_path):
    alerts = [alert("=HYPERLINK(\"http://x\")", "T1098"), alert("=HYPERLINK(\"http://x\")", "T1098"), alert("bob", "T1580")]
    rows = threat_map.group_alerts(alerts)
    p = exports.write_csv("threat_map", threat_map.PAIR_FIELDS, rows)
    out = list(csv.DictReader(open(p, encoding="utf-8")))
    assert list(out[0]) == threat_map.PAIR_FIELDS and len(out) == 2
    assert out[0]["alerts"] == "2" and out[0]["actor"].startswith("'=")      # spreadsheet-safe
    assert sum(int(r["alerts"]) for r in out) == len(alerts)


def _app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=60)


def _seed(n_actors, per_actor):
    evs = []
    for a in range(n_actors):
        for k in range(per_actor):
            evs.append(ah.AnomalyEvent("Root account API activity", f"detail {a}", ["T1078.004", "T1098", "T1580"][(a + k) % 3],
                                       -0.1, ["high", "critical", "medium"][k % 3],
                                       {"window_start_utc": f"2026-03-0{1 + k} 10:00 UTC", "windows_merged": 1, "evidence": []},
                                       None, f"actor-{a}", "rule"))
    db.save_anomalies("AWS-FILES", "files", evs, {"events": 1000, "windows": 100, "seconds": 1.0}, "n")
    return len(evs)


def test_ui_defaults_to_the_map_for_many_alerts_and_the_list_for_few_and_exports(tmp_path):
    n = _seed(12, 4)                                               # 48 alerts
    at = _app()
    at.run()
    assert not at.exception
    radio = [r for r in at.radio if r.label == "Show alerts as"][0]
    assert radio.value == "Threat map"
    html = " ".join(m.value for m in at.markdown)
    assert "Techniques by alerts" in html and "Actors by alerts" in html and f">{n}<" in html
    assert not any(e.label == "Inspect raw event" for e in at.expander)           # no flat list in map mode
    [b for b in at.button if b.label == "Export Threat Map (saves a file)"][0].click().run()
    assert not at.exception and any("Saved" in s.value for s in at.success)
    f = next(p for p in (tmp_path / "exports").iterdir() if p.name.startswith("threat_map_"))
    assert sum(int(r["alerts"]) for r in csv.DictReader(open(f, encoding="utf-8"))) == n
    radio.set_value("Alert list").run()
    assert not at.exception and any(e.label == "Inspect raw event" for e in at.expander)


def test_ui_few_alerts_show_the_list_first():
    db.reset_scan_and_hunt_data()
    _seed(2, 2)
    at = _app()
    at.run()
    assert [r for r in at.radio if r.label == "Show alerts as"][0].value == "Alert list"
    assert not at.exception


def test_long_role_arns_stay_distinguishable_in_the_grid():
    arns = [f"arn:aws:sts::123456789012:assumed-role/role{i}/session-name" for i in range(3)]
    html = threat_map.render([alert(a, "T1098") for a in arns], T)
    labels = {threat_map._short(a, 28) for a in arns}
    assert len(labels) == 3 and all(len(x) <= 28 for x in labels)       # still three different, short labels
    assert all(a in html for a in arns)                                 # the full name is kept in the hover text

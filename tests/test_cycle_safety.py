"""Safety of the evaluation cycle.

ScoutSuite never waits at a prompt and a cycle can run twice; a step fails when one cloud inside it fails; no stale
scan or report is re-exported or used; the real exit code is logged; the cycle stops after a failed preflight;
authentication failures are not "refused as intended"; the clock is checked against each cloud.
"""
import json
import os
import re
import sqlite3
import subprocess
import time
from datetime import timedelta
from email.utils import format_datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from modules import cloud_connectors as cc, db, exports, pipeline, timing
from tests.fixtures import seed_scans
from tools import generate_lab_activity as lab, preflight, thesis_cycle as tc

ROOT = Path(__file__).resolve().parent.parent
CYCLE = (ROOT / "tools" / "run_thesis_cycle.sh").read_text()


@pytest.fixture
def results(tmp_path, monkeypatch):
    monkeypatch.setattr(tc, "RESULTS", tmp_path / "exports" / "cycle_results.json")
    monkeypatch.delenv("GUARDIAN_CYCLE_START", raising=False)
    tc.PROBLEMS.clear()
    return tmp_path / "exports" / "cycle_results.json"


def _exported(prefix):
    return sorted(p.name for p in Path(exports.EXPORT_DIR).glob(f"{prefix}*"))


def _age_scan(cloud, when="2026-01-01 00:00:00"):
    with sqlite3.connect(db.DB_PATH) as c:
        c.execute("UPDATE scan_runs SET scanned_at = ? WHERE cloud = ?", (when, cloud))


# ---------------- a failed scan fails the step and is never re-exported

def test_a_failed_cloud_fails_the_scan_step_and_its_old_scan_is_not_re_exported(results, monkeypatch):
    seed_scans(("AWS",))                                    # an AWS scan from an earlier run is in the database

    def scan(cloud):
        if cloud == "AWS":
            raise cc.ConnectorError("AWS rejected the credentials: Signature expired")
        seed_scans((cloud,))
        return {"cloud": cloud, "findings": 1, "label": "x", "unknown": 0}

    monkeypatch.setattr(pipeline, "scan_cloud", scan)
    assert tc.main(["scan"]) == 1
    assert not _exported("scan_controls_all_AWS")           # an older scan is never re-exported under a new name
    assert _exported("scan_controls_all_GCP") and _exported("scan_controls_all_Azure")
    saved = json.loads(results.read_text())
    assert "Signature expired" in saved["scan"]["AWS"]["error"] and "headline" not in saved["scan"]["AWS"]
    assert any(p.startswith("AWS: scan failed") for p in saved["problems_scan"])


def test_a_clean_scan_step_exits_zero(results, monkeypatch):
    monkeypatch.setattr(pipeline, "scan_cloud", lambda c: seed_scans((c,)) or {"cloud": c})
    assert tc.main(["scan"]) == 0 and "problems_scan" not in json.loads(results.read_text())


def test_later_steps_refuse_a_scan_older_than_the_cycle(results, monkeypatch):
    seed_scans()
    _age_scan("AWS")
    monkeypatch.setenv("GUARDIAN_CYCLE_START", "2026-06-01 00:00:00")
    assert tc.main(["scorecard"]) == 1
    assert not _exported("maturity_scorecard_AWS") and _exported("maturity_scorecard_GCP")
    saved = json.loads(results.read_text())
    assert "older than this cycle" in saved["problems_scorecard"][0] and "2026-01-01 00:00:00" in saved["problems_scorecard"][0]
    scans, runs, inv = tc.fresh_scans()
    assert set(scans) == set(runs) == {"GCP", "Azure"} and "AWS" not in inv


def test_without_a_cycle_start_every_saved_scan_is_used(results):
    seed_scans()
    _age_scan("AWS")
    scans, _, _ = tc.fresh_scans()
    assert set(scans) == {"AWS", "GCP", "Azure"} and tc.PROBLEMS == []


def _report(folder, provider, when):
    out = Path(folder) / provider / "scoutsuite-results"
    out.mkdir(parents=True)
    body = {"provider_code": provider, "last_run": {"time": when}, "services": {}}
    (out / f"scoutsuite_results_{provider}-x.js").write_text("scoutsuite_results =\n" + json.dumps(body))


def test_a_scoutsuite_report_older_than_the_cycle_is_refused(tmp_path, results, monkeypatch):
    _report(tmp_path / "scout", "aws", "2026-11-03 19:11:36+0400")       # 15:11:36 UTC, before the cycle
    _report(tmp_path / "scout", "gcp", "2026-11-03 21:40:00+0400")       # 17:40 UTC, during it
    monkeypatch.setenv("GUARDIAN_CYCLE_START", "2026-11-03 17:12:08")
    tc.PROBLEMS.clear()
    found = tc.fresh_reports(str(tmp_path / "scout"))
    assert list(found) == ["GCP"]
    assert any("AWS: the ScoutSuite report (2026-11-03 15:11:36 UTC) is older" in p for p in tc.PROBLEMS)
    assert any(p.startswith("Azure: no ScoutSuite report") for p in tc.PROBLEMS)


def test_timestamps_are_compared_in_utc():
    assert tc._utc_text("2026-11-03 19:11:36+0400") == "2026-11-03 15:11:36"
    assert tc._utc_text("2026-11-03 15:10:58") == "2026-11-03 15:10:58"


def test_a_failed_or_partial_hunt_fails_the_hunt_step(results, monkeypatch):
    def hunt(cloud, *a, **k):
        if cloud == "AWS":
            raise cc.ConnectorError("CloudTrail lookup failed in every region")
        fetch = {"regions_failed": {"europe-west1": "denied"}} if cloud == "GCP" else {}
        return {"note": "ok", "stats": {}, "events": [], "fetch": fetch}

    monkeypatch.setattr(pipeline, "hunt_cloud", hunt)
    monkeypatch.setattr(tc, "export_hunt", lambda label: {"alerts": 0})
    assert tc.main(["hunt"]) == 1
    saved = json.loads(results.read_text())
    assert "error" in saved["hunt"]["AWS"] and saved["hunt"]["GCP"]["regions_failed"] == ["europe-west1"]
    assert "regions_failed" not in saved["hunt"]["Azure"] and len(saved["problems_hunt"]) == 2


# ---------------- ScoutSuite never waits at a prompt; each cycle uses a new folder

def _run(cmd, **kw):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "AZURE_", "GCP_"))}
    return subprocess.run(cmd, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, **kw)


@pytest.mark.parametrize("script,args", [("run_scoutsuite_azure.sh", []), ("run_scoutsuite_aws.sh", [""]),
                                         ("run_scoutsuite_gcp.sh", ["some-project"])])
def test_a_folder_that_already_holds_a_report_is_refused_before_anything_runs(tmp_path, script, args):
    _report(tmp_path / "out", "azure", "2026-11-03 19:13:40+0400")
    # Safety net: if the refusal ever broke, the script would reach this fake ScoutSuite (exit 99) and Google would find
    # no credentials, so this test can never start a real scan or install anything.
    fake = tmp_path / "fake-venv" / "bin"
    fake.mkdir(parents=True)
    for name in ("python", "scout", "pip"):
        (fake / name).write_text("#!/bin/sh\nexit 99\n")
        (fake / name).chmod(0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "AZURE_", "GCP_", "GOOGLE_"))}
    env.update(SCOUT_VENV=str(fake.parent), GOOGLE_APPLICATION_CREDENTIALS=str(tmp_path / "none.json"),
               CLOUDSDK_CONFIG=str(tmp_path / "gcloud"))
    cmd = ["bash", f"tools/{script}", *args, str(tmp_path / "out")]
    done = subprocess.run(cmd, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert done.returncode == 3 and "already holds a ScoutSuite report" in done.stderr


def test_scoutsuite_reads_no_input_and_must_write_a_new_report(tmp_path):
    for name in ("aws", "gcp", "azure"):
        text = (ROOT / "tools" / f"run_scoutsuite_{name}.sh").read_text()
        runs = [l for l in text.splitlines() if "--no-browser" in l and "SCOUT_RC" in l]
        assert runs and all("</dev/null" in l for l in runs)
        assert 'scout_require_new_report "$OUT_DIR" "$SCOUT_START"' in text
    lib = ROOT / "tools" / "_scoutsuite_common.sh"
    _report(tmp_path / "old", "gcp", "x")
    stale = _run(["bash", "-c", f'source "{lib}"; scout_require_new_report "{tmp_path / "old"}" $(( $(date +%s) + 100 ))'])
    fresh = _run(["bash", "-c", f'source "{lib}"; scout_require_new_report "{tmp_path / "old"}" $(( $(date +%s) - 100 ))'])
    assert stale.returncode == 4 and "no new results file" in stale.stderr and fresh.returncode == 0


def test_each_cycle_gets_its_own_scoutsuite_folder():
    assert 'SCOUT_DIR="${SCOUT_DIR:-./scoutsuite_run/cycle_$STAMP}"' in CYCLE
    assert "is not empty; each cycle needs a new one" in CYCLE


def test_the_package_is_never_overwritten_and_takes_a_cycle_label(tmp_path):
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "package_results.sh").write_text((ROOT / "tools" / "package_results.sh").read_text())
    (tmp_path / "v99_with_all_results.zip").write_text("earlier package")
    again = _run(["bash", str(tmp_path / "tools" / "package_results.sh"), "99"])
    assert again.returncode == 3 and "never overwritten" in again.stderr
    assert (tmp_path / "v99_with_all_results.zip").read_text() == "earlier package"
    assert _run(["bash", str(tmp_path / "tools" / "package_results.sh"), "99;rm"]).returncode == 2
    labelled = _run(["bash", str(tmp_path / "tools" / "package_results.sh"), "99_cycle2"])
    assert "Usage" not in labelled.stderr and "never overwritten" not in labelled.stderr


# ---------------- real exit codes; the cycle stops after a failed preflight

def _functions(*names):
    return "\n".join(re.search(rf"^{n}\(\) \{{.*?^\}}", CYCLE, re.S | re.M).group(0) for n in names)


def _harness(tmp_path, body):
    script = f'set -uo pipefail\nLOG="{tmp_path}/log"\nFAILED=()\n{_functions("clock_note", "step", "stop_cycle")}\n{body}\n'
    return _run(["bash", "-c", script])


def test_a_failed_step_logs_its_real_exit_code(tmp_path):
    done = _harness(tmp_path, "step demo sh -c 'exit 7'; echo \"returned $? failed=${FAILED[*]}\"")
    assert "FAIL  demo (exit 7)" in (tmp_path / "log").read_text()        # never "(exit 0)"
    assert "returned 7 failed=demo" in done.stdout


def test_a_failed_preflight_stops_the_cycle(tmp_path):
    done = _harness(tmp_path, 'step preflight false || stop_cycle "the preflight failed"\necho AFTER-PREFLIGHT')
    assert done.returncode == 1 and "AFTER-PREFLIGHT" not in done.stdout
    assert "CYCLE STOPPED: the preflight failed" in (tmp_path / "log").read_text()
    ok = _harness(tmp_path, 'step preflight true || stop_cycle "x"\necho AFTER-PREFLIGHT')
    assert ok.returncode == 0 and "AFTER-PREFLIGHT" in ok.stdout


def test_the_cycle_script_wires_the_stop_and_the_end_checks():
    assert re.search(r"^step preflight .*\|\| stop_cycle", CYCLE, re.M)
    assert "step clock-end        $PY tools/preflight.py --clock-only" in CYCLE
    assert "benchmark start" in CYCLE and "benchmark end" in CYCLE


# ---------------- authentication failures are not intended refusals

@pytest.fixture
def calls(monkeypatch):
    monkeypatch.setattr(lab, "CALLS", dict.fromkeys(lab.CALLS, 0))
    monkeypatch.setattr(lab, "EXAMPLES", {})
    return lab.CALLS


def _client_error(code):
    from botocore.exceptions import ClientError
    return ClientError({"Error": {"Code": code, "Message": code}}, "Op")


def _raises(exc):
    def fn(*a, **k):
        raise exc
    return fn


def test_an_aws_signature_failure_is_an_authentication_failure_not_a_refusal(calls):
    lab.quiet(_raises(_client_error("SignatureDoesNotMatch")), _intended=True)
    lab.quiet(_raises(_client_error("NoSuchEntity")), _intended=True)
    lab.quiet(_raises(_client_error("AccessDenied")))                     # a call meant to work, refused
    lab.quiet(lambda **k: None, Bucket="b")
    assert calls == {"ok": 1, "refused_as_intended": 1, "auth_failed": 1, "unexpected_failure": 1}
    assert lab.summary("wait") == 1


def test_only_intended_refusals_make_a_clean_burst(calls, capsys):
    lab.quiet(_raises(_client_error("NoSuchBucket")), _intended=True)
    lab.quiet(lambda: None)
    assert lab.summary("Wait 5-15 minutes for CloudTrail.") == 0
    assert "1 were refused as intended" in capsys.readouterr().out


def test_azure_authentication_errors_are_not_counted_as_refusals(calls):
    from azure.core.exceptions import ClientAuthenticationError, ResourceNotFoundError
    lab._az(_raises(ClientAuthenticationError("AADSTS700024: client assertion is not within its valid time range")),
            _intended=True)
    lab._az(_raises(ResourceNotFoundError("not found")), _intended=True)
    assert calls["auth_failed"] == 1 and calls["refused_as_intended"] == 1


def test_google_calls_are_judged_by_their_http_status(calls):
    class Session:
        def __init__(self, status):
            self.status = status

        def request(self, *a, **k):
            return SimpleNamespace(status_code=self.status)

    lab._try(Session(401), "GET", "https://storage.googleapis.com/storage/v1/b/x", _intended=True)
    lab._try(Session(404), "GET", "https://storage.googleapis.com/storage/v1/b/x", _intended=True)
    lab._try(Session(403), "GET", "https://iam.googleapis.com/v1/projects/p/serviceAccounts")
    lab._try(Session(200), "GET", "https://logging.googleapis.com/v2/projects/p/sinks")
    assert calls == {"ok": 1, "refused_as_intended": 1, "auth_failed": 1, "unexpected_failure": 1}


# ---------------- the clock is checked against each cloud

def _date(offset_seconds):
    from datetime import datetime, timezone
    return format_datetime(datetime.fromtimestamp(time.time() + offset_seconds, timezone.utc), usegmt=True)


def test_clock_skew_compares_the_local_midpoint_with_the_server_date():
    now = 1_790_000_000.0
    from datetime import datetime, timezone
    header = format_datetime(datetime.fromtimestamp(now - 1127, timezone.utc), usegmt=True)
    assert cc.clock_skew(header, now - 0.2, now + 0.2) == pytest.approx(1126.5, abs=0.01)    # 18 min 47 s ahead
    with pytest.raises(cc.ConnectorError):
        cc.clock_skew("", now, now)


def test_the_aws_clock_is_read_even_from_a_refused_request(monkeypatch):
    from botocore.exceptions import ClientError
    refused = ClientError({"Error": {"Code": "SignatureDoesNotMatch", "Message": "Signature expired"},
                           "ResponseMetadata": {"HTTPHeaders": {"date": _date(+1127)}}}, "GetCallerIdentity")

    class Session:
        def client(self, name, config=None):
            assert name == "sts" and config.retries["max_attempts"] == 1
            return SimpleNamespace(get_caller_identity=_raises(refused))

    monkeypatch.setattr(cc, "aws_session", lambda: (Session(), "us-east-1"))
    got = cc.server_clock("AWS")
    assert got["skew_seconds"] == pytest.approx(-1127, abs=2)                # this machine is 18 min 47 s behind


def test_the_gcp_clock_uses_only_the_request_time_not_a_token_refresh(monkeypatch):
    reply = SimpleNamespace(headers={"Date": _date(0)}, elapsed=timedelta(seconds=0.1))
    monkeypatch.setattr(cc, "gcp_credentials", lambda: ("p", object()))
    monkeypatch.setattr(cc, "gcp_rest_session", lambda creds: SimpleNamespace(get=lambda url, timeout: reply))
    assert abs(cc.server_clock("GCP")["skew_seconds"]) < 2


def test_preflight_fails_beyond_sixty_seconds(monkeypatch):
    from modules import creds
    monkeypatch.setattr(creds, "is_configured", lambda section: True)
    skews = {"AWS": -1127.0, "GCP": 0.4, "Azure": 61.0}
    monkeypatch.setattr(cc, "server_clock", lambda c: {"cloud": c, "skew_seconds": skews[c], "server_date": "d"})
    got = preflight.clock_checks()
    assert got["AWS"][0] is False and "1127.0 s behind" in got["AWS"][1]
    assert got["GCP"][0] is True and got["Azure"][0] is False
    assert preflight.report_clocks() is False


def test_a_cloud_that_does_not_answer_fails_the_clock_check(monkeypatch):
    from modules import creds
    monkeypatch.setattr(creds, "is_configured", lambda section: section == "aws")
    monkeypatch.setattr(cc, "server_clock", _raises(cc.ConnectorError("AWS did not answer: timeout")))
    got = preflight.clock_checks()
    assert got["AWS"] == (False, "ConnectorError: AWS did not answer: timeout")
    assert got["GCP"] == (False, "no credentials configured")


def test_the_clock_check_makes_only_read_only_calls():
    problems, _ = preflight.static_audit()
    assert problems == []
    src = (ROOT / "modules" / "cloud_connectors.py").read_text()
    body = src[src.index("def server_clock"):src.index("raise ValueError(f\"unknown cloud {cloud}\")")]
    assert "get_caller_identity" in body and "requests.get" in body and ".post(" not in body


# ---------------- item 8: a fixed CPU benchmark at the start and end of each cycle

def test_the_cpu_benchmark_does_the_same_work_every_time(results, monkeypatch):
    a, b = timing.cpu_benchmark(20_000, 3), timing.cpu_benchmark(20_000, 1)
    assert a["digest"] == b["digest"] != "MISMATCH" and a["repeats"] == 3 and a["rounds"] == 20_000
    assert a["min_seconds"] <= a["seconds"] <= a["max_seconds"] and a["spread"] >= 1
    monkeypatch.setattr(timing, "BENCHMARK_ROUNDS", 20_000)
    monkeypatch.setattr(timing, "BENCHMARK_REPEATS", 2)
    tc.do_benchmark("start")
    tc.do_benchmark("end")
    bench = json.loads(results.read_text())["benchmark"]
    assert {"start", "end", "end_vs_start"} <= set(bench) and bench["start"]["repeats"] == 2


def test_the_benchmark_is_long_enough_to_mean_something():
    """A benchmark of 400,000 rounds run once (0.04 to 0.07 s) is noise. The default runs for seconds."""
    assert timing.BENCHMARK_ROUNDS * timing.BENCHMARK_REPEATS >= 20_000_000 and timing.BENCHMARK_REPEATS >= 5


def test_a_new_start_benchmark_does_not_reuse_an_older_cycles_end(results, monkeypatch):
    monkeypatch.setattr(timing, "BENCHMARK_ROUNDS", 10_000)
    results.parent.mkdir(parents=True, exist_ok=True)
    results.write_text(json.dumps({"benchmark": {"end": {"seconds": 99.0}}}))
    tc.do_benchmark("start")
    assert set(json.loads(results.read_text())["benchmark"]) == {"start"}


def test_version_tags_are_twenty():
    assert cc.GUARDIAN_UA.startswith("GUARDIAN/") and lab.LAB_UA.startswith("guardian-lab-activity/")


# ---------------- Stratus Red Team labels (data/stratus_labels.txt, written by the author)

from datetime import datetime, timezone  # noqa: E402

from modules import ingest, stratus_labels as sl  # noqa: E402

LABELS = """GCP gcp.persistence.create-admin-service-account START 2026-11-03T18:45:04Z
GCP gcp.persistence.create-admin-service-account END 2026-11-03T18:45:07Z
GCP gcp.persistence.backdoor-service-account-policy START 2026-11-03T18:49:30Z
GCP gcp.persistence.backdoor-service-account-policy END 2026-11-03T18:49:31Z
GCP gcp.exfiltration.share-compute-snapshot NOT RUN (billing not enabled on this project)
AZURE azure.execution.vm-run-command REFUSED by policy (region policy blocked warmup before any resource existed)
AZURE azure.exfiltration.disk-export NOT RUN (region policy blocked warmup before any resource existed)
"""


def _t(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def test_only_lines_with_both_start_and_end_are_episodes():
    got = sl.parse(LABELS)
    assert [(e["cloud"], e["technique"]) for e in got["episodes"]] == [
        ("GCP", "gcp.persistence.create-admin-service-account"), ("GCP", "gcp.persistence.backdoor-service-account-policy")]
    assert got["episodes"][0]["start"] == _t("2026-11-03T18:45:04Z") and got["episodes"][0]["end"] == _t("2026-11-03T18:45:07Z")
    assert [(n["cloud"], n["status"].split(" (")[0]) for n in got["not_run"]] == [
        ("GCP", "NOT RUN"), ("Azure", "REFUSED by policy"), ("Azure", "NOT RUN")]
    assert got["problems"] == []


@pytest.mark.parametrize("text,needle", [
    ("GCP t START 2026-11-03T18:45:04Z\n", "has START but no END"),
    ("GCP t END 2026-11-03T18:45:04Z\n", "has END but no START"),
    ("GCP t START 2026-11-03T18:45:04Z\nGCP t START 2026-11-03T18:46:04Z\nGCP t END 2026-11-03T18:47:00Z\n", "more than one"),
    ("GCP t START 2026-11-03T18:45:04Z\nGCP t END 2026-11-03T18:44:00Z\n", "END is before START"),
    ("GCP t START 3 Nov 18:45\n", "without a valid UTC time"),
    ("GCP t START 2026-11-03T18:45:04Z\nGCP t END 2026-11-03T18:45:05Z\nGCP t NOT RUN (x)\n", "both times and a not-run"),
    ("MARS t START 2026-11-03T18:45:04Z\n", "not understood"),
])
def test_incomplete_or_contradictory_labels_are_problems_and_never_scored(text, needle):
    got = sl.parse(text)
    assert got["episodes"] == [] and any(needle in p for p in got["problems"])


def _ev(when, actor="user:admin", name="CreateServiceAccount"):
    return {"epoch": int(_t(when).timestamp()), "actor": actor, "event_name": name}


def _alert(actor, window_start, title="IAM policy changed"):
    return {"actor": actor, "title": title, "triggered_by": "rule + isolation forest", "severity": "high",
            "raw_event": {"window_starts_epoch": [int(_t(window_start).timestamp())],
                          "rule_hits": [{"rule": title, "technique": "T1098", "severity": "high", "count": 2,
                                         "outcome": "succeeded"}]}}


def test_an_episode_is_detected_by_an_alert_on_its_own_identity_and_window():
    ep = sl.parse(LABELS)["episodes"][:1]
    events = [_ev("2026-11-03T18:45:05Z"), _ev("2026-11-03T18:44:59Z", name="before"), _ev("2026-11-03T18:45:08Z", name="after")]
    rows = sl.evaluate(ep, events, [_alert("user:admin", "2026-11-03T18:45:00Z")], _t("2026-11-03T19:10:00Z"))
    r = rows[0]
    assert r["detected"] == 1 and r["result"] == "detected" and r["events_in_interval"] == 1
    assert r["event_names"] == "CreateServiceAccount"             # only events inside START..END count
    assert r["mttd_seconds"] == 296                               # 18:45:04 to the window's end at 18:50:00
    assert r["hunt_ran_after_seconds"] == 1496 and "IAM policy changed [T1098, high] x2 (succeeded)" in r["alert_rule_hits"]
    assert r["source"].startswith("data/stratus_labels.txt")


def test_an_alert_on_another_identity_in_the_same_window_does_not_count():
    ep = sl.parse(LABELS)["episodes"][:1]
    rows = sl.evaluate(ep, [_ev("2026-11-03T18:45:05Z")], [_alert("serviceAccount:guardian-reader", "2026-11-03T18:45:00Z")])
    assert rows[0]["detected"] == 0 and rows[0]["result"] == "missed: no alert covered the episode's windows"
    assert rows[0]["mttd_seconds"] is None


def test_an_episode_with_no_audit_events_is_a_miss_with_its_reason():
    rows = sl.evaluate(sl.parse(LABELS)["episodes"][1:], [_ev("2026-11-03T18:45:05Z")], [])
    assert rows[0]["detected"] == 0 and "no audit event found inside the labelled interval" in rows[0]["result"]


def test_a_cloud_with_nothing_run_gets_no_rate_and_not_run_is_never_a_miss():
    parsed = sl.parse(LABELS)
    rows = sl.evaluate(parsed["episodes"], [_ev("2026-11-03T18:45:05Z")], [_alert("user:admin", "2026-11-03T18:45:00Z")])
    gcp, azure = sl.summary("GCP", rows, parsed["not_run"]), sl.summary("Azure", rows, parsed["not_run"])
    assert (gcp["episodes"], gcp["detected"], gcp["missed"], gcp["detection_rate"], gcp["not_run"]) == (2, 1, 1, 0.5, 1)
    assert "rests on only 2 labelled episode(s)" in gcp["note"]
    assert azure["episodes"] == 0 and azure["detection_rate"] is None and azure["mttd_median_seconds"] is None
    assert azure["not_run"] == 2 and "no labelled attack ran" in azure["note"]


def test_the_stratus_step_scores_this_cycles_hunt_and_copies_its_source(tmp_path, results, monkeypatch):
    labels = tmp_path / "stratus_labels.txt"
    labels.write_text(LABELS)
    ingest.spool_events("GCP", [{"time": _t("2026-11-03T18:45:05Z"), "actor": "user:admin", "ip": "", "region": "", "name": "SetIamPolicy",
                                 "service": "iam", "error": None, "root": False, "agent": "", "raw": {}}])
    db.save_anomalies("GCP", "live", [], {"events": 1, "windows": 1, "seconds": 0.0}, "hunt")
    monkeypatch.setenv("GUARDIAN_CYCLE_START", "2000-01-01 00:00:00")
    assert tc.main(["stratus", str(labels)]) == 0
    saved = json.loads(results.read_text())["stratus"]
    assert [s["cloud"] for s in saved["summary"]] == ["Azure", "GCP"]
    assert (Path(exports.EXPORT_DIR) / "stratus_labels_source.txt").read_text() == LABELS
    assert _exported("stratus_detection_episodes") and _exported("stratus_not_run") and len(saved["labels_sha256"]) == 64
    monkeypatch.setenv("GUARDIAN_CYCLE_START", "2999-01-01 00:00:00")      # the hunt is older than the cycle
    assert tc.main(["stratus", str(labels)]) == 1
    assert "no hunt in this cycle" in json.loads(results.read_text())["problems_stratus"][0]


# ---------------- labelled episodes and the hunt's look-back

def test_a_labelled_episode_outside_the_hunts_look_back_is_not_scored_as_a_miss():
    ep = sl.parse(LABELS)["episodes"]
    ran = _t("2026-11-07T09:00:00Z")                               # more than 72 hours after the detonations
    rows = sl.evaluate(ep, [_ev("2026-11-05T12:00:00Z")], [], ran, 72)
    assert all(r["detected"] is None and r["result"].startswith("not scored: it started before the hunt's 72-hour")
               for r in rows)
    summ = sl.summary("GCP", rows, [])
    assert summ["episodes"] == 0 and summ["missed"] == 0 and summ["detection_rate"] is None
    assert summ["outside_look_back"] == 2 and "outside what this cycle's hunt read" in summ["note"]


def test_an_episode_before_a_capped_fetch_is_not_scored():
    ep = sl.parse(LABELS)["episodes"][:1]
    rows = sl.evaluate(ep, [_ev("2026-11-03T19:00:00Z")], [], _t("2026-11-03T20:00:00Z"), 72, capped=True)
    assert rows[0]["detected"] is None and "event limit" in rows[0]["result"]


def test_episodes_inside_the_look_back_are_still_scored():
    ep = sl.parse(LABELS)["episodes"][:1]
    rows = sl.evaluate(ep, [_ev("2026-11-03T18:45:05Z")], [_alert("user:admin", "2026-11-03T18:45:00Z")],
                       _t("2026-11-04T09:00:00Z"), 72)
    assert rows[0]["detected"] == 1


def test_a_failed_feed_fails_the_feeds_step(results, monkeypatch):
    monkeypatch.setattr(tc, "refresh_all", lambda: ([], {"NVD": (False, "HTTP 503", 0), "CISA KEV": (True, "ok", 3)}))
    monkeypatch.setattr(db, "save_advisories", lambda items, status: None)
    assert tc.main(["feeds"]) == 1
    assert json.loads(results.read_text())["problems_feeds"] == ["feed NVD failed: HTTP 503"]


def test_a_step_that_passes_again_forgets_its_older_problems(results, monkeypatch):
    results.parent.mkdir(parents=True, exist_ok=True)
    results.write_text(json.dumps({"problems_scan": ["AWS: scan failed: old"]}))
    monkeypatch.setattr(pipeline, "scan_cloud", lambda c: seed_scans((c,)) or {"cloud": c})
    assert tc.main(["scan"]) == 0
    assert "problems_scan" not in json.loads(results.read_text())


def test_each_cycle_starts_a_new_results_file_and_logs_the_clocks_own_view():
    assert 'mv exports/cycle_results.json "exports/cycle_results_before_$STAMP.json"' in CYCLE
    assert CYCLE.index("cycle_results_before_") < CYCLE.index("step preflight")
    assert "time_sync_note start" in CYCLE and "time_sync_note end" in CYCLE and "chronyc -n tracking" in CYCLE

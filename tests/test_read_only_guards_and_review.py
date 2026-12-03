"""GCP scope, read-only guards and security review items."""
import gzip
import io
import json
import os
import stat
import tarfile
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from modules import anomaly_hunt as ah
from modules import auth, cloud_connectors as cc, db, exports, flaws_labels, ground_truth, ingest, log_sources, probes
from modules import redact, scoring, threat_intel as ti, threat_intel_securebert as sbert, tool_compare
from tools import preflight

T0 = datetime(2026, 10, 1, 8, 0, tzinfo=timezone.utc)


def ev(name, actor="alice", minute=0, second=0, error=None, ip="203.0.113.1", raw=None, agent="", root=False):
    return {"time": T0 + timedelta(minutes=minute, seconds=second), "actor": actor, "ip": ip, "region": "us-east-1",
            "name": name, "service": "x", "error": error, "root": root, "agent": agent, "raw": raw or {"eventName": name}}


# ---------------- 0. GCP login by impersonation

def test_gcp_credentials_state_the_cloud_platform_scope(monkeypatch):
    import google.auth
    seen = {}

    def fake_default(scopes=None):
        seen["scopes"] = scopes
        return object(), "p"

    monkeypatch.setattr(google.auth, "default", fake_default)
    monkeypatch.setenv("GCP_PROJECT_ID", "my-project-1")
    assert cc.gcp_credentials()[0] == "my-project-1"
    assert seen["scopes"] == ["https://www.googleapis.com/auth/cloud-platform"]


def test_every_google_auth_default_call_in_the_project_has_a_scope():
    for path in ("modules/cloud_connectors.py", "tools/generate_lab_activity.py"):
        text = open(path, encoding="utf-8").read()
        assert "google.auth.default()" not in text and "google.auth.default(scopes=" in text


def test_scoutsuite_scripts_never_change_a_cloud_or_touch_a_token():
    for name in ("run_scoutsuite_gcp.sh", "run_scoutsuite_azure.sh", "run_scoutsuite_aws.sh"):
        lines = [x for x in open(f"tools/{name}", encoding="utf-8") if not x.lstrip().startswith("#")]
        code = "".join(lines)
        assert "services enable" not in code and "print-access-token" not in code and "gcloud" not in code
        assert "AZURE_CLIENT_SECRET\"" not in code.replace("[[", "") or "--client-secret" not in code


def test_scoutsuite_launcher_scopes_google_default(monkeypatch):
    import google.auth
    from tools import _scoutsuite_launch as launch
    seen = {}
    monkeypatch.setattr(google.auth, "default", lambda scopes=None, **k: seen.setdefault("s", scopes))
    launch._scope_google_default()
    google.auth.default()
    assert seen["s"] == launch.SCOPES


def test_lab_script_makes_read_calls_only_and_is_tagged_18():
    text = open("tools/generate_lab_activity.py", encoding="utf-8").read()
    assert 'LAB_UA = "guardian-lab-activity/22"' in text and 'choices=["aws", "gcp", "azure"]' in text
    assert "begin_" not in text and "create_or_update" not in text and "user_agent=LAB_UA" in text


# ---------------- preflight

def test_static_audit_finds_nothing_in_the_project_and_catches_a_write(tmp_path):
    problems, _ = preflight.static_audit()
    assert problems == []
    assert preflight.cycle_references_seed() is None
    (tmp_path / "modules").mkdir()
    (tmp_path / "modules" / "bad.py").write_text('client.delete_bucket(Bucket="x")\nrequests.put("https://x.test/y")\n')
    bad, _ = preflight.static_audit(tmp_path)
    assert len(bad) == 2


def test_static_audit_catches_a_cli_call(tmp_path):
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "x.sh").write_text('gcloud services enable compute.googleapis.com\n')
    assert preflight.static_audit(tmp_path)[0]


# ---------------- security review

def test_no_password_hashes_or_database_are_tracked_by_git():
    import shutil
    import subprocess
    ignore = open(".gitignore", encoding="utf-8").read()
    for name in (".streamlit/users.json", "modules/guardian.db", "exports/", "scoutsuite_*/", "archive/"):
        assert name in ignore
    git = shutil.which("git")
    if git is None or not os.path.isdir(".git"):
        pytest.skip("not a git checkout")
    tracked = subprocess.run([git, "ls-files"], capture_output=True, text=True, check=True).stdout.splitlines()  # nosec B603
    bad = [f for f in tracked if f.endswith(("users.json", "lockout.json", "secrets.toml", ".db", ".bak"))
           or f.startswith(("exports/", "logs/", "data/", "archive/", "scoutsuite_"))]
    assert bad == []


def test_auth_bypass_needs_pytest_to_be_running(monkeypatch):
    import sys
    monkeypatch.setenv("GUARDIAN_AUTH_DISABLED", "1")
    assert auth.current_role() == "owner"
    monkeypatch.delitem(sys.modules, "pytest")
    assert auth.current_role() is None


def test_lockout_survives_a_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "USERS_PATH", tmp_path / "users.json")
    auth.save_users({r: auth.hash_password(f"{r}-password-1") for r in auth.ROLES})
    for _ in range(auth.MAX_FAILURES):
        auth.authenticate("manager", "wrong")
    assert auth.locked_for("manager") > 0
    import importlib
    saved = auth.LOCKOUT_PATH
    fresh = importlib.reload(auth)                         # a new process starts with nothing in memory
    monkeypatch.setattr(fresh, "LOCKOUT_PATH", saved)
    monkeypatch.setattr(fresh, "USERS_PATH", tmp_path / "users.json")
    assert fresh.locked_for("manager") > 0
    assert fresh.authenticate("manager", "manager-password-1") is False
    assert stat.S_IMODE(os.stat(saved).st_mode) == 0o600


@pytest.mark.parametrize("call", [
    lambda: db.reset_scan_and_hunt_data(), lambda: db.reset_feedback(), lambda: db.save_cvss("x", 1.0, "3"),
    lambda: db.set_feedback("a", "t", "agree"), lambda: db.save_anomalies("AWS", "live", [], {}, ""),
    lambda: db.save_scan("AWS", [], "live", "x", {}), lambda: exports.write_csv("x", ["a"], []),
    lambda: exports.write_json("x", {}), lambda: auth.change_password("owner", "long-enough-pw"),
    lambda: cc.fetch_aws_facts(), lambda: log_sources.fetch_azure_events(), lambda: ingest.load_cloudtrail_folder("."),
])
def test_a_junior_is_refused_inside_the_function_not_only_in_the_interface(monkeypatch, call):
    monkeypatch.delenv("GUARDIAN_AUTH_DISABLED", raising=False)
    monkeypatch.setattr(auth, "current_role", lambda: "junior")
    with pytest.raises(auth.PermissionDenied):
        call()


def test_a_manager_cannot_reach_owner_actions(monkeypatch):
    from modules import creds
    monkeypatch.setattr(auth, "current_role", lambda: "manager")
    for call in (lambda: creds.set_session("aws", {"access_key_id": "x"}), lambda: creds.wipe_file(), lambda: creds.disconnect("aws"),
                 lambda: db.reset_scan_and_hunt_data()):
        with pytest.raises(auth.PermissionDenied):
            call()


def test_database_and_exports_are_private(tmp_path):
    db.init_db()
    assert stat.S_IMODE(os.stat(db.DB_PATH).st_mode) == 0o600
    path = exports.write_csv("x", ["a"], [{"a": 1}])
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(exports.write_json("y", {"a": 1})).st_mode) == 0o600
    with ingest.Spool("x") as sp:
        sp.write(ev("ListUsers", raw="{}"))
    assert stat.S_IMODE(os.stat(ingest.spool_path("x")).st_mode) == 0o600


KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


def test_scrub_removes_key_ids_keeps_them_comparable_and_leaves_other_text():
    a, b = redact.scrub(f"used {KEY}"), redact.scrub(f"also {KEY}!")
    assert KEY not in a and a.split()[-1] == b.split()[-1].rstrip("!")
    assert redact.scrub("plain text, no secrets") == "plain text, no secrets"


@pytest.mark.parametrize("text", [
    '{"client_secret": "abc123"}', 'private_key = "abc"', "Bearer " + "a" * 40, "ya29." + "a" * 40,
    "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
])
def test_scrub_removes_every_secret_shape(text):
    assert redact.findings_in(text) and not redact.findings_in(redact.scrub(text))


def test_exports_and_spool_hold_no_key_ids():
    raw = json.dumps({"userIdentity": {"accessKeyId": KEY, "type": "IAMUser"}})
    with ingest.Spool("K") as sp:
        sp.write(ev("ListUsers", raw=raw))
    assert KEY not in gzip.open(ingest.spool_path("K"), "rt").read()
    assert KEY not in exports.cell(KEY) and KEY not in exports.write_json("k", {"a": KEY}).read_text()
    path = exports.write_csv("k", ["a"], [{"a": f"key {KEY}"}])
    assert KEY not in path.read_text()


def test_alert_detail_and_samples_are_scrubbed_in_the_database():
    raw = {"userIdentity": {"accessKeyId": KEY}, "eventName": "CreateAccessKey"}
    alerts, _, stats = ah.run_hunt_on_events([ev("CreateAccessKey", raw=raw)])
    db.save_anomalies("AWS", "live", alerts, stats, "n")
    assert KEY not in json.dumps(db.load_anomalies(), default=str)


def _tar(path, members):
    with tarfile.open(path, "w") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


GOOD = json.dumps({"Records": [{"eventTime": "2026-01-01T00:00:00Z", "eventName": "ListUsers", "eventID": "1",
                                "userIdentity": {"type": "IAMUser", "userName": "a"}}]}).encode()


def test_archive_traversal_names_write_nothing_outside(tmp_path):
    root = tmp_path / "in"
    root.mkdir()
    _tar(root / "a.tar", [("../../evil.json", GOOD)])
    events, _ = ingest.load_cloudtrail_folder(str(root), 10, "T")
    assert len(events) == 1 and not (tmp_path / "evil.json").exists()


def test_symlinks_are_skipped_on_disk_and_in_archives(tmp_path):
    root = tmp_path / "in"
    root.mkdir()
    (tmp_path / "secret.json").write_bytes(GOOD)
    (root / "link.json").symlink_to(tmp_path / "secret.json")
    with tarfile.open(root / "a.tar", "w") as tar:
        info = tarfile.TarInfo("sym.json")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tar.addfile(info)
    with pytest.raises(ingest.IngestError):
        ingest.load_cloudtrail_folder(str(root), 10, "T")


def test_archive_over_the_member_limit_stops(tmp_path, monkeypatch):
    root = tmp_path / "in"
    root.mkdir()
    _tar(root / "a.tar", [(f"f{i}.json", GOOD) for i in range(5)])
    monkeypatch.setattr(ingest, "MAX_ARCHIVE_MEMBERS", 2)
    _, s = ingest.load_cloudtrail_folder(str(root), 10, "T")
    assert s["files_failed"] == 1 and s["files_read"] == 2


def test_gzip_bomb_is_refused(tmp_path, monkeypatch):
    root = tmp_path / "in"
    root.mkdir()
    (root / "b.json.gz").write_bytes(gzip.compress(b" " * 5000))
    (root / "ok.json").write_bytes(GOOD)
    monkeypatch.setattr(ingest, "MAX_FILE_BYTES", 1000)
    _, s = ingest.load_cloudtrail_folder(str(root), 10, "T")
    assert s["files_failed"] == 1 and s["kept"] == 1


def test_web_ingest_is_limited_to_the_data_folder(tmp_path, monkeypatch):
    allowed = tmp_path / "data"
    (allowed / "x").mkdir(parents=True)
    monkeypatch.setenv("GUARDIAN_INGEST_ROOT", str(allowed))
    ingest.check_allowed(str(allowed / "x"))
    for bad in (tmp_path, allowed / ".." / "..", "/etc"):
        with pytest.raises(ingest.IngestError):
            ingest.check_allowed(str(bad))
    (allowed / "link").symlink_to("/etc")
    with pytest.raises(ingest.IngestError):
        ingest.check_allowed(str(allowed / "link"))


def test_streamlit_is_bound_to_localhost_and_sends_no_telemetry():
    config = open(".streamlit/config.toml", encoding="utf-8").read()
    assert 'address = "127.0.0.1"' in config and "gatherUsageStats = false" in config
    assert "--server.address 127.0.0.1" in open("run.sh", encoding="utf-8").read()


def test_tls_verification_is_never_disabled_and_no_shell_true():
    import glob
    for path in glob.glob("modules/*.py") + glob.glob("tools/*.py") + ["app.py"]:
        text = open(path, encoding="utf-8").read()
        if path.endswith("test_read_only_guards_and_review.py"):
            continue
        assert "verify=False" not in text.replace(" ", ""), path
        assert "shell=True" not in text.replace(" ", ""), path


def test_securebert_revision_is_pinned():
    assert sbert.is_pinned() and len(sbert.MODEL_REVISION) == 40


def test_requirements_are_pinned():
    for name in ("requirements.txt", "requirements-gcp.txt", "requirements-azure.txt", "requirements-dev.txt"):
        for line in open(name, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#"):
                assert "==" in line, f"{name}: {line}"


# ---------------- 1 and 2. Probe check

def _res(sid, ts, matched=""):
    s = ti.ScoredAdvisory(sid, "t", "x", "-", ts, [], text_score=ts, similarity=ts)
    s.extra["matched_finding"] = matched
    return s


def test_auc_is_one_half_when_scores_do_not_separate_and_one_when_they_do():
    assert probes.auc([1, 1], [1, 1]) == 0.5
    assert probes.auc([3, 2], [1, 0]) == 1.0
    assert probes.auc([0], [1]) == 0.0
    assert probes.auc([], [1]) is None


def test_bootstrap_is_repeatable_and_brackets_the_point():
    rel, dec = [0.9, 0.8, 0.4, 0.7], [0.3, 0.5, 0.2]
    a = probes.bootstrap_auc(rel, dec, rounds=300)
    assert a == probes.bootstrap_auc(rel, dec, rounds=300)
    assert a[0] <= probes.auc(rel, dec) <= a[1]


def test_probe_summary_reports_own_control_accuracy_with_chance_and_no_precision():
    findings = [{"cloud": "AWS", "control_id": c, "description": f"{c} text", "status": "fail", "severity": "high"}
                for c in ("AWS-S3-01", "AWS-NET-01", "AWS-IAM-07", "AWS-IAM-06")]
    built = probes.build_probes(findings)
    st = probes.statement_controls(findings)
    scored = [_res(f"real{i}", 0.5) for i in range(5)]
    for p in built:
        if p["kind"] != "relevant":                     # clean decoys and vocabulary decoys
            scored.append(_res(p["advisory_id"], 0.1))
        else:
            own = next(k for k, v in st.items() if v == p["control_id"])
            wrong = next(k for k, v in st.items() if v == "AWS-IAM-07")
            scored.append(_res(p["advisory_id"], 0.9, wrong if p["control_id"] == "AWS-NET-01" else own))
    out = probes.evaluate(scored, built, "e", st)
    lex = next(s for s in out["summary"] if s["probe_set"] == "lexical")
    assert lex["own_control_accuracy"] == 0.75 and lex["chance_level"] == 0.25
    assert lex["auc_relevant_vs_decoy"] == 1.0 and lex["median_decoy_text_rank"] == 6
    assert lex["auc_ci_low"] <= lex["auc_relevant_vs_decoy"] <= lex["auc_ci_high"]
    assert not any("precision" in k.lower() for k in lex) and not any("precision" in k.lower() for k in probes.SUMMARY_FIELDS)


def test_engine_with_no_single_match_reports_blank_not_zero():
    findings = [{"cloud": "AWS", "control_id": "AWS-S3-01", "description": "d", "status": "fail", "severity": "high"}]
    built = probes.build_probes(findings)
    out = probes.evaluate([_res("r", 0.5)] + [_res(p["advisory_id"], 0.4) for p in built], built, "tfidf",
                          probes.statement_controls(findings))
    assert out["summary"][0]["own_control_accuracy"] is None and out["summary"][0]["chance_level"] is None


def test_auc_gain_needs_an_interval_wholly_above_zero():
    def rows(rel, dec):
        return ([{"probe": f"r{i}", "probe_set": "lexical", "kind": "relevant", "text_score": v} for i, v in enumerate(rel)]
                + [{"probe": f"d{i}", "probe_set": "decoy", "kind": "decoy", "text_score": v} for i, v in enumerate(dec)])
    same = rows([.9, .1, .8, .2, .7], [.5, .4, .6, .3])
    assert probes.auc_gain(same, same, "lexical", rounds=200)["clear_gain"] is False
    better = rows([.9, .9, .9, .9, .9], [.1, .1, .1, .1])
    worse = rows([.1, .1, .1, .1, .1], [.9, .9, .9, .9])
    assert probes.auc_gain(better, worse, "lexical", rounds=200)["clear_gain"] is True


def test_csls_marks_down_a_hub_that_is_close_to_everything():
    rng = np.random.default_rng(1)
    parts = [rng.normal(size=16) for _ in range(5)]
    hub = np.mean(parts, axis=0) * 3
    specific = parts[2] + 0.05 * rng.normal(size=16)
    fill = [rng.normal(size=16) for _ in range(8)]
    out = sbert.best_matches_csls([hub, specific] + fill, parts, k=3)
    assert out[1][2] == 2 and out[1][0] > out[0][0]


def test_csls_handles_one_statement_and_small_sides():
    vecs = [np.array([1.0, 0, 0]), np.array([0, 1.0, 0])]
    assert len(sbert.best_matches_csls(vecs, [np.array([1.0, 1.0, 0])])) == 2


def test_csls_matches_a_hand_computed_example():
    """Worked by hand. Advisories a1=(1,0) a2=(-1,0) a3=(0,1) a4=(0,-1) and statements p1=(1,0) p2=(-1,0) are already
    unit length with mean zero, so centring and normalising change nothing. Cosines: a1 [1,-1], a2 [-1,1], a3 [0,0],
    a4 [0,0]. With k=1: r(a) = row max = 1, 1, 0, 0; r(p) = column max = 1, 1. CSLS = 2cos - r(a) - r(p):
    a1 [0,-4], a2 [-4,0], a3 [-1,-1], a4 [-1,-1]. Best: a1 -> p1 (0), a2 -> p2 (0), a3 -> p1 (-1, first of a tie)."""
    adv = [np.array(v, float) for v in ((1, 0), (-1, 0), (0, 1), (0, -1))]
    parts = [np.array(v, float) for v in ((1, 0), (-1, 0))]
    out = sbert.best_matches_csls(adv, parts, k=1)
    assert [(round(s, 6), j) for s, _, j in out] == [(0.0, 0), (0.0, 1), (-1.0, 0), (-1.0, 0)]
    assert out[0][1] == pytest.approx(1.0)                    # the uncentred cosine of the chosen pair is kept


def test_csls_agrees_with_a_slow_reference_written_from_the_definition():
    rng = np.random.default_rng(7)
    adv, parts = [rng.normal(size=6) for _ in range(9)], [rng.normal(size=6) for _ in range(4)]
    k = 3
    am, pm = np.mean(adv, axis=0), np.mean(parts, axis=0)
    A = [(a - am) / np.linalg.norm(a - am) for a in adv]
    P = [(p - pm) / np.linalg.norm(p - pm) for p in parts]
    cos = [[float(a @ p) for p in P] for a in A]
    r_a = [sum(sorted(row)[-k:]) / k for row in cos]
    r_p = [sum(sorted(cos[i][j] for i in range(len(A)))[-k:]) / k for j in range(len(P))]
    want = []
    for i in range(len(A)):
        scores = [2 * cos[i][j] - r_a[i] - r_p[j] for j in range(len(P))]
        j = max(range(len(P)), key=lambda x: (scores[x], -x))
        want.append((scores[j], j))
    got = sbert.best_matches_csls(adv, parts, k=k)
    assert [(round(s, 9), j) for s, _, j in got] == [(round(s, 9), j) for s, j in want]


def test_ablation_variants_switch_one_part_each():
    rng = np.random.default_rng(3)
    adv, parts = [rng.normal(size=5) for _ in range(6)], [rng.normal(size=5) for _ in range(3)]
    plain = sbert.best_matches(adv, parts)
    shared_no_csls = sbert.best_matches_variant(adv, parts, own_centre=False, csls=False)
    assert [(round(a, 9), c) for a, _, c in plain] == [(round(a, 9), c) for a, _, c in shared_no_csls]
    assert sbert.engine_tag("sepcentre").startswith("securebert-sepcentre@")


def test_csls_engine_tag_is_distinct_and_default_ranking_is_unchanged():
    assert sbert.engine_tag("csls").startswith("securebert-csls@") and sbert.engine_tag().startswith("securebert@")
    import inspect
    assert inspect.signature(sbert.score_advisories).parameters["variant"].default == "centred"


# ---------------- 3. Too little text

@pytest.fixture()
def real_gate(monkeypatch):
    monkeypatch.setattr(ti, "MIN_TEXT_WORDS", 8)


def adv(aid, title, text, source="AlienVault OTX"):
    return {"advisory_id": aid, "title": title, "text": text, "source": source, "mitre_technique": "-"}


LONG = "A campaign reads public cloud storage buckets and copies backups out of the account every single night."


def test_title_only_pulses_are_marked_and_get_no_text_score(real_gate):
    items = [adv("A", "Midwest Malware", "Midwest Malware   "), adv("B", "Storage theft", f"Storage theft {LONG}")]
    scored = {s.advisory_id: s for s in ti.score_advisories("public storage bucket backups", items)}
    assert scored["A"].text_score is None and scored["A"].extra["text_status"] == "too little text"
    assert scored["B"].text_score > 0 and ti.text_status(scored["B"]) == "scored"


def test_too_little_text_cannot_be_high_priority_and_is_left_out_of_the_length_check(real_gate):
    items = [adv("A", "Amazon S3 bucket theft", "Amazon S3 bucket theft")] + \
            [adv(f"B{i}", f"title {i}", LONG + " extra" * i) for i in range(6)]
    stack = {"clouds": {"AWS"}, "services": {"AWS": {"S3"}}}
    scored = ti.prioritise(ti.score_advisories("public storage bucket", items), items, stack)
    thin = next(s for s in scored if s.advisory_id == "A")
    assert thin.applicability >= 0.6 and thin.relevance < ti.HIGH_PRIORITY and not ti.is_high(thin)
    assert ti.length_bias(scored, items)["AlienVault OTX"] is not None
    only_thin = [s for s in scored if s.advisory_id == "A"]
    assert ti.length_bias(only_thin, items)["all"] is None


def test_export_shows_the_status_and_a_blank_text_score(real_gate):
    items = [adv("A", "Midwest Malware", "Midwest Malware"), adv("B", "Storage", LONG)]
    scored = ti.prioritise(ti.score_advisories("public storage", items), items, {"clouds": set(), "services": {}})
    rows = {r["advisory_id"]: r for r in exports.advisory_rows(scored, items, {}, "tfidf")}
    assert rows["A"]["text_status"] == "too little text" and rows["A"]["text_score"] is None
    assert exports.cell(rows["A"]["text_score"]) == ""


def test_matched_engine_and_securebert_keep_thin_items_out(real_gate, monkeypatch):
    items = [adv("A", "Midwest Malware", "Midwest Malware"), adv("B", "Storage", LONG), adv("C", "Keys", LONG + " keys")]
    assert next(s for s in ti.score_advisories_matched(["AWS: storage"], items) if s.advisory_id == "A").text_score is None
    monkeypatch.setattr(sbert, "_embed_many", lambda texts: [np.arange(1.0, 5.0) + len(t) for t in texts])
    out = {s.advisory_id: s for s in sbert.score_advisories("storage keys", items, parts=["AWS: storage"])}
    assert out["A"].text_score is None and out["B"].text_score is not None


# ---------------- 4 and 5. Evidence rules, every rule hit and write call

def quiet_history(actor, windows=6, calls=3):
    return [ev("ListUsers", actor, minute=5 * i, second=j) for i in range(windows) for j in range(calls)]


def test_volume_burst_alerts_without_any_model():
    events = quiet_history("alice") + [ev("ListUsers", "alice", minute=60, second=s % 60) for s in range(120)]
    alerts, _, _ = ah.run_hunt_on_events(events, min_windows=999)
    assert [a.triggered_by for a in alerts] == ["evidence rule"] and alerts[0].title == "Evidence rule: volume burst"


def test_volume_burst_needs_both_the_count_and_the_ratio():
    assert not ah.run_hunt_on_events(quiet_history("a") + [ev("ListUsers", "a", 60, s % 60) for s in range(25)], min_windows=999)[0]
    busy = quiet_history("a", calls=20) + [ev("ListUsers", "a", 60, s % 60) for s in range(101)]
    assert not ah.run_hunt_on_events(busy, min_windows=999)[0]


def test_failed_call_burst_alerts_without_any_model():
    events = quiet_history("bob") + [ev("GetUser", "bob", 60, s, error="AccessDenied") for s in range(12)]
    alerts, _, _ = ah.run_hunt_on_events(events, min_windows=999)
    assert alerts[0].title == "Evidence rule: failed-call burst" and alerts[0].mitre_technique == "T1526"


def test_new_identity_starting_with_a_burst_alerts():
    alerts, _, _ = ah.run_hunt_on_events([ev("ListUsers", "newbie", 0, s % 60) for s in range(35)], min_windows=999)
    assert alerts[0].title == "Evidence rule: new identity starts with a burst"
    assert "first activity" in alerts[0].raw_event["rule_hits"][0]["rule"] or alerts[0].raw_event["rule_hits"]


def test_small_activity_raises_no_evidence_rule():
    assert ah.run_hunt_on_events([ev("ListUsers", "x", 0, s) for s in range(5)], min_windows=999)[0] == []


def test_alert_lists_every_rule_hit_and_every_write_with_its_target():
    raw1 = {"eventName": "AttachUserPolicy", "requestParameters": {"userName": "eve", "policyArn": "arn:aws:iam::aws:policy/X",
                                                                   "password": "never-shown"}}
    raw2 = {"eventName": "CreateAccessKey", "requestParameters": {"userName": "eve"}}
    raw3 = json.dumps({"eventName": "StopLogging", "requestParameters": {"name": "main-trail"}})
    events = [ev("AttachUserPolicy", "mallory", raw=raw1), ev("CreateAccessKey", "mallory", second=5, raw=raw2),
              ev("StopLogging", "mallory", second=9, raw=raw3), ev("ListUsers", "mallory", second=10)]
    alerts, _, _ = ah.run_hunt_on_events(events, min_windows=999)
    raw = alerts[0].raw_event
    assert alerts[0].severity == "critical"
    assert {h["rule"] for h in raw["rule_hits"]} == {"CloudTrail logging stopped", "New access key created",
                                                     "IAM policy attached to a user"}
    assert len(raw["write_calls"]) == 3
    targets = " ".join(c["target"] for c in raw["write_calls"])
    assert "userName=eve" in targets and "name=main-trail" in targets and "never-shown" not in targets
    row = exports.alert_rows([{"id": 1, "cloud": "AWS", "source": "live", "detected_at": "", "severity": "critical", "title": "t",
                               "mitre_technique": "T", "anomaly_score": 0, "triggered_by": "rule", "actor": "m", "src_ip": "",
                               "detail": "d", "raw_event": raw}], {})[0]
    assert "CloudTrail logging stopped" in row["rule_hits"] and "StopLogging on name=main-trail" in row["write_calls"]


def test_merged_incident_keeps_the_hits_writes_and_evidence_of_every_window():
    events = [ev("CreateAccessKey", "m", minute=0, raw={"requestParameters": {"userName": "a"}}),
              ev("CreateAccessKey", "m", minute=6, raw={"requestParameters": {"userName": "b"}})]
    alerts, _, _ = ah.run_hunt_on_events(events, min_windows=999)
    assert len(alerts) == 1 and alerts[0].raw_event["windows_merged"] == 2
    assert alerts[0].raw_event["rule_hits"][0]["count"] == 2 and len(alerts[0].raw_event["write_calls"]) == 2


@pytest.mark.parametrize("raw,want", [
    ({"protoPayload": {"resourceName": "projects/p/sinks/s"}}, "projects/p/sinks/s"),
    ({"resource_id": "/subscriptions/1/x"}, "/subscriptions/1/x"),
    ({"requestParameters": {"instancesSet": {"items": [{"instanceId": "i-1"}]}}}, "instanceId=i-1"),
    ({"resources": [{"ARN": "arn:aws:s3:::b"}]}, "arn:aws:s3:::b"),
    ({"requestParameters": None}, ""),
    ("not json", ""),
])
def test_call_target_on_each_cloud(raw, want):
    assert ah.call_target({"raw": raw}) == want


# ---------------- 8. Azure hunting

def az(op, status="Succeeded", caller="sp-1", minutes=0, **extra):
    return {"operation_name": {"value": op}, "status": {"value": status}, "caller": caller,
            "event_timestamp": (T0 + timedelta(minutes=minutes)).isoformat(), "resource_id": "/subscriptions/1/rg/x",
            "resource_provider_name": {"value": op.split("/")[0]}, "http_request": {"client_ip_address": "198.51.100.7"},
            "claims": {"ipaddr": "198.51.100.8", "secret": "must-not-survive"}, **extra}


def test_azure_record_normalises_and_drops_claims():
    e = log_sources.normalize_azure(az("Microsoft.Authorization/roleAssignments/write"))
    assert e["actor"] == "sp-1" and e["ip"] == "198.51.100.7" and e["error"] is None and e["root"] is False
    assert "must-not-survive" not in json.dumps(e["raw"]) and e["raw"]["resource_id"] == "/subscriptions/1/rg/x"


def test_azure_started_records_are_dropped_and_failures_kept():
    assert log_sources.normalize_azure(az("x/y/write", "Started")) is None
    failed = az("x/y/write", "Failed", sub_status={"value": "Forbidden"})
    assert log_sources.normalize_azure(failed)["error"] == "Forbidden"
    assert log_sources.normalize_azure(az("x/y/write", "Failed"))["error"] == "Failed"
    assert log_sources.normalize_azure({"status": {"value": "Succeeded"}}) is None


def test_azure_events_run_through_the_same_rules_and_evidence():
    recs = [az("Microsoft.Authorization/roleAssignments/write"), az("Microsoft.Insights/diagnosticSettings/delete", minutes=1),
            az("Microsoft.Storage/storageAccounts/listKeys/action", minutes=2),
            az("Microsoft.Compute/virtualMachines/runCommand/action", minutes=3)]
    alerts, _, _ = ah.run_hunt_on_events([log_sources.normalize_azure(r) for r in recs], min_windows=999)
    assert alerts[0].severity == "critical" and alerts[0].title == "Azure diagnostic setting deleted"
    assert len(alerts[0].raw_event["rule_hits"]) == 4 and len(alerts[0].raw_event["write_calls"]) == 4
    assert alerts[0].raw_event["write_calls"][0]["target"] == "/subscriptions/1/rg/x"


def test_azure_read_and_action_are_told_apart():
    assert ah._is_read({"name": "Microsoft.Storage/storageAccounts/read"})
    assert not ah._is_read({"name": "Microsoft.Storage/storageAccounts/listKeys/action"})


def test_fetch_azure_events_reads_the_activity_log_with_a_time_filter(monkeypatch):
    seen = {}

    class Rec:
        def __init__(self, d):
            self.d = d

        def as_dict(self):
            return self.d

    class Logs:
        def list(self, filter):
            seen["filter"] = filter
            return [Rec(az("x/y/write")), Rec(az("x/y/write", "Started"))]

    class Client:
        def __init__(self, cred, sub, user_agent=None):
            seen["ua"] = user_agent
            self.activity_logs = Logs()

    import azure.mgmt.monitor
    monkeypatch.setattr(azure.mgmt.monitor, "MonitorManagementClient", Client)
    monkeypatch.setattr(cc, "azure_credential", lambda: (object(), "sub"))
    info = {}
    out = log_sources.fetch_azure_events(24, info=info)
    assert len(out) == 1 and info["azure_records_read"] == 2 and seen["ua"] == cc.GUARDIAN_UA
    assert "eventTimestamp ge" in seen["filter"] and "reads" not in log_sources.describe_fetch({"gcp_entries_read": 1})
    assert "not plain reads" in log_sources.describe_fetch(info)


def test_azure_query_failure_becomes_a_connector_error(monkeypatch):
    class Client:
        def __init__(self, *a, **k):
            raise RuntimeError("no")

    import azure.mgmt.monitor
    monkeypatch.setattr(azure.mgmt.monitor, "MonitorManagementClient", Client)
    monkeypatch.setattr(cc, "azure_credential", lambda: (object(), "sub"))
    with pytest.raises(cc.ConnectorError):
        log_sources.fetch_azure_events()


def test_azure_imports_use_the_split_packages():
    text = open("modules/cloud_connectors.py", encoding="utf-8").read()
    assert "from azure.mgmt.resource.subscriptions import SubscriptionClient" in text
    assert "from azure.mgmt.resource.policy import PolicyClient" in text


# ---------------- 6 and 9. ScoutSuite comparison

def scout(provider, rules):
    return {"provider_code": provider, "last_run": {"time": "t"}, "services": {"s": {"findings": rules}}}


def test_not_checked_by_guardian_splits_on_whether_scoutsuite_flagged():
    res = scout("azure", {"new-flag": {"checked_items": 2, "items": ["a.b"], "path": "a.b", "description": "x"},
                          "new-clean": {"checked_items": 2, "items": [], "path": "a.b", "description": "y"}})
    rows = {r["scoutsuite_rules"]: r["agreement"] for r in tool_compare.compare("Azure", [], res)}
    assert rows["new-flag"] == tool_compare.NOT_CHECKED_FLAGGED and rows["new-clean"] == tool_compare.NOT_CHECKED_CLEAN


def test_azure_controls_pair_with_real_scoutsuite_rule_ids():
    res = scout("azure", {"network-security-groups-rule-inbound-SSH": {"checked_items": 3, "items": ["a.b"], "path": "a.b"},
                          "aad-guest-users": {"checked_items": 1, "items": [], "path": "a.b"}})
    scan = [{"control_id": "AZ-NET-01", "status": "fail", "cloud": "Azure"}, {"control_id": "AZ-IAM-02", "status": "pass", "cloud": "Azure"}]
    rows = {r["guardian_controls"]: r for r in tool_compare.compare("Azure", scan, res)}
    assert rows["AZ-NET-01"]["agreement"] == "both flag" and rows["AZ-IAM-02"]["agreement"] == "both clean"
    assert rows["AZ-IAM-02"]["match"] == "partial"


# ---------------- 10. Scorecard

def test_scorecard_is_per_cloud_with_overall_and_domain_rows():
    def row(cloud, cid, status, domain="IAM"):
        return {"cloud": cloud, "control_id": cid, "description": "d", "domain": domain, "severity": "high", "status": status,
                "resource": "r", "evidence": ""}
    scans = {"AWS": [row("AWS", "A", "pass"), row("AWS", "B", "fail", "Storage")], "Azure": [row("Azure", "C", "unknown")]}
    out = exports.scorecard_rows(scans, {"AWS": {"source": "live"}}, scoring)
    overall = {r["provider"]: r for r in out if r["scope"] == "overall"}
    assert overall["AWS"]["maturity_score"] == 50 and overall["AWS"]["evaluated"] == 2 and overall["AWS"]["data_source"] == "live"
    assert overall["Azure"]["maturity_score"] is None and overall["Azure"]["unknown"] == 1
    assert {r["domain"] for r in out if r["scope"] == "domain" and r["provider"] == "AWS"} == {"IAM", "Storage"}


# ---------------- 11. Ingest cap

def test_ingest_default_cap_is_300000():
    assert ingest.DEFAULT_MAX_EVENTS == 300_000


# ---------------- 12. Reference labels: only weaknesses verified to exist count

def gt_row(control, resource, status, evidence=""):
    return {"control_id": control, "resource": resource, "status": status, "evidence": evidence}


def flagged(**rules):
    return {rule: [json.dumps({"name": n}) for n in names] for rule, names in rules.items()}


def test_detection_rate_counts_only_independently_verified_weaknesses():
    rows = [gt_row("AWS-IAM-07", "guardian-lab-alice", "fail"), gt_row("AWS-IAM-13", "guardian-lab-carol", "pass"),
            gt_row("AWS-IAM-11", "guardian-lab-bob", "fail"),
            gt_row("AWS-NET-01", "sg-1 (r)", "fail", "guardian-lab-open-admin open to the internet on 22, 3389")]
    scout = flagged(**{"iam-user-without-mfa": ["guardian-lab-alice"], "iam-user-with-inline-policies": ["guardian-lab-carol"],
                       "ec2-security-group-opens-SSH-port-to-all": ["guardian-lab-open-admin"]})
    out = ground_truth.evaluate("AWS", rows, {}, "123", scout)
    by = {r["control_id"]: r for r in out["rows"]}
    assert by["AWS-IAM-07"]["result"] == "detected" and by["AWS-NET-01"]["result"] == "detected"
    assert by["AWS-IAM-13"]["result"] == "missed"                       # verified to exist, GUARDIAN passed it
    assert by["AWS-IAM-11"]["result"] == "not independently verified"   # GUARDIAN flags it, but nothing confirms it
    assert by["AWS-S3-01"]["result"] == "not present"
    assert out["verified"] == 3 and out["detected"] == 2 and out["rate"] == 0.667


def test_a_policy_object_naming_the_user_verifies_a_direct_attachment():
    scout = {"iam-managed-policy-allows-full-privileges": [json.dumps({"name": "AdministratorAccess",
                                                                      "attached_to": {"User": [{"name": "guardian-lab-bob"}]}})]}
    out = ground_truth.evaluate("AWS", [gt_row("AWS-IAM-11", "guardian-lab-bob", "fail")], {}, "1", scout)
    assert next(r for r in out["rows"] if r["control_id"] == "AWS-IAM-11")["result"] == "detected"


def test_without_scoutsuite_results_nothing_is_verified_and_there_is_no_rate():
    out = ground_truth.evaluate("AWS", [gt_row("AWS-IAM-07", "guardian-lab-alice", "fail")], {}, "1", None)
    assert out["rate"] is None and out["rows"][0]["verified_by"] == "no ScoutSuite results for this cloud"


def test_gcp_service_account_key_is_not_seedable_and_never_counts():
    rows = [gt_row("GCP-IAM-02", "guardian-lab-ci@p", "fail"), gt_row("GCP-IAM-04", "guardian-lab-ci@p", "pass")]
    scout = flagged(**{"iam-sa-has-admin-privileges": ["guardian-lab-ci@p"],
                       "iam-service-account-with-user-managed-keys": ["guardian-lab-ci@p"]})
    out = ground_truth.evaluate("GCP", rows, {}, "p", scout)
    key = next(r for r in out["rows"] if r["control_id"] == "GCP-IAM-04")
    assert key["result"] == "not seedable" and not key["counts_in_rate"]
    assert "constraints/iam.disableServiceAccountKeyCreation" in key["verified_by"]
    assert out["verified"] == 1 and out["rate"] == 1.0


def test_azure_ground_truth_is_exactly_the_resources_hg_created():
    expected = {("AZ-NET-01", "guardian-lab-nsg-example"), ("AZ-NET-02", "guardian-lab-nsg-example"),
                ("AZ-STO-01", "guardianlabexample"), ("AZ-STO-02", "guardianlabexample"), ("AZ-STO-04", "guardianlabexample")}
    assert {(c, p) for _, c, p, _, _ in ground_truth.SEEDED["Azure"]} == expected


def test_azure_public_container_verifies_anonymous_blob_access():
    rows = [gt_row("AZ-STO-01", "guardianlabexample", "fail"), gt_row("AZ-NET-01", "guardian-lab-nsg-example", "fail"),
            gt_row("AZ-STO-02", "guardianlabexample", "pass")]
    scout = {"storageaccount-public-blob-container": [json.dumps({"name": "guardian-lab-public", "public_access_allowed": True})],
             "network-security-groups-rule-inbound-SSH": [json.dumps({"name": "guardian-lab-nsg-example"})],
             "storageaccount-account-allowing-clear-text": [json.dumps({"name": "guardianlabexample"})]}
    out = ground_truth.evaluate("Azure", rows, {}, "s", scout)
    by = {r["control_id"]: r for r in out["rows"]}
    assert by["AZ-STO-01"]["result"] == "detected" and by["AZ-NET-01"]["result"] == "detected"
    assert by["AZ-STO-02"]["result"] == "missed"
    assert by["AZ-NET-02"]["result"] == "not independently verified"     # ScoutSuite did not flag it in this example
    assert out["verified"] == 3 and out["detected"] == 2


def test_azure_resources_absent_until_created():
    out = ground_truth.evaluate("Azure", [], {}, "s", {})
    assert {r["result"] for r in out["rows"]} == {"not present"} and out["rate"] is None


def test_unknown_on_a_verified_weakness_is_a_miss_not_a_detection():
    scout = flagged(**{"iam-sa-has-admin-privileges": ["guardian-lab-ci@p"]})
    out = ground_truth.evaluate("GCP", [gt_row("GCP-IAM-02", "guardian-lab-ci@p", "unknown")], {}, "p", scout)
    assert out["rows"][0]["result"] == "missed" and out["detected"] == 0


def test_every_seeded_control_is_a_real_control_and_every_rule_is_mapped():
    from modules.cis_scanner import CHECK_TEXT
    known = {r for rules, _, _ in tool_compare.SCOUTSUITE_MAP.values() for r in rules}
    for items in ground_truth.SEEDED.values():
        for _, control, _, rules, _ in items:
            assert control in CHECK_TEXT
            assert set(rules) <= known | {"iam-managed-policy-allows-full-privileges", "iam-primitive-role-in-use",
                                         "network-watcher-not-enabled", "cloudstorage-bucket-allUsers"}


def test_flagged_objects_resolve_scoutsuite_ids_to_the_objects():
    res = {"services": {"iam": {"users": {"AIDA1": {"name": "guardian-lab-alice"}, "AIDA2": {"name": "x"}},
                                "findings": {"iam-user-without-mfa": {"display_path": "iam.users.id",
                                                                      "items": ["iam.users.AIDA1.mfa_enabled",
                                                                                "iam.users.AIDA1.other"]}}}}}
    out = tool_compare.flagged_objects(res)
    assert len(out["iam-user-without-mfa"]) == 1 and "guardian-lab-alice" in out["iam-user-without-mfa"][0]


# ---------------- 13. flaws.cloud: cited labels, detection rate, MTTD

def test_every_flaws_label_cites_a_source():
    for name, (_, kind, cite) in flaws_labels.LABELS.items():
        assert cite.startswith("[SR]") and kind in ("attack", "owner")
    assert "summitroute.com" in flaws_labels.SOURCE_SR


def test_flaws_labels_follow_the_source_and_leave_the_rest_unlabelled():
    acct = "arn:aws:sts::811596193553"
    assert flaws_labels.label("backup") == "level 3" and flaws_labels.label("Level6") == "level 6"
    assert flaws_labels.label(f"{acct}:assumed-role/flaws/i-aa2d3b42e5c6e801a") == "level 5"
    assert flaws_labels.label("arn:aws:iam::811596193553:root") == "owner (root)"
    assert flaws_labels.label(f"{acct}:assumed-role/SecurityMonkey/secmonkey") == "owner's tools"
    for unsourced in (f"{acct}:assumed-role/aws:ec2-instance/i-aa2d3b42e5c6", f"{acct}:assumed-role/Level6/Level6",
                      f"{acct}:assumed-role/config-role-us-west-2/AWSConfig", "piper", "AIDAS6VXHZ3PBMIBVP1P2"):
        assert flaws_labels.label(unsourced) == "unlabelled", unsourced


def test_episodes_split_on_ip_and_on_an_hour_of_silence():
    events = [ev("ListBuckets", "backup", 0), ev("ListBuckets", "backup", 10), ev("ListBuckets", "backup", 200),
              ev("ListBuckets", "backup", 11, ip="203.0.113.9"), ev("ListUsers", "piper", 0)]
    assert [(e["events"], e["ip"]) for e in flaws_labels.episodes(events)] == [(2, "203.0.113.1"), (1, "203.0.113.9"), (1, "203.0.113.1")]


def test_mttd_runs_from_first_event_to_the_end_of_the_first_alerted_window_and_shares_are_reported():
    events = [ev("ListBuckets", "backup", 1), ev("ListBuckets", "backup", 7), ev("ListBuckets", "Level6", 0),
              ev("GetStages", "arn:aws:iam::811596193553:root", 3)]
    slot = int(events[1]["time"].timestamp()) // 300 * 300
    alert = {"actor": "backup", "mitre_technique": "T1", "triggered_by": "rule", "raw_event": {"window_starts_epoch": [slot]}}
    out = flaws_labels.evaluate(events, [alert])
    by = {r["level"]: r for r in out["summary"]}
    assert by["level 3"]["detection_rate"] == 1.0 and by["level 3"]["mttd_mean_seconds"] == 9 * 60
    assert by["level 6"]["detection_rate"] == 0.0 and by["level 6"]["mttd_mean_seconds"] is None
    assert by["level 5"]["episodes"] == 0 and by["level 5"]["detection_rate"] is None
    assert by["all levels"]["episodes"] == 2 and by["all levels"]["events_in_alerted_windows"] == 1
    assert out["identity_classes"]["all attack identities"]["share"] == 0.75
    assert out["identity_classes"]["owner (root)"]["events"] == 1
    assert out["subset"]["events"] == 4 and out["subset"]["first_event_utc"] == "2026-10-01 08:00 UTC"
    assert out["alert_classes"] == {"attack identity": 1}


def test_an_alert_on_another_identity_does_not_detect():
    events = [ev("ListBuckets", "backup", 0)]
    slot = int(events[0]["time"].timestamp()) // 300 * 300
    alert = {"actor": "piper", "mitre_technique": "T1", "triggered_by": "rule", "raw_event": {"window_starts_epoch": [slot]}}
    assert flaws_labels.evaluate(events, [alert])["summary"][0]["episodes_detected"] == 0


# ---------------- Azure SDK drift found by the live run

class _Resp:
    def __init__(self, body):
        self.body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self.body


class _Cred:
    def get_token(self, scope):
        assert scope == "https://management.azure.com/.default"
        return type("T", (), {"token": "tok"})()


def test_activity_log_export_reads_diagnostic_settings_over_rest_with_a_get_only(monkeypatch):
    import requests
    seen = {}

    def fake_get(url, params=None, headers=None, timeout=None):
        seen.update(url=url, params=params, ua=headers["User-Agent"])
        return _Resp({"value": [{"properties": {"logs": [{"category": "Administrative", "enabled": True}]}}]})

    monkeypatch.setattr(requests, "get", fake_get)
    assert cc.azure_activity_log_exported(_Cred(), "s1") is True
    assert seen["url"].endswith("/subscriptions/s1/providers/microsoft.insights/diagnosticSettings")
    assert seen["ua"] == cc.GUARDIAN_UA and seen["params"]["api-version"] == cc.DIAGNOSTIC_API


def test_no_diagnostic_setting_means_not_exported(monkeypatch):
    import requests
    monkeypatch.setattr(requests, "get", lambda *a, **k: _Resp({"value": []}))
    assert cc.azure_activity_log_exported(_Cred(), "s1") is False


def test_defender_plans_pass_the_subscription_scope(monkeypatch):
    seen = {}

    class Pricings:
        def list(self, scope_id):
            seen["scope"] = scope_id
            return type("L", (), {"value": [type("P", (), {"name": "VirtualMachines", "pricing_tier": "Free"})()]})()

    monkeypatch.setattr(cc, "_azure_security_center", lambda c, s: type("C", (), {"pricings": Pricings()})())
    assert cc.azure_defender_plans(object(), "s1") == [{"name": "VirtualMachines", "status": "Free"}]
    assert seen["scope"] == "subscriptions/s1"


# ---------------- problems found in a live lab run

def test_empty_azure_subscription_earns_no_passes():
    from modules.cis_scanner import evaluate_azure
    facts = {"subscription_id": "s", "errors": {}, "storage_accounts": [], "open_nsg_rules": [], "nsg_total": 0, "nsg_flow_logs": {},
             "keyvaults_without_logging": [], "keyvault_total": 0, "vms": []}
    by = {f.control_id: f for f in evaluate_azure(facts)}
    for cid in ("AZ-STO-01", "AZ-STO-04", "AZ-NET-01", "AZ-NET-02", "AZ-NET-03", "AZ-LOG-02", "AZ-VM-01", "AZ-VM-02"):
        assert by[cid].status == "na", cid


def test_a_real_nsg_is_still_evaluated_and_flow_logs_stay_unknown():
    from modules.cis_scanner import evaluate_azure
    facts = {"subscription_id": "s", "errors": {}, "open_nsg_rules": [{"name": "n", "ports": ["22"]}], "nsg_total": 1}
    by = {f.control_id: f for f in evaluate_azure(facts)}
    assert by["AZ-NET-01"].status == "fail" and by["AZ-NET-02"].status == "pass" and by["AZ-NET-03"].status == "unknown"


def test_triggered_by_has_one_spelling_for_each_combination():
    a = ah.AnomalyEvent("t", "d", "T1", 0.0, "high", {"window_start_utc": "2026-01-01 00:00 UTC"}, None, "x", "isolation forest")
    b = ah.AnomalyEvent("t", "d", "T1", 0.0, "high", {"window_start_utc": "2026-01-01 00:05 UTC"}, None, "x", "rule")
    assert ah._merge([a, b])[0].triggered_by == "rule + isolation forest"


def test_connector_errors_are_scrubbed():
    assert KEY not in cc._clean(RuntimeError(f"denied for {KEY}"))


def test_a_directory_with_no_guests_earns_no_pass_but_clean_guests_do():
    from modules.cis_scanner import evaluate_azure
    none = {f.control_id: f.status for f in evaluate_azure({"subscription_id": "s", "errors": {}, "guest_admins": [], "guest_total": 0})}
    some = {f.control_id: f.status for f in evaluate_azure({"subscription_id": "s", "errors": {}, "guest_admins": [], "guest_total": 2})}
    assert none["AZ-IAM-02"] == "na" and some["AZ-IAM-02"] == "pass"


# ---------------- AZ-NET-03 now reads flow logs

def _nsg(name, nid, subnets=()):
    return type("N", (), {"name": name, "id": nid, "subnets": [type("S", (), {"id": s})() for s in subnets]})()


def test_flow_log_on_the_nsg_or_its_vnet_covers_it(monkeypatch):
    import azure.mgmt.network as net
    vnet = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v1"

    class Client:
        def __init__(self, cred, sub):
            self.network_watchers = type("W", (), {"list_all": lambda self: [type("X", (), {
                "id": "/subscriptions/s/resourceGroups/NetworkWatcherRG/providers/x/networkWatchers/w", "name": "w"})()]})()
            self.flow_logs = type("F", (), {"list": lambda self, g, w: [
                type("L", (), {"enabled": True, "target_resource_id": "/subscriptions/s/nsg/A"})(),
                type("L", (), {"enabled": True, "target_resource_id": vnet.upper()})(),
                type("L", (), {"enabled": False, "target_resource_id": "/subscriptions/s/nsg/C"})()]})()
            self.network_security_groups = type("G", (), {"list_all": lambda self: [
                _nsg("a", "/subscriptions/s/nsg/A"), _nsg("b", "/subscriptions/s/nsg/B", [vnet + "/subnets/default"]),
                _nsg("c", "/subscriptions/s/nsg/C"), _nsg("d", "/subscriptions/s/nsg/D")]})()

    monkeypatch.setattr(net, "NetworkManagementClient", Client)
    assert cc.azure_nsg_flow_logs(object(), "s") == {"a": True, "b": True, "c": False, "d": False}


def test_az_net_03_is_evaluated_per_nsg_and_unknown_only_when_unreadable():
    from modules.cis_scanner import evaluate_azure
    base = {"subscription_id": "s", "errors": {}, "open_nsg_rules": [], "nsg_total": 2}
    rows = [f for f in evaluate_azure({**base, "nsg_flow_logs": {"a": True, "b": False}}) if f.control_id == "AZ-NET-03"]
    assert {(f.resource, f.status) for f in rows} == {("a", "pass"), ("b", "fail")}
    unread = [f for f in evaluate_azure({**base, "nsg_flow_logs": None, "errors": {"AZ-NET-03": "denied"}})
              if f.control_id == "AZ-NET-03"]
    assert unread[0].status == "unknown" and unread[0].evidence == "denied"
    none = [f for f in evaluate_azure({**base, "nsg_total": 0, "nsg_flow_logs": {}}) if f.control_id == "AZ-NET-03"]
    assert none[0].status == "na"

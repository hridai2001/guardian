"""Role-based login, hardware inventory, Overview layout and Maturity radar."""
from pathlib import Path

import pytest

from modules import auth, cloud_connectors as cc, db, views as V
from modules.cis_scanner import EVALUATORS
from fixtures import SAMPLE_ADVISORIES, sample_alerts, sample_facts, seed_scans

THEME = dict(BG="#000", CARD="#111", BORDER="#333", TEXT="#eee", MUTED="#999", GOLD="#c9a84c", GOLD_L="#e5c76b", TAB_ON="#fff")
ALL_TABS = ["Overview", "Connect", "Inventory", "Scan Results", "Threat Intelligence", "Threat Hunting", "Maturity Scorecard"]


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    db.init_db()


def _app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=60)


@pytest.fixture()
def users(monkeypatch, tmp_path):
    monkeypatch.delenv("GUARDIAN_AUTH_DISABLED", raising=False)
    monkeypatch.setattr(auth, "USERS_PATH", tmp_path / "users.json")
    auth.save_users({r: auth.hash_password(f"{r}-password-1") for r in auth.ROLES})
    return tmp_path


# ---------------- auth module ----------------

def test_passwords_are_hashed_and_verified(users):
    raw = auth.USERS_PATH.read_text()
    assert "owner-password-1" not in raw
    assert auth.authenticate("owner", "owner-password-1")
    assert not auth.authenticate("owner", "manager-password-1")
    assert not auth.authenticate("nobody", "x")


def test_account_locks_after_repeated_failures(users):
    for _ in range(auth.MAX_FAILURES):
        assert not auth.authenticate("junior", "wrong")
    assert auth.locked_for("junior") > 0
    assert not auth.authenticate("junior", "junior-password-1")  # even the right password is refused while locked


def test_permission_map_matches_the_three_roles(monkeypatch):
    monkeypatch.delenv("GUARDIAN_AUTH_DISABLED", raising=False)
    for action, allowed in auth.PERMISSIONS.items():
        assert allowed <= set(auth.ROLES)
        assert "owner" in allowed
    assert auth.PERMISSIONS["edit_credentials"] == {"owner"}
    assert "junior" not in auth.PERMISSIONS["run_scan"]
    assert "manager" in auth.PERMISSIONS["export"] and "junior" not in auth.PERMISSIONS["export"]


def test_change_password_rejects_short_passwords(users, monkeypatch):
    monkeypatch.setattr(auth, "current_role", lambda: "owner")
    assert not auth.change_password("junior", "short")
    assert auth.change_password("junior", "a-much-longer-one")
    assert auth.authenticate("junior", "a-much-longer-one")


# ---------------- login screens ----------------

def test_first_run_asks_for_three_passwords(monkeypatch, tmp_path):
    monkeypatch.delenv("GUARDIAN_AUTH_DISABLED", raising=False)
    monkeypatch.setattr(auth, "USERS_PATH", tmp_path / "users.json")
    at = _app()
    at.run()
    assert not at.tabs and len(at.text_input) == 3
    for ti, pw in zip(at.text_input, ("owner-pass-1", "manager-pass-1", "junior-pass-1")):
        ti.set_value(pw)
    [b for b in at.button if b.label == "Create accounts"][0].click()
    at.run()
    assert auth.users_configured()
    assert not at.tabs  # accounts exist now, but nobody is signed in yet


def test_wrong_password_is_refused_and_right_one_signs_in(users):
    at = _app()
    at.run()
    assert not at.tabs
    at.selectbox[0].set_value("manager")
    at.text_input[0].set_value("nope")
    [b for b in at.button if b.label == "Sign in"][0].click()
    at.run()
    assert any("Incorrect password" in e.value for e in at.error) and not at.tabs
    at.text_input[0].set_value("manager-password-1")
    [b for b in at.button if b.label == "Sign in"][0].click()
    at.run()
    assert not at.exception
    assert at.session_state["role"] == "manager"
    assert [t.label for t in at.tabs] == ALL_TABS


# ---------------- what each role sees ----------------

def _signed_in(role):
    at = _app()
    at.session_state["role"] = role
    at.run()
    assert not at.exception
    return at


def test_junior_has_no_connect_tab_and_no_write_buttons(users):
    at = _signed_in("junior")
    assert "Connect" not in [t.label for t in at.tabs]
    assert not [b for b in at.button if b.label.startswith("Scan ")]
    for b in at.button:
        if b.label.startswith(("Refresh live feeds", "Hunt AWS", "Ingest folder", "Generate and hunt")):
            assert b.disabled, b.label


def test_manager_can_scan_but_cannot_enter_credentials(users):
    at = _signed_in("manager")
    assert "Connect" in [t.label for t in at.tabs]
    assert [b for b in at.button if b.label.startswith("Scan ")]
    assert not [t for t in at.text_input if t.label in ("Access key ID", "Client secret", "AlienVault OTX API key")]
    assert not [b for b in at.button if b.label.startswith("Disconnect all")]
    assert not [t for t in at.text_input if t.label.startswith("New password")]


def test_owner_sees_credentials_and_user_management(users):
    at = _signed_in("owner")
    labels = [t.label for t in at.text_input]
    assert "Access key ID" in labels and any(l.startswith("New password") for l in labels)


def test_sign_out_returns_to_the_login_screen(users):
    at = _signed_in("owner")
    [b for b in at.button if b.label.startswith("Sign out")][0].click()
    at.run()
    assert not at.tabs and "role" not in at.session_state


# ---------------- hardware ----------------

def test_aws_hardware_rows_use_instance_type_specs_and_volume_sizes():
    insts = [{"InstanceId": "i-1", "InstanceType": "t3.large", "State": {"Name": "running"},
              "Tags": [{"Key": "Name", "Value": "web"}], "PublicIpAddress": "1.2.3.4",
              "Placement": {"AvailabilityZone": "us-east-1a"},
              "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-a"}}, {"Ebs": {"VolumeId": "vol-b"}}]},
             {"InstanceId": "i-2", "InstanceType": "weird.type", "State": {"Name": "stopped"}, "BlockDeviceMappings": []}]
    rows = cc.build_aws_hardware(insts, {"t3.large": (2, 8.0)}, [{"VolumeId": "vol-a", "Size": 30}, {"VolumeId": "vol-b", "Size": 100}], "us-east-1")
    assert rows[0]["name"] == "web" and rows[0]["vcpus"] == 2 and rows[0]["memory_gb"] == 8.0
    assert rows[0]["disk_gb"] == 130 and rows[0]["public_ip"] is True and rows[0]["location"] == "us-east-1a"
    assert rows[1]["vcpus"] is None and rows[1]["disk_gb"] == 0 and rows[1]["name"] == "i-2"


def test_gcp_custom_machine_types_are_parsed_without_an_api_call():
    assert cc.gcp_custom_machine("custom-4-8192") == (4, 8.0)
    assert cc.gcp_custom_machine("n2-custom-2-4096") == (2, 4.0)
    assert cc.gcp_custom_machine("e2-medium") is None
    assert cc.gcp_custom_machine("custom-x-y") is None


@pytest.mark.parametrize("cloud", ["AWS", "GCP", "Azure"])
def test_sample_inventory_includes_hardware(cloud):
    hw = sample_facts(cloud)["inventory"]["hardware"]
    assert hw and {"vcpus", "memory_gb", "disk_gb", "type"} <= set(hw[0])


def test_hardware_html_totals_and_unknown_values():
    rows = [{"name": "a", "id": "a", "kind": "VM", "type": "x", "vcpus": 2, "memory_gb": 4.0, "disk_gb": 20,
             "location": "z", "state": "running", "public_ip": False},
            {"name": "b", "id": "b", "kind": "VM", "type": "y", "vcpus": None, "memory_gb": None, "disk_gb": 10,
             "location": "z", "state": "stopped", "public_ip": None}]
    html = V.hardware_html(rows, THEME)
    assert "2 machine(s)" in html and "2 vCPUs" in html and "30 GB attached disk" in html and "unknown" in html
    assert "No virtual machines found." in V.hardware_html([], THEME)
    assert "Could not read hardware: denied" in V.hardware_html([], THEME, "denied")


def test_inventory_tab_shows_hardware_after_a_scan():
    seed_scans()
    at = _app()
    at.run()
    assert any("Hardware" in m.value for m in at.markdown)
    assert any("demo-gce-01" in m.value for m in at.markdown)


# ---------------- scorecard radar and overview ----------------

def test_radar_has_one_vertex_per_domain_and_needs_three():
    svg = V.radar_svg({"IAM": 80, "Network": 40, "Logging": 100, "Storage": 10}, THEME)
    assert svg.startswith("<svg") and svg.count("<circle") == 4 and "IAM 80%" in svg
    assert "at least three domains" in V.radar_svg({"IAM": 80, "Network": 40}, THEME)


def test_score_bars_is_a_single_block_with_no_streamlit_gaps():
    html = V.score_bars({"IAM": 80, "Network": 20}, THEME)
    assert html.count("grid-template-columns") == 2 and "80%" in html
    assert "4/5 controls" in V.score_bars({"IAM": 80}, THEME, {"IAM": (4, 5)})


def test_overview_and_scorecard_render_after_a_scan():
    seed_scans()
    at = _app()
    at.run()
    assert not at.exception
    texts = " ".join(m.value for m in at.markdown)
    assert "Maturity radar" in texts and "Cloud security services" in texts and "Most urgent failed controls" in texts
    assert "Domain breakdown" in texts


# ---------------- regressions found on recheck ----------------

def test_every_tab_renders_when_no_check_could_be_evaluated():
    """A live scan with no permissions returns only 'unknown' results; the Scorecard used to crash on min([])."""
    findings = EVALUATORS["AWS"](sample_facts("AWS"))
    for f in findings:
        f.status = "unknown"
    db.save_scan("AWS", findings, "live", "acct", {}, inventory={"counts": {}})
    at = _app()
    at.run()
    assert not at.exception
    assert any("No control could be evaluated yet" in i.value for i in at.info)


def test_junior_cannot_write_cvss_scores(users, monkeypatch):
    monkeypatch.setattr(auth, "_cli_mode", True)        # the data was put there by an owner
    db.save_advisories([{**d} for d in SAMPLE_ADVISORIES], {})
    seed_scans(("AWS",))
    monkeypatch.setattr(auth, "_cli_mode", False)
    at = _signed_in("junior")
    btn = [b for b in at.button if b.label.startswith("Look up missing CVSS")]
    assert btn and all(b.disabled for b in btn)


def test_older_saved_inventory_says_hardware_was_not_collected():
    db.save_scan("AWS", EVALUATORS["AWS"](sample_facts("AWS")), "live", "old", {},
                 inventory={"counts": {"EC2 instances": 1}, "services": []})
    at = _app()
    at.run()
    assert any("was not collected in this saved scan" in c.value for c in at.caption)
    assert not any("No virtual machines found" in m.value for m in at.markdown)


def test_saved_alerts_render_on_threat_hunting():
    """Regression: alerts without window_start_utc must not make the alert timeline raise KeyError."""
    db.save_anomalies("AWS", "live", sample_alerts(), {"events": 0, "windows": 0, "seconds": 0.0}, "sample")
    at = _app()
    at.run()
    assert not at.exception
    assert any("Alerts over time" in m.value for m in at.markdown)


def test_timeline_skips_alerts_without_timestamps():
    ok = {"severity": "high", "raw_event": {"window_start_utc": "2026-10-20 10:00 UTC"}}
    bad = {"severity": "critical", "raw_event": {}}
    assert "<div" in V.timeline([ok, bad], THEME)
    assert "no timestamps" in V.timeline([bad], THEME)

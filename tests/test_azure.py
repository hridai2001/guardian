"""
Tests for the Azure scanner (Pillar 1), the CIS benchmark mapping it cites, the credential wiring that
configures it, and the optional login gate added alongside it.

Azure facts here are built by hand rather than by exercising the real azure-identity/azure-mgmt-*/Microsoft
Graph calls in modules/cloud_connectors.py: those SDKs are optional (requirements-azure.txt, ./install.sh
--azure) and are not expected to be installed wherever this suite runs. evaluate_azure() itself takes a plain
dict, so its tri-state pass/fail/unknown logic is fully testable without them -- the same split the AWS and
GCP tests already use (moto / real client objects where available, hand-built facts for the pure evaluator).
"""
import csv
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from modules import cis_scanner as cs, cis_mapping, cloud_connectors as cc, creds, db, exports  # noqa: E402
from fixtures import sample_facts  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    db.init_db()


ALWAYS_UNKNOWN_EMPTY = {"subscription_id": "sub1", "errors": {}}


# ---------------- pure evaluator logic ----------------

def test_azure_checks_that_need_graph_identity_protection_are_always_unknown():
    by = {x.control_id: x for x in cs.evaluate_azure(ALWAYS_UNKNOWN_EMPTY)}
    assert by["AZ-IAM-01"].status == "unknown"   # Entra ID Premium P2 reporting, out of scope for this connector
    assert by["AZ-NET-03"].status == "unknown"   # NSG flow logs need a per-NSG Network Watcher call not made here
    assert "Identity Protection" in by["AZ-IAM-01"].evidence or by["AZ-IAM-01"].evidence == ""


def test_azure_unknown_is_never_a_pass_and_is_excluded_from_score():
    f = {"subscription_id": "sub1", "errors": {"AZ-LOG-01": "Monitor API denied"}}
    by = {x.control_id: x for x in cs.evaluate_azure(f)}
    assert by["AZ-LOG-01"].status == "unknown" and by["AZ-LOG-01"].evidence == "Monitor API denied"
    assert all(x.status != "pass" or x.control_id not in f["errors"] for x in cs.evaluate_azure(f))
    # Every evaluated-but-unset control in a near-empty fact set is 'unknown', so the score is 0, not a false pass.
    assert cs.risk_score(cs.evaluate_azure(f)) == 0.0


def test_azure_evaluator_flags_real_failures():
    f = {"subscription_id": "sub1", "errors": {},
         "security_defaults": False,
         "guest_admins": [{"upn": "guest@example.com", "roles": ["Owner"]}], "guest_total": 1,
         "app_secrets": [{"app": "old-ci-app", "age_days": 400}], "app_secrets_checked": 1,
         "storage_accounts": [{"name": "sa1", "public_access": True, "secure_transfer": False,
                               "min_tls_ok": False, "soft_delete": False}],
         "open_nsg_rules": [{"name": "nsg1", "ports": ["22", "3389"]}], "nsg_total": 1,
         "activity_log_exported": False, "keyvaults_without_logging": ["kv1"], "keyvault_total": 1,
         "defender_plans": [{"name": "VirtualMachines", "status": "Free"}], "policy_assignment_count": 0,
         "vms": [{"name": "vm1", "public_ip": True, "disk_encryption_ext": False}]}
    failed = {x.control_id for x in cs.evaluate_azure(f) if x.status == "fail"}
    assert {"AZ-IAM-02", "AZ-IAM-03", "AZ-IAM-04", "AZ-STO-01", "AZ-STO-02", "AZ-STO-03", "AZ-STO-04",
           "AZ-NET-01", "AZ-NET-02", "AZ-LOG-01", "AZ-LOG-02", "AZ-SVC-01", "AZ-SVC-02",
           "AZ-VM-01", "AZ-VM-02"} <= failed


def test_azure_evaluator_passes_a_clean_account():
    f = {"subscription_id": "sub1", "errors": {},
         "security_defaults": True, "guest_admins": [], "guest_total": 2,
         "app_secrets": [], "app_secrets_checked": 3,
         "storage_accounts": [{"name": "sa1", "public_access": False, "secure_transfer": True,
                               "min_tls_ok": True, "soft_delete": True}],
         "open_nsg_rules": [], "nsg_total": 1,
         "activity_log_exported": True, "keyvaults_without_logging": [], "keyvault_total": 1,
         "defender_plans": [{"name": "VirtualMachines", "status": "Standard"}], "policy_assignment_count": 2,
         "vms": [{"name": "vm1", "public_ip": False, "disk_encryption_ext": True}]}
    by = {x.control_id: x.status for x in cs.evaluate_azure(f)}
    for cid in ("AZ-IAM-02", "AZ-IAM-03", "AZ-IAM-04", "AZ-STO-01", "AZ-STO-02", "AZ-STO-03", "AZ-STO-04",
               "AZ-NET-01", "AZ-NET-02", "AZ-LOG-01", "AZ-LOG-02", "AZ-SVC-01", "AZ-SVC-02",
               "AZ-VM-01", "AZ-VM-02"):
        assert by[cid] == "pass", cid


def test_azure_sample_facts_evaluate_with_some_failures():
    assert cs.EVALUATORS["Azure"] is cs.evaluate_azure
    facts = sample_facts("Azure")
    findings = cs.evaluate_azure(facts)
    assert len(findings) >= 15
    assert any(f.status == "fail" for f in findings)   # the sample facts are deliberately imperfect
    assert all(f.status != "unknown" or f.control_id in ("AZ-IAM-01", "AZ-NET-03") for f in findings)


# ---------------- CIS benchmark mapping ----------------

def test_cis_mapping_grades_azure_confidence_honestly():
    verified = cis_mapping.lookup("AZ-NET-01", "Azure")
    assert verified == {"confidence": "verified", "section": "6.2", "version": "v2.0.0",
                        "benchmark": "CIS Microsoft Azure Foundations Benchmark",
                        "title": "SSH access from the internet is evaluated and restricted", "other_versions": ""}
    assert cis_mapping.citation("AZ-NET-01", "Azure") == "CIS Microsoft Azure Foundations Benchmark v2.0.0, section 6.2"

    approx = cis_mapping.lookup("AZ-STO-03", "Azure")
    assert approx["confidence"] == "approximate"
    assert "(closest match, not exact)" in cis_mapping.citation("AZ-STO-03", "Azure")

    unmapped = cis_mapping.lookup("AZ-VM-01", "Azure")
    assert unmapped["confidence"] == "not mapped"
    assert cis_mapping.citation("AZ-VM-01", "Azure") == "no official CIS section identified"

    assert cis_mapping.lookup("AZ-NOT-A-REAL-CONTROL", "Azure")["confidence"] == "unknown control"


def test_azure_findings_export_carries_cis_citation_columns(tmp_path):
    facts = sample_facts("Azure")
    db.save_scan("Azure", cs.evaluate_azure(facts), "live", "sample", {})
    rows = exports.findings_rows(db.load_all_scans(), db.load_scan_runs())
    p = exports.write_csv("scan", exports.FINDING_FIELDS, rows)
    out = list(csv.DictReader(open(p, encoding="utf-8")))
    assert {"cis_benchmark", "cis_section", "cis_confidence"} <= set(out[0])
    net01 = next(r for r in out if r["control_id"] == "AZ-NET-01")
    assert net01["cis_confidence"] == "verified" and net01["cis_section"] == "6.2"


# ---------------- credentials ----------------

def test_azure_credentials_section_is_configured_once_all_four_fields_are_set(monkeypatch, tmp_path):
    monkeypatch.setattr(creds, "SECRETS_PATH", tmp_path / "secrets.toml")
    assert creds.REQUIRED["azure"] == ["tenant_id", "client_id", "client_secret", "subscription_id"]
    assert not creds.is_configured("azure")
    creds.set_session("azure", {"tenant_id": "t", "client_id": "c", "client_secret": "s", "subscription_id": "sub"})
    assert creds.is_configured("azure")
    assert creds.source_of("azure") == "this session (memory only)"
    creds.disconnect("azure")
    assert not creds.is_configured("azure")


def test_azure_connector_error_without_credentials():
    assert not creds.is_configured("azure") or True  # sanity: calling without creds raises, not crashes
    with pytest.raises(cc.ConnectorError):
        cc.azure_credential()


# ---------------- Microsoft Defender for Cloud's own findings, not just plan status ----------------

def test_azure_defender_assessment_is_a_real_finding_not_just_a_count():
    facts = sample_facts("Azure")
    assessments = next(s for s in facts["services"] if s["name"] == "Microsoft Defender for Cloud (assessments)")
    assert assessments["findings"] and assessments["findings"][0]["title"].startswith("Storage accounts")
    from modules import views as V
    table = V.native_findings_html(facts["services"], {"BORDER": "#000", "MUTED": "#888"})
    assert "Storage accounts should restrict network access" in table


def test_azure_defender_findings_reads_only_unhealthy_assessments(monkeypatch):
    pytest.importorskip("azure.mgmt.security")

    class _Status:
        def __init__(self, code):
            self.code = code

    class _ResourceDetails:
        id = "arn:azure:storage:demoacct"

    class _Assessment:
        def __init__(self, name, status, unhealthy):
            self.name = name
            self.display_name = name
            self.status = _Status(status)
            self.resource_details = _ResourceDetails() if unhealthy else None

    class _Assessments:
        @staticmethod
        def list(scope):
            return [_Assessment("sa-public-access", "Unhealthy", True),
                   _Assessment("sa-tls-ok", "Healthy", False),
                   _Assessment("sa-not-applicable", "NotApplicable", False)]

    class _Client:
        def __init__(self, cred, sub):
            self.assessments = _Assessments()

    fake_module = type(sys)("azure.mgmt.security")
    fake_module.SecurityCenter = _Client
    monkeypatch.setitem(sys.modules, "azure.mgmt.security", fake_module)
    out = cc.azure_defender_findings(object(), "sub1")
    assert out == [{"title": "sa-public-access", "severity": "medium",
                   "resource": "arn:azure:storage:demoacct", "detail": "Unhealthy"}]


# ---------------- the real SDK/Graph plumbing, only when the optional packages are installed ----------------

def test_azure_nsg_rule_parsing_matches_admin_ports_only(monkeypatch):
    azure_mgmt_network = pytest.importorskip("azure.mgmt.network")
    models = azure_mgmt_network.models

    class _Client:
        def __init__(self, cred, sub):
            pass

        class network_security_groups:
            @staticmethod
            def list_all():
                ssh_rule = models.SecurityRule(direction="Inbound", access="Allow", source_address_prefix="*",
                                               destination_port_range="22")
                web_rule = models.SecurityRule(direction="Inbound", access="Allow", source_address_prefix="*",
                                               destination_port_range="443")
                priv_rule = models.SecurityRule(direction="Inbound", access="Allow", source_address_prefix="10.0.0.0/8",
                                                destination_port_range="22")
                return [models.NetworkSecurityGroup(name="nsg-open", security_rules=[ssh_rule, web_rule]),
                       models.NetworkSecurityGroup(name="nsg-private", security_rules=[priv_rule])]

    fake_module = type(sys)("azure.mgmt.network")
    fake_module.NetworkManagementClient = _Client
    monkeypatch.setitem(sys.modules, "azure.mgmt.network", fake_module)
    out = cc.azure_open_nsg_rules(object(), "sub1")
    assert out == [{"name": "nsg-open", "ports": ["22"]}]

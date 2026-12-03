"""Trails in every region, refused calls as attempts, step timing, high priority needs an inventory service,
Azure probes and vocabulary decoys."""
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from modules import anomaly_hunt as ah, cis_scanner as cs, cloud_connectors as cc, exports, ingest, log_sources
from modules import probes, threat_intel as ti, timing

T0 = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)


def ev(name, actor="m", second=0, error=None, root=False, minute=0):
    return {"time": T0 + timedelta(minutes=minute, seconds=second), "actor": actor, "ip": "203.0.113.5", "region": "us-east-1",
            "name": name, "service": "x", "error": error, "root": root, "agent": "", "raw": {"eventName": name}}


# ---------------- 1. CloudTrail trails in every region

def _trail(region, name, multi):
    s3 = boto3.client("s3", region_name=region)
    bucket = f"trail-bucket-{name}"
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    ct = boto3.client("cloudtrail", region_name=region)
    ct.create_trail(Name=name, S3BucketName=bucket, IsMultiRegionTrail=multi)
    ct.start_logging(Name=name)


@mock_aws
def test_a_single_region_trail_outside_the_scanner_region_is_found():
    _trail("ap-southeast-1", "lab-trail", False)
    found, failed = cc.aws_trails(boto3.Session(region_name="us-east-1"), ["us-east-1", "ap-southeast-1", "eu-west-1"])
    assert failed == {} and [t["Name"] for t, _ in found] == ["lab-trail"]
    assert found[0][1].meta.region_name == "ap-southeast-1"          # the home-region client is kept


@mock_aws
def test_a_multi_region_trail_is_listed_once():
    _trail("us-east-1", "org-trail", True)
    found, _ = cc.aws_trails(boto3.Session(region_name="us-east-1"), ["us-east-1", "ap-southeast-1", "eu-west-1"])
    assert [t["Name"] for t, _ in found] == ["org-trail"]


def test_every_region_failing_gives_none_and_some_failing_is_reported():
    class Broken:
        def client(self, service, region_name=None):
            raise RuntimeError(f"denied in {region_name}")
    found, failed = cc.aws_trails(Broken(), ["us-east-1", "eu-west-1"])
    assert found is None and set(failed) == {"us-east-1", "eu-west-1"}


def _aws_facts(trails, unread=()):
    facts = cs.demo_facts("AWS")
    facts["trails"] = trails
    facts["trail_regions_failed"] = list(unread)
    return {f.control_id: f for f in cs.evaluate_aws(facts) if f.control_id.startswith("AWS-LOG-0") and f.control_id != "AWS-LOG-05"}


SINGLE = {"name": "lab-trail", "region": "ap-southeast-1", "multi": False, "logging": True, "validation": False, "kms": False,
          "cloudwatch": False, "s3_data_events": "some"}


def test_log_controls_are_evaluated_against_a_single_region_trail():
    by = _aws_facts([SINGLE])
    assert by["AWS-LOG-01"].status == "fail" and "lab-trail (ap-southeast-1): single-region, logging" in by["AWS-LOG-01"].evidence
    assert by["AWS-LOG-04"].status == "fail" and by["AWS-LOG-04"].resource == "lab-trail"     # no CloudWatch: agrees with ScoutSuite
    assert by["AWS-LOG-06"].status == "fail"                                                   # partial data events: agrees too
    assert by["AWS-LOG-02"].status == "fail" and by["AWS-LOG-03"].status == "fail"


def test_no_trail_found_with_unreadable_regions_is_unknown_not_fail():
    by = _aws_facts([], unread=["eu-west-1"])
    assert by["AWS-LOG-01"].status == "unknown" and "could not read eu-west-1" in by["AWS-LOG-01"].evidence


def test_a_good_trail_passes_even_if_a_region_was_unreadable():
    good = {**SINGLE, "name": "org", "multi": True}
    assert _aws_facts([good], unread=["eu-west-1"])["AWS-LOG-01"].status == "pass"


def test_no_trail_in_any_region_fails():
    by = _aws_facts([])
    assert by["AWS-LOG-01"].status == "fail" and by["AWS-LOG-01"].evidence == "no trails in any region"
    assert by["AWS-LOG-04"].status == "na"


# ---------------- 2. Refused calls are attempts

def test_a_refused_key_creation_is_an_attempt_not_a_success():
    alerts, _, _ = ah.run_hunt_on_events([ev("google.iam.admin.v1.CreateServiceAccountKey", error="code 9")], min_windows=999)
    a = alerts[0]
    assert a.title == "Attempted (refused): Service account key created" and a.severity == "medium"
    hit = a.raw_event["rule_hits"][0]
    assert hit["outcome"] == "refused" and hit["refused"] == 1 and hit["succeeded"] == 0


def test_a_successful_call_keeps_its_title_and_a_mixed_one_says_how_many_were_refused():
    ok, _, _ = ah.run_hunt_on_events([ev("CreateAccessKey")], min_windows=999)
    assert ok[0].title == "New access key created" and ok[0].severity == "high"
    mixed, _, _ = ah.run_hunt_on_events([ev("CreateAccessKey"), ev("CreateAccessKey", second=5, error="AccessDenied")],
                                        min_windows=999)
    hit = mixed[0].raw_event["rule_hits"][0]
    assert mixed[0].title == "New access key created" and hit["outcome"] == "mixed" and hit["refused"] == 1
    assert "(1 refused)" in exports._hits_text(mixed[0].raw_event["rule_hits"])


def test_a_failed_root_console_login_is_an_attempt():
    alerts, _, _ = ah.run_hunt_on_events([ev("ConsoleLogin", "root", error="Failed authentication", root=True)], min_windows=999)
    assert alerts[0].title == "Attempted (refused): Root account console login" and alerts[0].severity == "high"


def test_merging_an_attempt_with_a_later_success_reports_the_success():
    events = [ev("CreateAccessKey", minute=0, error="AccessDenied"), ev("CreateAccessKey", minute=6)]
    alerts, _, _ = ah.run_hunt_on_events(events, min_windows=999)
    assert len(alerts) == 1 and alerts[0].title == "New access key created" and alerts[0].severity == "high"
    hit = alerts[0].raw_event["rule_hits"][0]
    assert (hit["succeeded"], hit["refused"], hit["outcome"]) == (1, 1, "mixed")


def test_refused_privilege_changes_are_evidence_of_an_attempt_only():
    w = ah.build_windows([ev("AttachUserPolicy", error="AccessDenied")])[0]
    assert w["privilege_events"] == 1 and w["privilege_ok"] == 0
    assert "attempted identity or permission changes, all 1 refused" in ah._evidence(w)


@pytest.mark.parametrize("reader", ["cloudtrail", "file"])
def test_a_failed_console_login_with_no_error_code_is_recognised(reader):
    rec = {"eventName": "ConsoleLogin", "eventTime": "2026-11-01T09:00:00Z", "eventID": "1",
           "userIdentity": {"type": "Root", "arn": "arn:aws:iam::1:root"}, "errorMessage": "Failed authentication",
           "responseElements": {"ConsoleLogin": "Failure"}}
    if reader == "file":
        event, _ = ingest.normalize_record(rec)
    else:
        import json
        event = log_sources.normalize_cloudtrail({"CloudTrailEvent": json.dumps(rec), "EventTime": T0, "EventName": "ConsoleLogin"})
    assert event["error"] == "Failed authentication"
    rec["responseElements"] = {"ConsoleLogin": "Success"}
    assert log_sources.console_login_failure(rec) is None


# ---------------- 3. Step timing

def test_timing_step_reports_wall_cpu_gc_and_memory():
    import io
    out = io.StringIO()
    with timing.step("demo", out):
        sum(range(1000))
    line = out.getvalue()
    for part in ("[timing] demo: wall", "cpu", "gc", "rss", "tracked objects"):
        assert part in line


def test_timing_flags_a_paused_machine(monkeypatch):
    import io
    clock = iter([1000.0, 1000.0 + 3600.0])
    monkeypatch.setattr(timing.time, "time", lambda: next(clock))
    out = io.StringIO()
    with timing.step("paused", out):
        pass
    assert "machine paused 3600s" in out.getvalue()


def test_all_events_export_reports_progress(monkeypatch, capsys):
    monkeypatch.setattr(exports, "PROGRESS_EVERY", 2)
    ingest.spool_events("P", [ev("ListUsers", second=i) for i in range(5)])
    _, n = exports.write_all_events_csv("P", [])
    assert n == 5 and capsys.readouterr().err.count("all-events CSV P:") == 2


# ---------------- 4. High priority needs a service in the inventory

def _scored(applicability, relevance=0.7):
    s = ti.ScoredAdvisory("A", "t", "AlienVault OTX", "-", relevance, [])
    s.applicability = applicability
    return s


def test_naming_a_cloud_no_longer_reaches_high_priority():
    assert ti.HIGH_APPLICABILITY == 0.8
    assert not ti.is_high(_scored(0.6)) and ti.is_high(_scored(0.6), ti.HIGH_APPLICABILITY_V18)
    assert ti.is_high(_scored(0.8)) and ti.is_high(_scored(1.0)) and not ti.is_high(_scored(1.0, 0.59))


def test_a_campaign_that_only_names_azure_is_not_high_priority():
    adv = {"advisory_id": "OTX:1", "title": "Phishing campaign", "source": "AlienVault OTX", "mitre_technique": "-",
           "text": "Phishing pages hosted on Azure steal bank logins from customers across the region every week."}
    stack = {"clouds": {"Azure", "AWS"}, "services": {"AWS": {"S3"}, "Azure": set()}}
    scored = ti.prioritise(ti.score_advisories("phishing bank logins Azure", [adv]), [adv], stack)
    assert scored[0].applicability == 0.6 and not ti.is_high(scored[0])


# ---------------- 5. Azure probes and vocabulary decoys

def _descs():
    from fixtures import sample_facts
    out = {}
    for cloud in ("AWS", "GCP", "Azure"):
        for f in cs.EVALUATORS[cloud](sample_facts(cloud)):
            out.setdefault(f.control_id, []).append(f.description)
    return out


def test_every_probe_set_is_clean_on_all_three_clouds():
    assert probes.vocabulary_problems(_descs()) == []
    assert {c for c in probes.PROBES if c.startswith("AZ")} == {"AZ-NET-01", "AZ-NET-02", "AZ-NET-03", "AZ-STO-01", "AZ-STO-02",
                                                                "AZ-STO-04", "AZ-LOG-01", "AZ-SVC-01"}
    assert set(probes.PARAPHRASES) == set(probes.PROBES) and len(probes.VOCAB_DECOYS) == 10


def test_paraphrase_check_uses_the_azure_prefix_the_profile_adds():
    assert "azure" in probes.control_vocabulary("AZ-NET-01")


def test_the_checker_catches_a_vocabulary_decoy_that_names_a_cloud(monkeypatch):
    monkeypatch.setattr(probes, "VOCAB_DECOYS", [{"title": "AWS password leak", "text": "A password left in AWS storage."}])
    assert any("names a cloud provider" in p for p in probes.vocabulary_problems(_descs()))


def test_azure_failures_get_probes_and_vocab_decoys_are_scored_separately():
    findings = [{"cloud": "Azure", "control_id": "AZ-NET-01", "description": "Network Security Group allows SSH from the internet",
                 "status": "fail", "severity": "critical"}]
    built = probes.build_probes(findings)
    kinds = [p["kind"] for p in built]
    assert kinds.count("relevant") == 2 and kinds.count("decoy") == 10 and kinds.count("decoy-vocab") == 10
    scored = [ti.ScoredAdvisory(f"r{i}", "t", "x", "-", 0.5, [], text_score=0.5, similarity=0.5) for i in range(4)]
    for p in built:
        v = 0.9 if p["kind"] == "relevant" else 0.0 if p["kind"] == "decoy" else 0.7
        s = ti.ScoredAdvisory(p["advisory_id"], "t", "PROBE", "-", v, [], text_score=v, similarity=v)
        s.extra["matched_finding"] = "Azure: Network Security Group allows SSH from the internet"
        scored.append(s)
    out = probes.evaluate(scored, built, "e", probes.statement_controls(findings))
    lex = next(s for s in out["summary"] if s["probe_set"] == "lexical")
    assert lex["auc_relevant_vs_decoy"] == 1.0 and lex["auc_vs_vocab_decoys"] == 1.0 and lex["vocab_decoys"] == 10
    assert lex["median_vocab_decoy_text_rank"] == 1 and lex["own_control_accuracy"] == 1.0
    assert set(probes.SUMMARY_FIELDS) >= {"auc_vs_vocab_decoys", "auc_vs_vocab_ci_low", "median_vocab_decoy_text_rank"}

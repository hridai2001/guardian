"""
GUARDIAN -- labelled activity simulator with reference labels.

Generates days of realistic cloud audit activity (people working office hours, a CI pipeline, a nightly
backup job) and injects known attack scenarios. The events use exactly the same shape as the real log
readers, so they pass through the real windowing, Isolation Forest, LSTM and rules. Because the injected
scenarios are known, detection can be measured (recall, precision) on this data.

Everything produced here is SIMULATED and is labelled so everywhere it is shown. It demonstrates and tests the
detection logic; it says nothing about real-world accuracy.
"""

import random
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Tuple

from modules import auth

AWS_NORMAL = ["ListBuckets", "DescribeInstances", "DescribeSecurityGroups", "GetAccountSummary",
              "ListUsers", "DescribeVpcs", "ListRoles", "GetCallerIdentity"]
GCP_NORMAL = ["storage.buckets.list", "compute.instances.list", "iam.serviceAccounts.list",
              "cloudresourcemanager.projects.get", "logging.sinks.list", "storage.objects.list"]
HUMANS = {"alice": "203.0.113.11", "bob": "203.0.113.12", "carol": "203.0.113.13"}
ATTACKER_IPS = ["185.220.101.45", "185.220.101.47", "45.155.205.233"]


def _ev(t, actor, name, ip, cloud, region="ap-southeast-1", error=None, root=False):
    svc = "signin.amazonaws.com" if name == "ConsoleLogin" else ("iam.amazonaws.com" if cloud == "AWS" else "googleapis.com")
    return {"time": t, "actor": actor, "ip": ip, "region": region, "name": name, "service": svc,
            "error": error, "root": root, "raw": {"eventName": name, "simulated": True, "sourceIPAddress": ip}}


@auth.requires("simulate")
def simulate(cloud: str = "AWS", days: int = 5, seed: int = 7) -> Tuple[List[dict], List[dict]]:
    """Returns (events, ground_truth). ground_truth items: scenario, actor, technique, start, end."""
    # Reviewed: a fixed seed makes simulated activity repeatable; nothing secret.
    rng = random.Random(seed)  # nosec B311
    names = AWS_NORMAL if cloud == "AWS" else GCP_NORMAL
    actor_name = (lambda a: a) if cloud == "AWS" else (lambda a: f"{a}@example.com")
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(days=days)
    events: List[dict] = []

    day = start.replace(hour=0)
    while day < end:
        if day.weekday() < 5:                                   # office hours in UTC+4 = 04:00 to 14:00 UTC
            for person, ip in HUMANS.items():
                t = day.replace(hour=4, minute=rng.randint(0, 40))
                if cloud == "AWS":
                    events.append(_ev(t, actor_name(person), "ConsoleLogin", ip, cloud))
                while t.hour < 14:
                    for _ in range(rng.randint(1, 5)):
                        events.append(_ev(t + timedelta(seconds=rng.randint(0, 120)), actor_name(person),
                                          rng.choice(names), ip, cloud))
                    t += timedelta(minutes=rng.randint(12, 40))
        t = day.replace(hour=0, minute=0)                       # CI pipeline every 30 minutes, all day
        while t < day + timedelta(days=1):
            for n in names[:3]:
                events.append(_ev(t, "ci-pipeline", n, "198.51.100.20", cloud))
            t += timedelta(minutes=30)
        events.append(_ev(day.replace(hour=2, minute=5), "backup-job", names[0], "198.51.100.21", cloud))
        day += timedelta(days=1)

    truth: List[dict] = []

    def scenario(name, actor, technique, offset_hours, build):
        t0 = end - timedelta(hours=offset_hours)
        evs = build(t0)
        events.extend(evs)
        truth.append({"scenario": name, "actor": actor, "technique": technique,
                      "start": min(e["time"] for e in evs), "end": max(e["time"] for e in evs)})

    A = actor_name
    atk = ATTACKER_IPS
    login = "ConsoleLogin" if cloud == "AWS" else "login.failed"
    scenario("Credential stuffing", A("admin"), "T1110", 70,
             lambda t: [_ev(t + timedelta(seconds=4 * i), A("admin"), login, atk[0], cloud,
                            error="Failed authentication" if cloud == "AWS" else "code 16") for i in range(40)])
    scenario("Root account login from unknown IP", A("root"), "T1078.004", 52,
             lambda t: [_ev(t, A("root"), "ConsoleLogin", atk[1], cloud, root=True)])
    chain = (["CreateAccessKey", "AttachUserPolicy", "CreateUser", "CreateLoginProfile"] if cloud == "AWS"
             else ["google.iam.admin.v1.CreateServiceAccountKey", "SetIamPolicy", "google.iam.admin.v1.CreateServiceAccount"])
    scenario("Privilege escalation chain", A("bob"), "T1098", 40,
             lambda t: [_ev(t + timedelta(seconds=40 * i), A("bob"), n, atk[2], cloud) for i, n in enumerate(chain)])
    tamper = ["StopLogging", "DeleteTrail"] if cloud == "AWS" else ["google.logging.v2.ConfigServiceV2.DeleteSink"]
    scenario("Audit log tampering", A("bob"), "T1562.008", 36,
             lambda t: [_ev(t + timedelta(seconds=30 * i), A("bob"), n, atk[2], cloud) for i, n in enumerate(tamper)])
    scenario("Storage discovery burst", A("carol"), "T1619", 28,
             lambda t: [_ev(t + timedelta(seconds=2 * i), A("carol"),
                            "ListObjects" if cloud == "AWS" else "storage.objects.list", HUMANS["carol"], cloud)
                        for i in range(140)])
    regions = ["us-east-1", "eu-west-1", "sa-east-1", "af-south-1", "ap-northeast-1"]
    scenario("Activity across many regions", A("alice"), "T1535", 20,
             lambda t: [_ev(t + timedelta(seconds=30 * i), actor_name("alice"), rng.choice(names), "45.155.205.233",
                            cloud, region=r) for i, r in enumerate(regions * 2)])
    expose = ["PutBucketPolicy", "DeletePublicAccessBlock"] if cloud == "AWS" else ["storage.setIamPermissions"]
    scenario("Storage exposed to the internet", A("dave"), "T1537", 12,
             lambda t: [_ev(t + timedelta(seconds=25 * i), actor_name("dave"), n, "203.0.113.99", cloud)
                        for i, n in enumerate(expose)])
    events.sort(key=lambda e: e["time"])
    return events, truth


def evaluate(alerts: list, truth: List[dict], slack_minutes: int = 6) -> Dict:
    """Matches alerts to injected scenarios by actor and time. Alerts matching nothing are false positives."""
    slack = timedelta(minutes=slack_minutes)

    def when(a):
        raw = a.raw_event if hasattr(a, "raw_event") else a["raw_event"]
        return datetime.strptime(raw["window_start_utc"], "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)

    def actor(a):
        return a.actor if hasattr(a, "actor") else a["actor"]

    def by(a):
        return a.triggered_by if hasattr(a, "triggered_by") else a["triggered_by"]

    rows, matched = [], set()
    for sc in truth:
        hits = [i for i, a in enumerate(alerts)
                if actor(a) == sc["actor"] and sc["start"] - slack <= when(a) <= sc["end"] + slack]
        matched.update(hits)
        rows.append({"scenario": sc["scenario"], "actor": sc["actor"], "technique": sc["technique"],
                     "detected": bool(hits),
                     "detected_by": sorted({m.strip() for i in hits for m in by(alerts[i]).split("+")})})
    fp = len(alerts) - len(matched)
    tp = sum(1 for r in rows if r["detected"])
    return {"scenarios": rows, "detected": tp, "total": len(truth),
            "recall": round(tp / len(truth), 2) if truth else 0.0,
            "alerts": len(alerts), "false_positive_alerts": fp,
            "precision": round(len(matched) / len(alerts), 2) if alerts else 0.0}

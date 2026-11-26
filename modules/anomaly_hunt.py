"""
GUARDIAN -- Pillar 3: behavioural threat hunting.

Real events are grouped into 5-minute windows per actor, turned into behavioural
features, and scored by an Isolation Forest fitted on the account's own history
(unsupervised, no labels needed). An optional LSTM (modules/lstm_detector.py) adds a
sequence-aware second opinion. A small set of high-confidence rules (logging
stopped, root use, new access keys, policy changes) runs alongside the model, and
so do three evidence rules that alert without any model flag (a volume burst, a
failed-call burst, and a new identity whose first activity is a burst). Every alert
states which of these triggered it, lists every rule that hit, and lists every write
call in its windows with the call's target. Techniques are mapped to MITRE ATT&CK for
cloud. The same code hunts AWS CloudTrail, GCP Cloud Audit Logs and the Azure Activity Log.

Version 21:
  - The burst evidence rules also look at every 5-minute span of an actor's calls, not only at the fixed windows. In
    v20 a burst of 150 calls split 62 / 88 across a window boundary and no window reached 100 calls (W5). A fixed
    window that qualified before still qualifies; the thresholds are unchanged.
  - Expected administrators (W3): an "IAM policy changed" hit by an identity listed in
    data/expected_administrators.txt is labelled "(expected administrator)" and drops one severity step, like
    "Attempted (refused)". Every other identity keeps full severity. An identity allowlist cannot tell the
    administrator from someone using the administrator's stolen credentials; it only lowers noise from known activity.
"""

import json
import time
from collections import Counter
from pathlib import Path
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest

WINDOW_SECONDS = 300
BUSINESS_HOURS = (8, 18)
FEATURES = ["event_count", "distinct_events", "distinct_regions", "distinct_ips",
            "new_ip", "off_hours", "privilege_events", "error_events", "root_used",
            "count_ratio", "novel_events", "error_ratio"]
MIN_HISTORY = 5          # an actor needs this many earlier windows before "new" things count as unusual
# Isolation Forest decision scores below 0 are outliers. A model-only alert whose score is within this margin of
# the boundary is a coin-toss call, so it is rated low whatever its evidence says. Tunable; every export keeps the
# raw score so the choice can be checked.
BORDERLINE_MARGIN = 0.02
PRIV_TOKENS = ("accesskey", "loginprofile", "userpolicy", "rolepolicy", "grouppolicy",
               "policyversion", "setiampolicy", "setiampermissions", "createuser", "createrole", "addusertogroup",
               "createserviceaccountkey", "roleassignments/write", "roledefinitions/write")
DISCOVERY_PREFIXES = ("list", "describe", "get", "lookup", "search")
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
TRIGGER_ORDER = ("rule", "evidence rule", "isolation forest", "lstm")   # one spelling for each combination in the exports

# last path segment of the event name, lower-case -> (technique, severity, title)
RULES = {
    "stoplogging": ("T1562.008", "critical", "CloudTrail logging stopped"),
    "deletetrail": ("T1562.008", "critical", "CloudTrail trail deleted"),
    "deletesink": ("T1562.008", "critical", "Log sink deleted"),
    "updatetrail": ("T1562.008", "medium", "CloudTrail configuration changed"),
    "createaccesskey": ("T1098.001", "high", "New access key created"),
    "createserviceaccountkey": ("T1098.001", "high", "Service account key created"),
    "attachuserpolicy": ("T1098", "high", "IAM policy attached to a user"),
    "attachrolepolicy": ("T1098", "high", "IAM policy attached to a role"),
    "putuserpolicy": ("T1098", "high", "Inline user policy written"),
    "putrolepolicy": ("T1098", "high", "Inline role policy written"),
    "createpolicyversion": ("T1098", "high", "IAM policy version created"),
    "setiampolicy": ("T1098", "high", "IAM policy changed"),
    "setiampermissions": ("T1537", "medium", "Storage sharing configuration changed"),
    "createloginprofile": ("T1098", "high", "Console password set for a user"),
    "putbucketacl": ("T1537", "medium", "Storage sharing configuration changed"),
    "putbucketpolicy": ("T1537", "medium", "Storage sharing configuration changed"),
    "deletepublicaccessblock": ("T1537", "high", "Public access block removed"),
    "putpublicaccessblock": ("T1537", "medium", "Public access block changed"),
    # Azure Activity Log: the last two path segments of the operation name, lower-case
    "diagnosticsettings/delete": ("T1562.008", "critical", "Azure diagnostic setting deleted"),
    "diagnosticsettings/write": ("T1562.008", "medium", "Azure diagnostic setting changed"),
    "roleassignments/write": ("T1098", "high", "Azure role assignment created"),
    "roleassignments/delete": ("T1098", "medium", "Azure role assignment removed"),
    "roledefinitions/write": ("T1098", "high", "Azure role definition changed"),
    "listkeys/action": ("T1552", "high", "Azure storage account keys listed"),
    "securityrules/write": ("T1562.007", "medium", "Azure network security rule changed"),
    "networksecuritygroups/write": ("T1562.007", "medium", "Azure network security group changed"),
    "policyassignments/delete": ("T1562", "high", "Azure policy assignment deleted"),
    "runcommand/action": ("T1651", "high", "Azure VM run command used"),
}

# Evidence rules: alert without any model flag. Thresholds are design choices fixed before the version 18 runs (the
# 100 calls and 10x come from the v17 review), not tuned on results; each alert's features let them be checked.
VOLUME_BURST_CALLS, VOLUME_BURST_RATIO = 100, 10
FAILED_BURST_CALLS, FAILED_BURST_RATIO = 10, 0.5
FIRST_BURST_CALLS = 30

# Expected administrators (version 21, W3). One identity per line; "#" starts a comment; matched case-insensitively
# against the event's actor. Kept in data/ (never committed) because it holds a personal account name. A missing file
# means an empty list, which behaves exactly as version 20.
EXPECTED_ADMINS_FILE = Path(__file__).resolve().parent.parent / "data" / "expected_administrators.txt"
EXPECTED_ADMIN_RULES = frozenset({"IAM policy changed"})
EXPECTED_ADMIN_SUFFIX = " (expected administrator)"


def load_expected_administrators(path=None) -> frozenset:
    path = Path(path) if path else EXPECTED_ADMINS_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return frozenset()
    return frozenset(line.split("#", 1)[0].strip().lower() for line in text.splitlines()
                     if line.split("#", 1)[0].strip())


@dataclass
class AnomalyEvent:
    title: str
    detail: str
    mitre_technique: str
    anomaly_score: float
    severity: str
    raw_event: Dict[str, Any]
    src_ip: Optional[str] = None
    actor: str = ""
    triggered_by: str = "model"


def _local_hour(dt: datetime, tz_name: str) -> int:
    try:
        from zoneinfo import ZoneInfo
        return dt.astimezone(ZoneInfo(tz_name)).hour
    except Exception:
        return dt.astimezone(timezone.utc).hour


def _short(name: str) -> str:
    """The short form of an event name. Azure operations are paths (Microsoft.Authorization/roleAssignments/write), and
    their last two segments say what was done; AWS names have no dot and GCP names end in the method."""
    if "/" in name:
        return "/".join(name.split("/")[-2:])
    return name.rsplit(".", 1)[-1]


def build_windows(events: List[dict], tz_name: str = "Asia/Dubai") -> List[dict]:
    ordered = sorted(events, key=lambda e: e["time"])
    seen_ips: Dict[str, set] = {}
    seen_names: Dict[str, set] = {}
    ip_uses: Dict[str, Counter] = {}
    n_prior: Dict[str, int] = {}
    buckets: Dict[Tuple[str, int], List[dict]] = {}
    for e in ordered:
        buckets.setdefault((e["actor"], int(e["time"].timestamp()) // WINDOW_SECONDS), []).append(e)
    per_actor_counts: Dict[str, List[int]] = {}
    for (actor, _), evs in buckets.items():
        per_actor_counts.setdefault(actor, []).append(len(evs))
    typical = {a: float(np.median(c)) for a, c in per_actor_counts.items()}
    windows = []
    for (actor, slot), evs in sorted(buckets.items(), key=lambda kv: kv[0][1]):
        prior_ips = seen_ips.setdefault(actor, set())
        prior_names = seen_names.setdefault(actor, set())
        history = n_prior.get(actor, 0)
        ips = {e["ip"] for e in evs if e["ip"]}
        names = [_short(e["name"]) for e in evs]
        off = sum(1 for e in evs if not BUSINESS_HOURS[0] <= _local_hour(e["time"], tz_name) < BUSINESS_HOURS[1])
        errors = sum(1 for e in evs if e["error"])
        known = history >= MIN_HISTORY
        w = {
            "actor": actor, "start": slot * WINDOW_SECONDS, "events": evs, "names": names, "history": history,
            "known_ips": ([ip for ip, _ in ip_uses.get(actor, Counter()).most_common(10)]
                          if (known and ips - prior_ips) else []),
            "event_count": len(evs), "distinct_events": len(set(names)),
            "distinct_regions": len({e["region"] for e in evs if e["region"]}),
            "distinct_ips": len(ips),
            "new_ip": 1 if (known and ips - prior_ips) else 0,
            "off_hours": round(off / len(evs), 2),
            # write calls only: ListAccessKeys or GetLoginProfile read identity settings, they do not change them
            # (version 16 counted such reads, so browsing the IAM console looked like "identity or permission changes")
            "privilege_events": sum(1 for e, n in zip(evs, names)
                                    if not _is_read(e) and any(t in n.lower() for t in PRIV_TOKENS)),
            # not a model feature: the privilege writes that were NOT refused (version 19)
            "privilege_ok": sum(1 for e, n in zip(evs, names)
                                if not _is_read(e) and not e["error"] and any(t in n.lower() for t in PRIV_TOKENS)),
            "error_events": errors, "error_ratio": round(errors / len(evs), 2),
            "root_used": 1 if any(e["root"] for e in evs) else 0,
            "count_ratio": round(len(evs) / max(typical[actor], 1.0), 2),
            "novel_events": len(set(names) - prior_names) if known else 0,
        }
        prior_ips |= ips
        ip_uses.setdefault(actor, Counter()).update(e["ip"] for e in evs if e["ip"])
        prior_names |= set(names)
        n_prior[actor] = history + 1
        windows.append(w)
    _attach_span_bursts(ordered, windows, typical)
    return windows


def _greedy_spans(ts: List[float], qualifies) -> List[Tuple[int, int]]:
    """Non-overlapping spans [i, j) of one actor's sorted call times, each at most 5 minutes long (ts[j-1] < ts[i] + 300),
    taken greedily from the earliest start whose span qualifies."""
    out, i, j, n = [], 0, 0, len(ts)
    while i < n:
        j = max(j, i)
        while j < n and ts[j] < ts[i] + WINDOW_SECONDS:
            j += 1
        if qualifies(i, j):
            out.append((i, j))
            i = j
        else:
            i += 1
    return out


def _attach_span_bursts(ordered: List[dict], windows: List[dict], typical: Dict[str, float]) -> None:
    """W5 (version 21): find bursts in any 5-minute span of an actor's calls, not only in the fixed windows, and attach
    each to the window holding most of its calls (ties: the earliest), with every window it touches. Uses the same
    thresholds as the fixed-window rules."""
    by_win = {(w["actor"], w["start"] // WINDOW_SECONDS): w for w in windows}
    per_actor: Dict[str, List[dict]] = {}
    for e in ordered:
        per_actor.setdefault(e["actor"], []).append(e)
    for actor, evs in per_actor.items():
        ts = [e["time"].timestamp() for e in evs]
        bad = [0]
        for e in evs:
            bad.append(bad[-1] + (1 if e["error"] else 0))
        norm = max(typical.get(actor, 1.0), 1.0)

        def hist(i):
            w = by_win.get((actor, int(ts[i]) // WINDOW_SECONDS))
            return w["history"] if w else MIN_HISTORY
        tests = {
            "volume": lambda i, j: j - i >= VOLUME_BURST_CALLS and (j - i) / norm >= VOLUME_BURST_RATIO,
            "failed": lambda i, j: bad[j] - bad[i] >= FAILED_BURST_CALLS and (bad[j] - bad[i]) / (j - i) >= FAILED_BURST_RATIO,
            "first": lambda i, j: j - i >= FIRST_BURST_CALLS and hist(i) < MIN_HISTORY,
        }
        for kind, ok in tests.items():
            for i, j in _greedy_spans(ts, ok):
                slots = Counter(int(t) // WINDOW_SECONDS for t in ts[i:j])
                home = min(slots, key=lambda s: (-slots[s], s))
                w = by_win.get((actor, home))
                if w is None:
                    continue
                w.setdefault("span_bursts", {})[kind] = {
                    "calls": j - i, "errors": bad[j] - bad[i], "ratio": round((j - i) / norm, 2),
                    "start": ts[i], "last": ts[j - 1], "slots": sorted(s * WINDOW_SECONDS for s in slots)}


def _evidence(w: dict) -> List[str]:
    """Interpretable reasons a window is worth an analyst's time. Models alone never raise an alert."""
    why = []
    if w["event_count"] >= 15 and w["count_ratio"] >= 6:
        why.append(f"{w['event_count']} events, {w['count_ratio']:.0f}x this actor's normal volume")
    if w["history"] < MIN_HISTORY and w["event_count"] >= 30:
        why.append(f"first activity from this identity is a burst of {w['event_count']} calls")
    if w["error_events"] >= 5 and w["error_ratio"] >= 0.5:
        why.append(f"{w['error_events']} failed or denied calls")
    if w["new_ip"]:
        why.append("source IP never seen for this actor")
    if w["novel_events"] >= 2:
        why.append(f"{w['novel_events']} kinds of action this actor has never done")
    if w["distinct_regions"] >= 3 and w["history"] >= MIN_HISTORY:
        why.append(f"activity in {w['distinct_regions']} regions at once")
    if w["privilege_events"]:
        refused = w["privilege_events"] - w.get("privilege_ok", w["privilege_events"])
        if refused == w["privilege_events"]:
            why.append(f"attempted identity or permission changes, all {refused} refused")
        else:
            why.append("identity or permission changes" + (f" ({refused} more refused)" if refused else ""))
    if w["root_used"]:
        why.append("root account used")
    return why


SEV_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "low"}


def _hit(rule: str, technique: str, severity: str, event: str, ok: int, refused: int,
         expected_admin: bool = False) -> dict:
    """One rule hit. When every matching call was refused (an error code, GCP status code, Azure 'Failed', or a failed
    console login), the hit is an attempt: its title says so and its severity drops one step (version 19). Version 18
    reported a refused CreateServiceAccountKey (GCP code 9) as 'Service account key created'.
    Version 21 (W3): an EXPECTED_ADMIN_RULES hit by an expected administrator is labelled so and drops one step too; the
    two are independent, so a refused attempt by an expected administrator drops two steps."""
    attempt = ok == 0 and refused > 0
    admin = bool(expected_admin) and rule in EXPECTED_ADMIN_RULES
    label = rule + EXPECTED_ADMIN_SUFFIX if admin else rule
    sev = SEV_DOWN[severity] if attempt else severity
    sev = SEV_DOWN[sev] if admin else sev
    return {"rule": f"Attempted (refused): {label}" if attempt else label, "base_rule": rule, "base_severity": severity,
            "kind": "rule", "technique": technique, "expected_admin": admin,
            "severity": sev, "event": event, "count": ok + refused,
            "succeeded": ok, "refused": refused, "outcome": "refused" if attempt else "mixed" if refused else "succeeded"}


def _rule_hits(w: dict, admins: frozenset = frozenset()) -> List[dict]:
    """Every high-confidence rule that hit in this window, most severe first, with how many matching calls succeeded and
    how many were refused. admins: expected administrators (lower-case), see _hit."""
    tally: Dict[str, List[int]] = {}
    for e, n in zip(w["events"], w["names"]):
        if n.lower() in RULES:
            tally.setdefault(n, [0, 0])[1 if e["error"] else 0] += 1
    admin = str(w["actor"]).strip().lower() in admins
    hits = [_hit(RULES[n.lower()][2], RULES[n.lower()][0], RULES[n.lower()][1], n, ok, bad, admin)
            for n, (ok, bad) in tally.items()]
    if w["root_used"]:
        login = "ConsoleLogin" in w["names"]
        mine = [e for e in w["events"] if e["root"] and (not login or _short(e["name"]) == "ConsoleLogin")]
        hits.append(_hit("Root account console login" if login else "Root account API activity", "T1078.004",
                         "critical" if login else "high", "ConsoleLogin" if login else "root activity",
                         sum(1 for e in mine if not e["error"]), sum(1 for e in mine if e["error"])))
    return sorted(hits, key=lambda h: (SEV_RANK[h["severity"]], h["rule"]))


def _rule_hit(w: dict, admins: frozenset = frozenset()):
    """(technique, severity, title) of the most severe rule hit, or None."""
    hits = _rule_hits(w, admins)
    return (hits[0]["technique"], hits[0]["severity"], hits[0]["rule"]) if hits else None


def _evidence_rules(w: dict) -> List[dict]:
    """Rules that alert on evidence alone, with no model flag. Labelled "evidence rule" in triggered_by."""
    hits = []
    spans = w.get("span_bursts", {})
    fixed = {"volume": w["event_count"] >= VOLUME_BURST_CALLS and w["count_ratio"] >= VOLUME_BURST_RATIO,
             "failed": w["error_events"] >= FAILED_BURST_CALLS and w["error_ratio"] >= FAILED_BURST_RATIO,
             "first": w["history"] < MIN_HISTORY and w["event_count"] >= FIRST_BURST_CALLS}
    for kind, rule, tech in (("volume", "Evidence rule: volume burst", None),
                             ("failed", "Evidence rule: failed-call burst", "T1526"),
                             ("first", "Evidence rule: new identity starts with a burst", "T1078.004")):
        span = spans.get(kind)
        span_n = (span["errors"] if kind == "failed" else span["calls"]) if span else -1
        fixed_n = w["error_events"] if kind == "failed" else w["event_count"]
        if not (fixed[kind] or span):
            continue
        tech = tech or _classify(w)[0]
        if span and (not fixed[kind] or span_n > fixed_n):
            when = (datetime.fromtimestamp(span["start"], tz=timezone.utc).strftime("%H:%M:%S") + "-" +
                    datetime.fromtimestamp(span["last"], tz=timezone.utc).strftime("%H:%M:%S UTC"))
            across = f", across {len(span['slots'])} windows" if len(span["slots"]) > 1 else ""
            reason = {"volume": f"{span['calls']} calls within 5 minutes ({when}{across}), "
                                f"{span['ratio']:.0f}x this actor's normal volume",
                      "failed": f"{span['errors']} failed calls of {span['calls']} within 5 minutes ({when}{across})",
                      "first": f"first activity from this identity is a burst of {span['calls']} calls within 5 minutes "
                               f"({when}{across})"}[kind]
            hits.append({"rule": rule, "technique": tech, "reason": reason, "count": span["calls"],
                         "sliding": True, "slots": span["slots"]})
        else:
            reason = {"volume": f"{w['event_count']} calls, {w['count_ratio']:.0f}x this actor's normal volume",
                      "failed": f"{w['error_events']} failed calls, {w['error_ratio']:.0%} of this window",
                      "first": f"first activity from this identity is a burst of {w['event_count']} calls"}[kind]
            hits.append({"rule": rule, "technique": tech, "reason": reason, "count": w["event_count"],
                         "sliding": False, "slots": [w["start"]]})
    return [{**h, "kind": "evidence rule", "severity": "medium", "event": ""} for h in hits]


# Fields of a request that name what it acts on. A fixed list, so no other request value (which could be a secret)
# reaches an alert.
TARGET_KEYS = ("userName", "roleName", "groupName", "policyArn", "policyName", "bucketName", "trailName", "name",
               "functionName", "instanceId", "groupId", "snapshotId", "volumeId", "imageId", "keyId", "accessKeyId",
               "serviceAccountId", "instanceProfileName", "topicArn", "queueUrl", "tableName")


def call_target(e: dict) -> str:
    """What a call acted on: AWS request parameters or resources, GCP resourceName, Azure resourceId."""
    raw = e.get("raw")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return ""
    if not isinstance(raw, dict):
        return ""
    proto = raw.get("protoPayload")
    if isinstance(proto, dict):
        return str(proto.get("resourceName") or "")
    if raw.get("resource_id") or raw.get("resourceId"):
        return str(raw.get("resource_id") or raw.get("resourceId"))
    req = raw.get("requestParameters")
    bits = []
    if isinstance(req, dict):
        bits = [f"{k}={req[k]}" for k in TARGET_KEYS if isinstance(req.get(k), (str, int))]
        items = (req.get("instancesSet") or {}).get("items") if isinstance(req.get("instancesSet"), dict) else None
        if isinstance(items, list):
            bits += [f"instanceId={i['instanceId']}" for i in items if isinstance(i, dict) and i.get("instanceId")]
    if not bits and isinstance(raw.get("resources"), list):
        bits = [str(r.get("ARN")) for r in raw["resources"] if isinstance(r, dict) and r.get("ARN")]
    return ", ".join(bits)


def _write_calls(w: dict) -> List[dict]:
    """Every write call in the window, with its target."""
    return [{"time": e["time"].strftime("%Y-%m-%d %H:%M:%S UTC"), "event": e["name"], "target": call_target(e),
             "error": e["error"] or ""} for e in w["events"] if not _is_read(e)]


def _classify(w: dict):
    names = [n.lower() for n in w["names"]]
    disc = sum(1 for n in names if n.startswith(DISCOVERY_PREFIXES))
    if names and disc / len(names) >= 0.8 and w["event_count"] >= 10:
        tech = "T1619" if any("listbuckets" in n or "listobjects" in n for n in names) else "T1580"
        return tech, "Burst of cloud discovery calls"
    if w["error_events"] >= 5:
        return "T1526", "Repeated denied API calls"
    if w["new_ip"]:
        return "T1078.004", "Activity from a previously unseen source IP"
    if w["distinct_regions"] >= 3:
        return "T1535", "Activity spread across many regions"
    return "T1078.004", "Unusual activity pattern"


def same_provider_review(alert: dict, reps: Dict[str, dict]):
    """For a 'previously unseen source IP' alert: if AbuseIPDB reports the new address on the same network
    provider (ISP) as an address this actor used before -- typical of a home connection that switches between
    IPv4 and IPv6, or gets a new dynamic address -- return (new_severity, extra_evidence). Otherwise None.
    reps maps IP -> AbuseIPDB result (score, isp, ...)."""
    raw = alert.get("raw_event") or {}
    new_ip, known = alert.get("src_ip"), raw.get("actor_known_ips") or []
    if not new_ip or not known or "source IP never seen for this actor" not in raw.get("evidence", []):
        return None
    rep = reps.get(new_ip)
    if not rep or not rep.get("isp") or rep.get("score", 0) >= 25:
        return None
    isp = rep["isp"].strip().lower()
    match = [ip for ip in known if (reps.get(ip) or {}).get("isp", "").strip().lower() == isp]
    if not match:
        return None
    return "low", (f"same network provider ({rep['isp']}) as {len(match)} address(es) this actor used before, "
                   f"and AbuseIPDB score {rep.get('score', 0)}%")


def _sanitize(raw) -> dict:
    if isinstance(raw, str):                      # events read from files keep their record as compact JSON text
        try:
            raw = json.loads(raw)
        except ValueError:
            return {}
    return {k: v for k, v in raw.items() if k not in ("responseElements", "additionalEventData", "claims", "authorization")}


def _sum_hits(a: List[dict], b: List[dict]) -> List[dict]:
    """Two rule-hit lists as one: the same rule on the same event adds up, and whether it was an attempt is decided again
    on the combined counts."""
    out: Dict[Tuple[str, str], dict] = {}
    for h in a + b:
        key = (h.get("base_rule", h["rule"]), h["event"])
        if key not in out:
            out[key] = dict(h)
        elif "base_rule" in h:
            prev = out[key]
            out[key] = _hit(h["base_rule"], h["technique"], h["base_severity"], h["event"],
                            prev.get("succeeded", 0) + h.get("succeeded", 0), prev.get("refused", 0) + h.get("refused", 0),
                            bool(h.get("expected_admin") or prev.get("expected_admin")))
        else:
            out[key] = {**out[key], "count": out[key]["count"] + h["count"]}
    return sorted(out.values(), key=lambda h: (SEV_RANK[h["severity"]], h["rule"]))


def _merge(alerts: List[AnomalyEvent], gap_seconds: int = 900) -> List[AnomalyEvent]:
    """Consecutive windows from the same actor with the same technique become one incident. Its rule hits, write
    calls and evidence are the union of those windows (before version 18 only the first window's evidence was kept)."""
    def start(a):
        return datetime.strptime(a.raw_event["window_start_utc"], "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
    out: List[AnomalyEvent] = []
    for a in sorted(alerts, key=lambda a: (a.actor, a.mitre_technique, start(a))):
        prev = out[-1] if out else None
        if prev and prev.actor == a.actor and prev.mitre_technique == a.mitre_technique and \
                (start(a) - start(prev)).total_seconds() <= gap_seconds + WINDOW_SECONDS:
            prev.raw_event["windows_merged"] = prev.raw_event.get("windows_merged", 1) + 1
            prev.raw_event["window_starts_epoch"] = sorted(set(prev.raw_event.get("window_starts_epoch", []))
                                                           | set(a.raw_event.get("window_starts_epoch", [])))
            if SEV_RANK[a.severity] < SEV_RANK[prev.severity]:
                prev.severity, prev.title = a.severity, a.title
            prev.anomaly_score = min(prev.anomaly_score, a.anomaly_score)
            both = set(prev.triggered_by.split(" + ")) | set(a.triggered_by.split(" + "))
            prev.triggered_by = " + ".join(t for t in TRIGGER_ORDER if t in both)
            prev.raw_event["triggered_by"] = prev.triggered_by.split(" + ")
            prev.raw_event["rule_hits"] = _sum_hits(prev.raw_event.get("rule_hits", []), a.raw_event.get("rule_hits", []))
            rule_hits = [h for h in prev.raw_event["rule_hits"] if h["kind"] == "rule"]
            if rule_hits and "rule" in prev.triggered_by.split(" + "):
                prev.title, prev.severity = rule_hits[0]["rule"], rule_hits[0]["severity"]
            prev.raw_event["write_calls"] = prev.raw_event.get("write_calls", []) + a.raw_event.get("write_calls", [])
            prev.raw_event["evidence"] = prev.raw_event.get("evidence", []) + \
                [x for x in a.raw_event.get("evidence", []) if x not in prev.raw_event.get("evidence", [])]
        else:
            out.append(a)
    return out


READ_PREFIXES = ("list", "describe", "get", "lookup", "generate", "search")
GUARDIAN_UA_TAG = "GUARDIAN/"        # same tag as modules.cloud_connectors.UA_TAG


# Other security scanners whose read-only calls would otherwise look like discovery bursts. They are recognised by
# the user agent their SDK sends (ScoutSuite: "Scout Suite/5.x" on GCP, "Scout-Suite/5.x" on AWS).
KNOWN_SCANNERS = {"ScoutSuite": ("scout suite", "scout-suite"), "Prowler": ("prowler",)}


def _is_read(e: dict) -> bool:
    name = _short(e["name"]).lower()
    if "/" in name:                     # Azure: .../read. A .../action such as listKeys can return secrets, so it is not
        return name.endswith("/read")
    return name.startswith(READ_PREFIXES)


def scanner_of(e: dict):
    """The name of a known scanning tool when a read-only call carries its user agent, else None."""
    if not _is_read(e):
        return None
    agent = (e.get("agent") or "").lower()
    return next((name for name, marks in KNOWN_SCANNERS.items() if any(m in agent for m in marks)), None)


COMPANION_SECONDS = 120
_UNLABELLED_RPC = ("grpc-python", "grpc-c/")


def scanner_companions(events: List[dict]) -> Dict[int, str]:
    """Read-only calls a known scanner made without naming itself. ScoutSuite's GCP monitoring and logging calls go
    over gRPC, whose user agent ("grpc-python/1.85 ...") carries no tool name, so the user-agent rule misses them
    (24 calls in the version 15 run, at exactly ScoutSuite's four run times). A read by the same identity, through
    an unlabelled gRPC client, within COMPANION_SECONDS of a call that does name the scanner, is attributed to that
    scanner run. Returns {index in events: scanner name}. GUARDIAN-tagged calls are never reattributed."""
    import bisect
    marks: Dict[Tuple[str, str], List[float]] = {}
    for e in events:
        tool = scanner_of(e)
        if tool:
            marks.setdefault((e["actor"], tool), []).append(e["time"].timestamp())
    for times in marks.values():
        times.sort()
    out = {}
    if not marks:
        return out
    for i, e in enumerate(events):
        agent = (e.get("agent") or "").lower()
        if not _is_read(e) or scanner_of(e) or GUARDIAN_UA_TAG.lower() in agent or not agent.startswith(_UNLABELLED_RPC):
            continue
        t = e["time"].timestamp()
        for (actor, tool), times in marks.items():
            if actor != e["actor"]:
                continue
            k = bisect.bisect_left(times, t)
            near = [times[j] for j in (k - 1, k) if 0 <= j < len(times)]
            if any(abs(t - x) <= COMPANION_SECONDS for x in near):
                out[i] = tool
                break
    return out


LAB_UA_TAG = "guardian-lab-activity/"   # tools/generate_lab_activity.py: analysed like anyone else, but labelled


def is_lab_activity(e: dict) -> bool:
    return LAB_UA_TAG in (e.get("agent") or "").lower()


def first_tagged_times(events: List[dict]) -> Dict[str, datetime]:
    """{actor: time of that actor's earliest GUARDIAN-tagged call in these events}."""
    out: Dict[str, datetime] = {}
    for e in events:
        if GUARDIAN_UA_TAG in (e.get("agent") or ""):
            if e["actor"] not in out or e["time"] < out[e["actor"]]:
                out[e["actor"]] = e["time"]
    return out


def is_guardian_read(e: dict, own_actors=(), tagged_since: Optional[Dict[str, datetime]] = None) -> bool:
    """A read-only call that GUARDIAN itself made. Either it carries the GUARDIAN user-agent tag (version 14 onwards,
    both clouds), or it is an untagged plain-SDK call (Boto3/Botocore, or an event stored without a user agent) by
    one of own_actors (the AWS scanner user) made BEFORE that identity's first tagged call in the look-back, i.e. a
    scan by GUARDIAN version 13 or earlier.

    Version 16 applied the untagged rule at any time, which also hid every other boto3 program using the scanner's
    keys: the lab activity script, and equally an attacker running a boto3-based tool such as Pacu with stolen
    scanner keys. Once GUARDIAN has tagged a call, an untagged call by the same identity cannot be GUARDIAN's. With
    no tagged call in the look-back at all, the untagged rule does not apply. Write calls are never set aside."""
    if not _is_read(e):
        return False
    agent = e.get("agent") or ""
    if GUARDIAN_UA_TAG in agent:
        return True
    if not own_actors or e["actor"] not in own_actors or tagged_since is None:
        return False
    since = tagged_since.get(e["actor"])
    plain_sdk = (not agent or agent.lower().lstrip("[").startswith(("boto3", "botocore"))) \
        and scanner_of(e) is None and not is_lab_activity(e)
    return plain_sdk and since is not None and e["time"] < since


def run_hunt_on_events(events: List[dict], tz_name: str = "Asia/Dubai", min_windows: int = 15,
                       use_lstm: bool = False, own_actors=(), set_aside_own: bool = False,
                       expected_admins: Optional[frozenset] = None):
    """Returns (alerts, note, stats).

    Decision rule: an alert needs (a) a high-confidence rule hit, or (b) an evidence rule (_evidence_rules), or (c) a
    model flag (Isolation Forest in its lowest 5 percent, or LSTM prediction error far above its usual level)
    CONFIRMED by at least one interpretable piece of evidence. This keeps the alert list short enough to read.

    Always set aside (and counted in the note): calls by AWS service-linked roles, which only AWS services can use.
    With set_aside_own (or when own_actors is given) also set aside: GUARDIAN's own read-only calls (recognised by
    the GUARDIAN user-agent tag, and for AWS by untagged plain-SDK reads from the scanner user made before its
    first tagged call, i.e. scans from before the tag existed) and read-only calls by known scanning tools such as ScoutSuite. Scanning makes hundreds
    of read calls, which would otherwise look like discovery bursts. Each group is counted separately. When there
    are too few windows for a statistical baseline, the high-confidence rules and evidence rules still run."""
    from modules import lstm_detector
    started = time.perf_counter()
    admins = load_expected_administrators() if expected_admins is None else \
        frozenset(str(a).strip().lower() for a in expected_admins)
    ignored, service_roles, tools = 0, 0, Counter()
    own = set(own_actors)
    kept = []
    aside = bool(set_aside_own or own_actors)
    companions = scanner_companions(events) if aside else {}
    companion_count = Counter(companions.values())
    tagged_since = first_tagged_times(events)
    for i, e in enumerate(events):
        if e.get("service_role"):
            service_roles += 1
        elif aside and is_guardian_read(e, own, tagged_since):
            ignored += 1
        elif aside and (scanner_of(e) or i in companions):
            tools[scanner_of(e) or companions[i]] += 1
        else:
            kept.append(e)
    events = kept
    lab = sum(1 for e in events if is_lab_activity(e))
    windows = build_windows(events, tz_name)
    stats = {"events": len(events), "windows": len(windows), "seconds": 0.0, "own_scan_events_ignored": ignored,
             "scanner_tool_events_ignored": dict(tools), "scanner_companion_events": dict(companion_count),
             "service_role_events_ignored": service_roles, "lab_activity_events": lab,
             "expected_administrators": len(admins)}
    thin = len(windows) < min_windows
    if thin:
        scores, forest_flag, use_lstm = np.zeros(len(windows)), np.zeros(len(windows), dtype=bool), False
    else:
        X = np.log1p(np.maximum(np.array([[w[f] for f in FEATURES] for w in windows], dtype=float), 0))
        model = IsolationForest(n_estimators=200, contamination=0.05, random_state=42).fit(X)
        scores = model.decision_function(X)
        forest_flag = model.predict(X) == -1
    lstm_err, lstm_thr, lstm_note = {}, 0.0, ""
    if use_lstm:
        res, lstm_thr, lstm_note = lstm_detector.score_windows(windows, FEATURES)
        lstm_err = res or {}
    alerts = []
    for idx, (w, score, f_out) in enumerate(zip(windows, scores, forest_flag)):
        rule = _rule_hit(w, admins)
        ev_rules = _evidence_rules(w)
        l_out = idx in lstm_err and lstm_err[idx] > lstm_thr
        why = _evidence(w)
        if not (rule or ev_rules or ((f_out or l_out) and why)):
            continue
        by = (["rule"] if rule else []) + (["evidence rule"] if ev_rules else []) + \
             (["isolation forest"] if f_out else []) + (["lstm"] if l_out else [])
        trig = " + ".join(by)
        borderline = False
        if rule:
            tech, sev, title = rule
        elif ev_rules:
            tech, sev, title = ev_rules[0]["technique"], ev_rules[0]["severity"], ev_rules[0]["rule"]
        else:
            tech, title = _classify(w)
            sev = "high" if (w.get("privilege_ok", w["privilege_events"]) or w["root_used"]) else \
                  "medium" if len(why) >= 2 or w["new_ip"] or w["error_events"] >= 5 else "low"
            if f_out and l_out and sev == "low":
                sev = "medium"          # two independent models agree
            if f_out and not l_out and score > -BORDERLINE_MARGIN:
                sev, borderline = "low", True
                why = why + [f"borderline model score ({score:.3f}, within {BORDERLINE_MARGIN} of the cut-off)"]
        ips = Counter(e["ip"] for e in w["events"] if e["ip"])
        top = Counter(w["names"]).most_common(5)
        when = datetime.fromtimestamp(w["start"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        raw = {"window_start_utc": when, "actor": w["actor"], "triggered_by": by, "evidence": why,
               "window_starts_epoch": sorted({w["start"]} | {s for h in ev_rules for s in h.get("slots", [])}),
               "features": {f: w[f] for f in FEATURES}, "borderline": borderline,
               "actor_known_ips": w["known_ips"],
               "rule_hits": _rule_hits(w, admins) + ev_rules, "write_calls": _write_calls(w),
               "top_events": [{"name": n, "count": c} for n, c in top],
               "samples": [_sanitize(e["raw"]) for e in w["events"][:3]]}
        if idx in lstm_err:
            raw["lstm_prediction_error"] = round(lstm_err[idx], 4)
            raw["lstm_threshold"] = round(lstm_thr, 4)
        alerts.append(AnomalyEvent(
            title=title, detail=f"{w['actor']} at {when}: " + ("; ".join(why) if why else f"{w['event_count']} events")
                                + f" ({trig})",
            mitre_technique=tech, anomaly_score=round(float(score), 3), severity=sev,
            src_ip=ips.most_common(1)[0][0] if ips else None, actor=w["actor"],
            triggered_by=trig, raw_event=raw))
    alerts = _merge(alerts)
    alerts.sort(key=lambda a: (SEV_RANK[a.severity], a.anomaly_score))
    stats["seconds"] = round(time.perf_counter() - started, 2)
    models = "Isolation Forest + LSTM" if (use_lstm and lstm_err) else "Isolation Forest"
    if thin:
        note = (f"Only {len(windows)} activity windows from {len(events)} events; at least {min_windows} are needed for the "
                f"statistical models, so only the high-confidence rules and evidence rules ran: {len(alerts)} alerts. For full detection, "
                f"generate more activity, extend the look-back, or wait 5-15 minutes for logs to arrive.")
    else:
        note = f"{len(alerts)} alerts from {len(windows)} windows ({models}, evidence-confirmed)."
        if use_lstm:
            note += " " + lstm_note
    if ignored:
        note += f" {ignored} read-only calls made by GUARDIAN's own scanner were set aside."
    for tool, n in sorted(tools.items()):
        extra = (f", including {companion_count[tool]} unlabelled gRPC calls made during its runs"
                 if companion_count.get(tool) else "")
        note += f" {n} read-only calls made by {tool} were set aside{extra}."
    if service_roles:
        note += f" {service_roles} calls by AWS service-linked roles (AWS's own automation) were set aside."
    if lab:
        note += f" {lab} calls by the lab activity script were analysed like any other activity."
    stats["models_ran"] = not thin
    return alerts, note, stats


# ---------------------------------------------------------------------------
# Simulated demo hunt (explicit opt-in only)
# ---------------------------------------------------------------------------

def demo_hunt() -> List[AnomalyEvent]:
    demo = [
        ("Root account console login", "Simulated: root login from 185.220.101.45", "T1078.004", -0.26, "critical", "185.220.101.45"),
        ("Burst of cloud discovery calls", "Simulated: 892 ListObjects calls in 60 seconds", "T1619", -0.21, "high", None),
        ("IAM policy attached to a user", "Simulated: AdministratorAccess attached", "T1098", -0.18, "high", None),
        ("Activity from a previously unseen source IP", "Simulated: new IP for a service user", "T1078.004", -0.05, "medium", "198.51.100.23"),
    ]
    actors = ["root", "svc-backup", "demo-alice", "svc-backup"]
    base = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    out = []
    for i, ((t, d, m, s, sev, ip), actor) in enumerate(zip(demo, actors)):
        when = (base - timedelta(hours=6 - 2 * i)).strftime("%Y-%m-%d %H:%M UTC")
        raw = {"simulated": True, "note": "Demo data, not from a real log", "window_start_utc": when}
        out.append(AnomalyEvent(t, d, m, s, sev, raw, ip, actor, "demo"))
    return out

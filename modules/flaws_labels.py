"""
GUARDIAN -- labelled attacks in the flaws.cloud CloudTrail dataset, for detection rate and MTTD (AWS).

flaws.cloud is a public capture-the-flag whose keys and role credentials are given away by its levels, so strangers really
used them. The dataset is that account's CloudTrail log. It is published WITHOUT labels. Every label below is author-derived
and cites the sentence of a public source it rests on. Version 17's labels were written from memory and have been deleted.

Source [SR]: Summit Route, "Public dataset of Cloudtrail logs from flaws.cloud", 2020-10-09,
https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/ (read 2026-11-03).
The flaws.cloud level pages could not be read: two fetches of the level 4 page were refused by the site (connection
reset), so no label rests on them.

Labels are by identity. Everything not listed is "unlabelled" and counts for nothing: in particular AWS Config, AWS
service-linked roles, Lambda execution roles, the "aws:ec2-instance" identity, bare principal IDs, and the account
owner's other roles, none of which the source mentions.

One attack is an EPISODE: a run of events from one labelled attack identity and one source IP, with no gap over
EPISODE_GAP_SECONDS. An episode is detected when an alert on the same identity covers one of its 5-minute windows. MTTD is
the time from the episode's first event to the END of the first alerted window that overlaps it, in log time. The models
are fitted on the whole data set afterwards, so this is retrospective detection latency, with a floor set by the window.

Caveats the results must carry: [SR] says source IPs were replaced during anonymisation ("IPs that you would expect to be
originating in AWS are going to look like they are coming from elsewhere"), so per-IP episodes are approximate; and most
events belong to attack identities, so the account's "normal", which the unsupervised models learn, is mostly attacker
behaviour (identity_classes in evaluate() gives the share).
"""

import re
from statistics import mean, median
from typing import Dict, List, Optional

SOURCE_SR = ("Summit Route, 'Public dataset of Cloudtrail logs from flaws.cloud', 2020-10-09, "
             "https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/")
EPISODE_GAP_SECONDS = 3600
WINDOW_SECONDS = 300

# label -> (identity regex, kind, citation). kind "attack" counts as an attack; anything else is context only.
LABELS = {
    "level 3": (re.compile(r"^backup$"), "attack",
                "[SR] 'The account contains two IAM users of significance (backup and Level6) used by the levels' and "
                "'Level 3: Public S3 bucket that contains a git repo whose history includes an IAM user access key'. "
                "Level6 is named for level 6, so backup is the level 3 key: an inference from [SR], not stated in it."),
    "level 5": (re.compile(r"^flaws$|^arn:aws:sts::\d{12}:assumed-role/flaws/"), "attack",
                "[SR] 'one IAM roles of significance (flaws used by the EC2)' and 'Level 5: Vulnerable proxy service that "
                "lets you access the EC2 metadata service to steal the IAM role of the EC2'."),
    "level 6": (re.compile(r"^Level6$|^arn:aws:iam::\d{12}:user/Level6$"), "attack",
                "[SR] names the IAM user Level6 as used by the levels, and 'Level 6: Excessive privileges allows you to "
                "look around in the account with full read access'."),
    "owner (root)": (re.compile(r"^arn:aws:iam::\d{12}:root$"), "owner",
                     "[SR] 'The account was only ever used by one legitimate user (me) who mostly accessed the account via "
                     "the root user'."),
    "owner's tools": (re.compile(r"assumed-role/(SecurityMonkey|Cloudsploit)/|^SecurityMokey$", re.I), "owner",
                      "[SR] 'testing out tools like CloudMapper, Security Monkey, cloudsploit, and more in the account'. "
                      "Only identities named after those tools are labelled."),
}
EPISODE_FIELDS = ["level", "actor", "ip", "first_event_utc", "last_event_utc", "events", "detected", "time_to_detect_seconds",
                  "alert_technique", "alert_triggered_by"]
SUMMARY_FIELDS = ["level", "labelled_identities", "events", "episodes", "episodes_detected", "detection_rate",
                  "events_in_alerted_windows", "event_coverage", "mttd_mean_seconds", "mttd_median_seconds", "source"]


def label(actor: str) -> str:
    """One of LABELS, or 'unlabelled'."""
    for name, (rx, _, _) in LABELS.items():
        if rx.search(actor or ""):
            return name
    return "unlabelled"


def is_attack(name: str) -> bool:
    return name in LABELS and LABELS[name][1] == "attack"


def episodes(events: List[dict]) -> List[dict]:
    """The labelled attack episodes in these events, oldest first."""
    runs: Dict[tuple, dict] = {}
    done = []
    for e in sorted(events, key=lambda x: x["time"]):
        lvl = label(e["actor"])
        if not is_attack(lvl):
            continue
        key = (e["actor"], e["ip"])
        epoch = e["time"].timestamp()
        cur = runs.get(key)
        if cur is None or epoch - cur["last"] > EPISODE_GAP_SECONDS:
            if cur:
                done.append(cur)
            cur = runs[key] = {"level": lvl, "actor": e["actor"], "ip": e["ip"], "first": epoch, "last": epoch, "events": 0,
                               "slots": set()}
        cur["last"] = epoch
        cur["events"] += 1
        cur["slots"].add(int(epoch) // WINDOW_SECONDS)
    return sorted(done + list(runs.values()), key=lambda r: r["first"])


def _alert_index(alerts: List[dict]) -> Dict[str, Dict[int, dict]]:
    """actor -> {5-minute slot -> alert}. Alerts are plain dicts holding actor, raw_event, mitre_technique, triggered_by."""
    idx: Dict[str, Dict[int, dict]] = {}
    for a in alerts:
        slots = idx.setdefault(a["actor"], {})
        for start in a["raw_event"].get("window_starts_epoch", []):
            slots.setdefault(int(start) // WINDOW_SECONDS, a)
    return idx


def _when(t: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def evaluate(events: List[dict], alerts: List[dict]) -> Dict:
    """{"episodes", "summary" (per level and all), "alert_classes", "identity_classes", "subset"}."""
    idx = _alert_index(alerts)
    rows = []
    for ep in episodes(events):
        slots = idx.get(ep["actor"], {})
        hit = sorted(s for s in ep["slots"] if s in slots)
        delay: Optional[int] = None
        alert = None
        if hit:
            alert = slots[hit[0]]
            delay = max(0, int((hit[0] + 1) * WINDOW_SECONDS - ep["first"]))
        rows.append({"level": ep["level"], "actor": ep["actor"], "ip": ep["ip"] or "", "first_event_utc": _when(ep["first"]),
                     "last_event_utc": _when(ep["last"]), "events": ep["events"], "detected": int(bool(hit)),
                     "time_to_detect_seconds": delay, "alert_technique": alert["mitre_technique"] if alert else "",
                     "alert_triggered_by": alert["triggered_by"] if alert else ""})
    classes: Dict[str, dict] = {}
    covered: Dict[str, int] = {}
    for e in events:
        lvl = label(e["actor"])
        c = classes.setdefault(lvl, {"events": 0, "ids": set()})
        c["events"] += 1
        c["ids"].add(e["actor"])
        if is_attack(lvl) and int(e["time"].timestamp()) // WINDOW_SECONDS in idx.get(e["actor"], {}):
            covered[lvl] = covered.get(lvl, 0) + 1
    total = len(events) or 1
    identity_classes = {k: {"events": v["events"], "share": round(v["events"] / total, 4), "identities": len(v["ids"]),
                            "source": LABELS[k][2] if k in LABELS else "no public source; not labelled"}
                        for k, v in sorted(classes.items())}
    attack_events = sum(v["events"] for k, v in classes.items() if is_attack(k))
    identity_classes["all attack identities"] = {"events": attack_events, "share": round(attack_events / total, 4),
                                                 "identities": sum(len(v["ids"]) for k, v in classes.items() if is_attack(k)),
                                                 "source": "sum of the level labels"}
    summary = []
    for name in [k for k in LABELS if is_attack(k)] + ["all levels"]:
        mine = rows if name == "all levels" else [r for r in rows if r["level"] == name]
        delays = [r["time_to_detect_seconds"] for r in mine if r["detected"]]
        if name == "all levels":
            n_ev, n_cov = attack_events, sum(covered.values())
            ids = identity_classes["all attack identities"]["identities"]
        else:
            n_ev, n_cov = classes.get(name, {}).get("events", 0), covered.get(name, 0)
            ids = len(classes.get(name, {}).get("ids", ()))
        summary.append({"level": name, "labelled_identities": ids, "events": n_ev, "episodes": len(mine),
                        "episodes_detected": sum(r["detected"] for r in mine),
                        "detection_rate": round(sum(r["detected"] for r in mine) / len(mine), 3) if mine else None,
                        "events_in_alerted_windows": n_cov, "event_coverage": round(n_cov / n_ev, 3) if n_ev else None,
                        "mttd_mean_seconds": round(mean(delays)) if delays else None,
                        "mttd_median_seconds": round(median(delays)) if delays else None,
                        "source": LABELS[name][2] if name in LABELS else SOURCE_SR})
    alert_classes: Dict[str, int] = {}
    for a in alerts:
        lvl = label(a["actor"])
        key = "attack identity" if is_attack(lvl) else lvl
        alert_classes[key] = alert_classes.get(key, 0) + 1
    times = [e["time"] for e in events]
    subset = {"events": len(events), "first_event_utc": min(times).strftime("%Y-%m-%d %H:%M UTC") if times else None,
              "last_event_utc": max(times).strftime("%Y-%m-%d %H:%M UTC") if times else None}
    return {"episodes": rows, "summary": summary, "alert_classes": alert_classes, "identity_classes": identity_classes,
            "subset": subset}

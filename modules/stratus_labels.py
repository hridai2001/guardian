"""
GUARDIAN -- labelled attack runs (Stratus Red Team) for hunting detection rate and MTTD on GCP and Azure (version 20).

Ground truth: data/stratus_labels.txt, written by the author after running Stratus Red Team by hand in Cloud Shell on 2026-11-03.
GUARDIAN did not run Stratus and does not change the file. Its lines are:

    <CLOUD> <technique> START <YYYY-MM-DDTHH:MM:SSZ>
    <CLOUD> <technique> END   <YYYY-MM-DDTHH:MM:SSZ>
    <CLOUD> <technique> <anything else, e.g. "NOT RUN (...)" or "REFUSED by policy (...)">

Only a technique with exactly one START and one END, END not before START, is a real detonation (an EPISODE). Every other
line records a technique that did not run: it is listed with its reason and is never scored, neither as detected nor as
missed. A technique with only one of START/END, a repeated START or END, or both times and a not-run line, is reported as
a problem and not scored.

Scoring, the same rule as flaws.cloud (modules/flaws_labels.py), with MTTD measured from the label's START as the author asked:
  - the episode's audit events are the cloud's events whose timestamp, in whole seconds, lies within START..END inclusive;
  - the episode is DETECTED when an alert on one of those events' identities covers one of their 5-minute windows;
  - MTTD is from START to the END of the first such alerted window: the earliest moment the hunt could have alerted on
    logs available then. It is a floor set by the window, not the time the alert was actually shown; that is reported
    separately (hunt_ran_after_seconds), and depends only on when the cycle ran the hunt.
An episode with no audit event inside its interval cannot be detected and counts as MISSED, with the reason. An episode the
hunt could not have seen is NOT SCORED: one that starts before the hunt's look-back began, or before the oldest event it read
when its fetch stopped at the event limit (otherwise, three days after a detonation, every cycle would report it as missed).
Limits the results must carry: the 5-minute windows also hold Stratus's set-up and clean-up calls, so an alert in the
window cannot be told apart from one caused by them; and the number of episodes is tiny.
"""

import re
from datetime import datetime, timezone
from statistics import mean, median
from typing import Dict, List, Optional

SOURCE = ("data/stratus_labels.txt: written by the author from Stratus Red Team runs made by hand in Cloud Shell on 2026-11-03 "
          "(GUARDIAN did not run Stratus)")
WINDOW_SECONDS = 300
CLOUDS = {"AWS": "AWS", "GCP": "GCP", "AZURE": "Azure"}
_LINE = re.compile(r"^(?P<cloud>\S+)\s+(?P<tech>\S+)\s+(?P<rest>\S.*?)\s*$")
_TIMED = re.compile(r"^(?P<kind>START|END)\s+(?P<when>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$")

EPISODE_FIELDS = ["cloud", "technique", "start_utc", "end_utc", "events_in_interval", "event_names", "identities",
                  "detected", "result", "mttd_seconds", "alert_title", "alert_triggered_by", "alert_severity",
                  "alert_rule_hits", "alert_window_start_utc", "alert_actor", "hunt_ran_utc", "hunt_ran_after_seconds",
                  "source"]
NOT_RUN_FIELDS = ["cloud", "technique", "status", "source"]
SUMMARY_FIELDS = ["cloud", "episodes", "detected", "missed", "detection_rate", "mttd_median_seconds", "mttd_mean_seconds",
                  "not_run", "outside_look_back", "note", "source"]


def _parse_time(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def parse(text: str) -> Dict[str, list]:
    """{"episodes": [...], "not_run": [...], "problems": [...]} from the labels file's text."""
    seen: Dict[tuple, dict] = {}
    problems: List[str] = []
    order: List[tuple] = []
    for no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.match(line)
        if not m or m["cloud"].upper() not in CLOUDS:
            problems.append(f"line {no}: not understood: {line[:120]}")
            continue
        key = (CLOUDS[m["cloud"].upper()], m["tech"])
        if key not in seen:
            seen[key] = {"START": [], "END": [], "other": []}
            order.append(key)
        timed = _TIMED.match(m["rest"])
        if timed:
            seen[key][timed["kind"]].append(_parse_time(timed["when"]))
        elif re.match(r"^(START|END)\b", m["rest"]):
            problems.append(f"line {no}: {m['rest'].split()[0]} without a valid UTC time (YYYY-MM-DDTHH:MM:SSZ): {line[:120]}")
        else:
            seen[key]["other"].append(m["rest"])
    episodes, not_run = [], []
    for cloud, tech in order:
        got = seen[(cloud, tech)]
        starts, ends, other = got["START"], got["END"], got["other"]
        name = f"{cloud} {tech}"
        if len(starts) > 1 or len(ends) > 1:
            problems.append(f"{name}: more than one START or END; not scored")
        elif starts and ends and other:
            problems.append(f"{name}: has both times and a not-run line ({other[0][:60]}); not scored")
        elif starts and ends:
            if ends[0] < starts[0]:
                problems.append(f"{name}: END is before START; not scored")
            else:
                episodes.append({"cloud": cloud, "technique": tech, "start": starts[0], "end": ends[0]})
        elif starts or ends:
            problems.append(f"{name}: has {'START' if starts else 'END'} but no {'END' if starts else 'START'}; "
                            f"not a complete detonation, not scored")
        else:
            not_run.append({"cloud": cloud, "technique": tech, "status": "; ".join(other)})
    return {"episodes": episodes, "not_run": not_run, "problems": problems}


def _utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _alert_slots(alerts: List[dict]) -> Dict[str, Dict[int, dict]]:
    """actor -> {5-minute slot -> first alert covering it}."""
    idx: Dict[str, Dict[int, dict]] = {}
    for a in alerts:
        slots = idx.setdefault(a.get("actor", ""), {})
        for start in (a.get("raw_event") or {}).get("window_starts_epoch", []):
            slots.setdefault(int(start) // WINDOW_SECONDS, a)
    return idx


def evaluate(episodes: List[dict], events: List[dict], alerts: List[dict], hunt_ran: Optional[datetime] = None,
             look_back_hours: Optional[float] = None, capped: bool = False) -> List[dict]:
    """One row per episode. events: spooled audit events ({"epoch", "actor", "event_name", ...}); alerts: saved alerts of
    the same cloud. look_back_hours and capped describe what the hunt read, so episodes it could not see are not scored."""
    idx = _alert_slots(alerts)
    oldest = min((int(e["epoch"]) for e in events), default=None)
    seen_from = None
    if hunt_ran and look_back_hours:
        seen_from = int(hunt_ran.timestamp() - look_back_hours * 3600)
    if capped and oldest is not None:
        seen_from = max(seen_from or oldest, oldest)
    rows = []
    for ep in episodes:
        t0, t1 = int(ep["start"].timestamp()), int(ep["end"].timestamp())
        inside = [e for e in events if t0 <= int(e["epoch"]) <= t1]
        if seen_from is not None and t0 < seen_from:
            why = ("it started before the oldest event the hunt read (the fetch stopped at its event limit)" if capped
                   else f"it started before the hunt's {look_back_hours:g}-hour look-back began")
            rows.append({"cloud": ep["cloud"], "technique": ep["technique"], "start_utc": _utc(t0), "end_utc": _utc(t1),
                         "events_in_interval": len(inside), "event_names": "", "identities": "", "detected": None,
                         "result": f"not scored: {why} ({_utc(seen_from)})", "mttd_seconds": None,
                         "hunt_ran_utc": hunt_ran.strftime("%Y-%m-%d %H:%M:%S UTC") if hunt_ran else "",
                         "source": SOURCE, **{k: "" for k in ("alert_title", "alert_triggered_by", "alert_severity",
                                                              "alert_rule_hits", "alert_window_start_utc", "alert_actor")},
                         "hunt_ran_after_seconds": None})
            continue
        hits = sorted({(int(e["epoch"]) // WINDOW_SECONDS, e["actor"]) for e in inside
                       if int(e["epoch"]) // WINDOW_SECONDS in idx.get(e["actor"], {})})
        alert, mttd, slot = None, None, None
        if hits:
            slot, actor = hits[0]
            alert = idx[actor][slot]
            mttd = max(0, (slot + 1) * WINDOW_SECONDS - t0)
        if not inside:
            result = "missed: no audit event found inside the labelled interval"
        elif alert:
            result = "detected"
        else:
            result = "missed: no alert covered the episode's windows"
        raw = (alert or {}).get("raw_event") or {}
        rows.append({
            "cloud": ep["cloud"], "technique": ep["technique"], "start_utc": _utc(t0), "end_utc": _utc(t1),
            "events_in_interval": len(inside),
            "event_names": "; ".join(sorted({e.get("event_name", "") for e in inside}))[:500],
            "identities": "; ".join(sorted({e.get("actor", "") for e in inside})),
            "detected": int(bool(alert)), "result": result, "mttd_seconds": mttd,
            "alert_title": (alert or {}).get("title", ""), "alert_triggered_by": (alert or {}).get("triggered_by", ""),
            "alert_severity": (alert or {}).get("severity", ""),
            "alert_rule_hits": "; ".join(f"{h.get('rule', '')} [{h.get('technique', '')}, {h.get('severity', '')}] "
                                         f"x{h.get('count', '')}" + (f" ({h['outcome']})" if h.get("outcome") else "")
                                         for h in raw.get("rule_hits", []) if isinstance(h, dict))[:400],
            "alert_window_start_utc": _utc(slot * WINDOW_SECONDS) if slot is not None else "",
            "alert_actor": (alert or {}).get("actor", ""),
            "hunt_ran_utc": hunt_ran.strftime("%Y-%m-%d %H:%M:%S UTC") if hunt_ran else "",
            "hunt_ran_after_seconds": int(hunt_ran.timestamp()) - t0 if hunt_ran else None,
            "source": SOURCE})
    return rows


def summary(cloud: str, rows: List[dict], not_run: List[dict]) -> dict:
    unseen = [r for r in rows if r["cloud"] == cloud and r["detected"] is None]
    mine = [r for r in rows if r["cloud"] == cloud and r["detected"] is not None]
    skipped = [n for n in not_run if n["cloud"] == cloud]
    found = [r["mttd_seconds"] for r in mine if r["detected"]]
    if mine:
        note = (f"rests on only {len(mine)} labelled episode(s); "
                + (f"{len(skipped)} technique(s) did not run and are not scored" if skipped else "every listed technique ran"))
    elif unseen:
        note = (f"no detection rate or MTTD: {len(unseen)} labelled episode(s) lie outside what this cycle's hunt read, "
                f"so they were not scored")
    else:
        note = ("no detection rate or MTTD: no labelled attack ran on this cloud"
                + (f" ({len(skipped)} technique(s) did not run; see the not-run list)" if skipped else ""))
    if mine and unseen:
        note += f"; {len(unseen)} more episode(s) lie outside this hunt's look-back and were not scored"
    return {"cloud": cloud, "episodes": len(mine), "detected": len(found), "missed": len(mine) - len(found),
            "detection_rate": round(len(found) / len(mine), 3) if mine else None,
            "mttd_median_seconds": median(found) if found else None,
            "mttd_mean_seconds": round(mean(found)) if found else None,
            "not_run": len(skipped), "outside_look_back": len(unseen), "note": note, "source": SOURCE}

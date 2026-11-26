"""
GUARDIAN -- Threat Map: threat hunting alerts grouped by MITRE technique and by actor.

group_alerts() is the single source of the numbers, used by both the on-screen map and the CSV export, so the two
can never disagree. render() turns the same grouping into escaped HTML: two ranked bar lists (which techniques and
which actors raise the most alerts) and an actor x technique grid for the detail. Actor names come from log data
that an attacker can influence, so every value is escaped.
"""

from html import escape as esc
from typing import Dict, List, Tuple

from modules.mitre import describe
from modules.views import SEV, SEV_ORDER, count_cards

MAX_TECHNIQUE_COLUMNS = 12
PAIR_FIELDS = ["actor", "technique", "technique_name", "tactic", "alerts", "windows", "critical", "high", "medium",
               "low", "worst_severity", "actor_total", "technique_total", "first_window_utc", "last_window_utc",
               "datasets", "data_sources"]


def _worst(counts: Dict[str, int]) -> str:
    return next((s for s in SEV_ORDER if counts.get(s)), "low")


def group_alerts(alerts: List[dict]) -> List[dict]:
    """One row per (actor, technique), busiest first. windows counts the 5-minute windows merged into the alerts."""
    pairs: Dict[Tuple[str, str], dict] = {}
    for a in alerts:
        key = (a.get("actor") or "(unknown)", a["mitre_technique"])
        p = pairs.setdefault(key, {"actor": key[0], "technique": key[1], "alerts": 0, "windows": 0, "critical": 0,
                                   "high": 0, "medium": 0, "low": 0, "first_window_utc": "", "last_window_utc": "",
                                   "_clouds": set(), "_sources": set()})
        raw = a.get("raw_event") or {}
        p["alerts"] += 1
        p["windows"] += int(raw.get("windows_merged", 1) or 1)
        p[a["severity"]] += 1
        when = raw.get("window_start_utc", "")
        if when:                                              # "YYYY-MM-DD HH:MM UTC" sorts as text
            p["first_window_utc"] = min(p["first_window_utc"] or when, when)
            p["last_window_utc"] = max(p["last_window_utc"], when)
        p["_clouds"].add(a["cloud"])
        p["_sources"].add(a["source"])
    actor_total: Dict[str, int] = {}
    tech_total: Dict[str, int] = {}
    for p in pairs.values():
        actor_total[p["actor"]] = actor_total.get(p["actor"], 0) + p["alerts"]
        tech_total[p["technique"]] = tech_total.get(p["technique"], 0) + p["alerts"]
    rows = []
    for p in pairs.values():
        tactic, name = describe(p["technique"])
        p.update(technique_name=name, tactic=tactic, worst_severity=_worst(p),
                 actor_total=actor_total[p["actor"]], technique_total=tech_total[p["technique"]],
                 datasets="; ".join(sorted(p.pop("_clouds"))), data_sources="; ".join(sorted(p.pop("_sources"))))
        rows.append(p)
    return sorted(rows, key=lambda r: (-r["alerts"], r["actor"], r["technique"]))


def _short(text: str, n: int = 40) -> str:
    """Middle ellipsis: role ARNs and e-mail addresses differ at the end as well as the start."""
    if len(text) <= n:
        return text
    tail = (n - 1) * 2 // 3
    return text[:n - 1 - tail] + "…" + text[-tail:]


def _rank_list(title: str, items: List[Tuple[str, str, int, str]], total: int, T: dict) -> str:
    """items: (label, hover text, count, worst severity)."""
    peak = max((i[2] for i in items), default=1) or 1
    rows = "".join(
        f"<div title='{esc(hover)}' style='display:grid;grid-template-columns:minmax(0,1.5fr) 2fr 44px;gap:8px;"
        f"align-items:center;margin:4px 0'><span style='font-size:11px;overflow:hidden;text-overflow:ellipsis;"
        f"white-space:nowrap'>{esc(_short(label, 46))}</span><div style='background:{T['BORDER']};border-radius:3px;height:10px'>"
        f"<div style='width:{max(2.0, n / peak * 100):.1f}%;background:{SEV[sev]};height:10px;border-radius:3px'></div></div>"
        f"<span style='font-size:11px;color:{T['MUTED']};text-align:right'>{n}</span></div>"
        for label, hover, n, sev in items)
    return (f"<div><div style='font-size:10px;letter-spacing:1px;text-transform:uppercase;color:{T['MUTED']};"
            f"margin-bottom:6px'>{esc(title)}</div>{rows}</div>")


def render(alerts: List[dict], T: dict, top_actors: int = 15) -> str:
    rows = group_alerts(alerts)
    if not rows:
        return ""
    total = len(alerts)
    by_actor: Dict[str, dict] = {}
    by_tech: Dict[str, dict] = {}
    for r in rows:
        for table, key in ((by_actor, r["actor"]), (by_tech, r["technique"])):
            t = table.setdefault(key, {"n": 0, "crit": 0, "high": 0, "med": 0, "low": 0})
            t["n"] += r["alerts"]
            t["crit"] += r["critical"]; t["high"] += r["high"]; t["med"] += r["medium"]; t["low"] += r["low"]

    def worst(t):
        return "critical" if t["crit"] else "high" if t["high"] else "medium" if t["med"] else "low"

    actors = sorted(by_actor, key=lambda a: (-by_actor[a]["n"], a))
    techs = sorted(by_tech, key=lambda t: (-by_tech[t]["n"], t))
    top3 = sum(by_actor[a]["n"] for a in actors[:3])
    cards = count_cards({"Alerts": total, "Actors": len(actors), "Techniques": len(techs),
                         "Top 3 actors' share": f"{round(100 * top3 / total)}%"}, T)

    tech_items = [(f"{t}  {describe(t)[1]}", f"{t} {describe(t)[1]}: {by_tech[t]['n']} alerts", by_tech[t]["n"], worst(by_tech[t]))
                  for t in techs[:8]]
    actor_items = [(_short(a), f"{a}: {by_actor[a]['n']} alerts", by_actor[a]["n"], worst(by_actor[a])) for a in actors[:8]]
    ranks = (f"<div style='display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px;margin:6px 0 16px'>"
             f"{_rank_list('Techniques by alerts', tech_items, total, T)}{_rank_list('Actors by alerts', actor_items, total, T)}</div>")

    cols = techs[:MAX_TECHNIQUE_COLUMNS]
    folded = techs[MAX_TECHNIQUE_COLUMNS:]
    shown = actors[:top_actors]
    rest = actors[top_actors:]
    cell_of = {(r["actor"], r["technique"]): r for r in rows}
    peak = max(r["alerts"] for r in rows) or 1
    grid_cols = f"minmax(190px,2.2fr) repeat({len(cols) + (1 if folded else 0)},minmax(46px,1fr)) 52px"
    head = ["<span></span>"] + [
        f"<span title='{esc(t)} {esc(describe(t)[1])}' style='font-family:monospace;font-size:10px;color:{T['MUTED']};"
        f"text-align:center;overflow-wrap:anywhere'>{esc(t)}</span>" for t in cols]
    if folded:
        head.append(f"<span title='{len(folded)} further techniques' style='font-size:10px;color:{T['MUTED']};text-align:center'>"
                    f"other ({len(folded)})</span>")
    head.append(f"<span style='font-size:10px;color:{T['MUTED']};text-align:right'>total</span>")
    out = [f"<div style='display:grid;grid-template-columns:{grid_cols};gap:3px;align-items:center;margin-bottom:4px'>{''.join(head)}</div>"]

    def cell_html(n: int, sev: str, hover: str) -> str:
        if not n:
            return f"<span style='height:24px;border:1px dashed {T['BORDER']};border-radius:3px;opacity:.5'></span>"
        alpha = 0x33 + int(0xB0 * n / peak)
        return (f"<span title='{esc(hover)}' style='height:24px;display:flex;align-items:center;justify-content:center;"
                f"background:{SEV[sev]}{alpha:02x};border:1px solid {SEV[sev]};border-radius:3px;font-size:11px;"
                f"font-weight:600'>{n}</span>")

    for a in shown:
        cells = []
        for t in cols:
            r = cell_of.get((a, t))
            cells.append(cell_html(r["alerts"] if r else 0, r["worst_severity"] if r else "low",
                                   f"{a} / {t}: {r['alerts'] if r else 0} alerts" if r else ""))
        if folded:
            n = sum(cell_of[(a, t)]["alerts"] for t in folded if (a, t) in cell_of)
            sev = next((s for s in SEV_ORDER if any(cell_of[(a, t)][s] for t in folded if (a, t) in cell_of)), "low")
            cells.append(cell_html(n, sev, f"{a} / other techniques: {n} alerts"))
        out.append(f"<div style='display:grid;grid-template-columns:{grid_cols};gap:3px;align-items:center;margin:3px 0'>"
                   f"<span title='{esc(a)}' style='font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap'>"
                   f"{esc(_short(a, 28))}</span>{''.join(cells)}"
                   f"<span style='font-size:11px;color:{T['MUTED']};text-align:right'>{by_actor[a]['n']}</span></div>")
    if rest:
        cells = []
        for t in cols:
            n = sum(cell_of[(a, t)]["alerts"] for a in rest if (a, t) in cell_of)
            sev = next((s for s in SEV_ORDER if any(cell_of[(a, t)][s] for a in rest if (a, t) in cell_of)), "low")
            cells.append(cell_html(n, sev, f"{len(rest)} other actors / {t}: {n} alerts"))
        if folded:
            n = sum(cell_of[(a, t)]["alerts"] for a in rest for t in folded if (a, t) in cell_of)
            cells.append(cell_html(n, "low", f"{len(rest)} other actors / other techniques: {n} alerts"))
        out.append(f"<div style='display:grid;grid-template-columns:{grid_cols};gap:3px;align-items:center;margin:3px 0'>"
                   f"<span style='font-size:11px;color:{T['MUTED']}'>{len(rest)} other actors</span>{''.join(cells)}"
                   f"<span style='font-size:11px;color:{T['MUTED']};text-align:right'>{sum(by_actor[a]['n'] for a in rest)}</span></div>")
    legend = " ".join(f"<span style='font-size:10px;color:{T['MUTED']}'><span style='color:{SEV[s]}'>&#9632;</span> {s}</span>"
                      for s in SEV_ORDER)
    note = (f"<div style='font-size:10px;color:{T['MUTED']};margin-top:8px'>Cell colour is the worst severity in that cell; "
            f"depth of colour is the number of alerts. {legend}</div>")
    return cards + ranks + "".join(out) + note

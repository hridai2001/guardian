"""
GUARDIAN -- dashboard components. Every function returns an HTML string for st.markdown(..., unsafe_allow_html=True).
All dynamic text is escaped here (it may come from cloud accounts, threat feeds or logs). Pre-built HTML cells
must be wrapped in Raw() so they are not escaped twice.
"""

import math
from datetime import datetime
from html import escape as esc
from typing import Dict, List

from modules.mitre import TACTICS, TECHNIQUES, describe

SEV = {"critical": "#e74c3c", "high": "#e67e22", "medium": "#d4ac0d", "low": "#2ecc71"}
SEV_ORDER = ["critical", "high", "medium", "low"]
# Reviewed: a status colour, not a password.
STATUS_COLOR = {"pass": "#2ecc71", "fail": "#e74c3c", "unknown": "#8899aa", "na": "#5d6d7e",  # nosec B105
                "enabled": "#2ecc71", "not enabled": "#e67e22"}


class Raw(str):
    """Marks a string as already-safe HTML."""


def cell(v) -> str:
    return str(v) if isinstance(v, Raw) else esc(str(v))


def badge(text, color) -> Raw:
    return Raw(f"<span class='g-badge' style='background:{color}22;color:{color};border:1px solid {color}55'>{esc(str(text))}</span>")


STATUS_LABEL = {"na": "n/a"}


def status_badge(status) -> Raw:
    return badge(STATUS_LABEL.get(status, status), STATUS_COLOR.get(status, "#8899aa"))


def yes_no(value, good_if_true=True) -> Raw:
    if value is None:
        return badge("unknown", STATUS_COLOR["unknown"])
    ok = bool(value) == good_if_true
    return badge("yes" if value else "no", STATUS_COLOR["pass"] if ok else STATUS_COLOR["fail"])


def count_cards(counts: Dict[str, object], T: dict) -> str:
    cards = "".join(
        f"<div style='background:{T['CARD']};border:1px solid {T['BORDER']};border-radius:6px;padding:10px 12px'>"
        f"<div style='font-size:22px;color:{T['GOLD_L']};font-weight:600'>{esc('-' if v is None else str(v))}</div>"
        f"<div style='font-size:10px;letter-spacing:1px;text-transform:uppercase;color:{T['MUTED']}'>{esc(k)}</div></div>"
        for k, v in counts.items())
    return f"<div style='display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin-bottom:14px'>{cards}</div>"


def table_html(headers: List[str], rows: List[list], T: dict, empty: str = "Nothing found.") -> str:
    if not rows:
        return f"<div style='color:{T['MUTED']};font-size:12px;padding:6px 0'>{esc(empty)}</div>"
    cols = f"repeat({len(headers)},minmax(0,1fr))"
    head = "".join(f"<span>{esc(h)}</span>" for h in headers)
    out = [f"<div class='g-row' style='grid-template-columns:{cols};color:{T['MUTED']};font-size:10px;"
           f"text-transform:uppercase;letter-spacing:1px;border-top:none'>{head}</div>"]
    for r in rows:
        out.append(f"<div class='g-row' style='grid-template-columns:{cols}'>" +
                   "".join(f"<span style='overflow-wrap:anywhere'>{cell(c)}</span>" for c in r) + "</div>")
    return "".join(out)


def services_html(services: List[dict], T: dict) -> str:
    def count(s):
        f = s.get("findings")
        if f is None:
            return "-"
        return len(f) if isinstance(f, list) else f
    rows = []
    for s in services:
        what, note = s.get("detail") or "", s.get("note") or ""
        if not note and s["status"] == "unknown" and ("error occurred" in what.lower() or "exception" in what.lower()):
            # scans saved by an older build kept the raw API error in the 'what it does' column
            what, note = "", ("Not activated: this account is not subscribed to the service"
                              if "SubscriptionRequired" in what else "Could not be read (see Scan Results)")
        status = Raw(status_badge(s["status"]) + (f"<div style='font-size:10px;color:{T['MUTED']};margin-top:3px'>"
                                                  f"{esc(note)}</div>" if note else ""))
        rows.append([s["name"], status, s["cost"], what, count(s)])
    return table_html(["Service", "Status", "Cost", "What it does", "Open findings"], rows, T)


def native_findings_html(services: List[dict], T: dict) -> str:
    """A flat table of the native findings GUARDIAN read back from the cloud's own security services (GuardDuty,
    Security Hub, IAM Access Analyzer, Microsoft Defender for Cloud) -- their actual findings, not just whether
    the service is switched on. Severity is the service's own label, shown as-is."""
    rows = []
    for s in services:
        f = s.get("findings")
        if not isinstance(f, list):
            continue
        for item in f:
            sev = (item.get("severity") or "").lower()
            rows.append([s["name"], badge(sev or "-", SEV.get(sev, T["MUTED"])), item.get("title", ""),
                        item.get("resource", "")])
    return table_html(["Service", "Severity", "Finding", "Resource"], rows, T,
                      "No native findings read back (service off, nothing active, or not yet scanned).")


def domain_bars(controls: List[dict], T: dict) -> str:
    """Stacked bar per domain, counted per CONTROL (see modules/scoring.py): failed controls by severity, plus
    passed and unknown controls. The number on the right is the domain's control count."""
    domains: Dict[str, dict] = {}
    for f in controls:
        # Reviewed: a count, not a password.
        d = domains.setdefault(f["domain"], {s: 0 for s in SEV_ORDER} | {"pass": 0, "unknown": 0})  # nosec B105
        if f["status"] == "fail":
            d[f["severity"]] += 1
        elif f["status"] in ("pass", "unknown"):
            d[f["status"]] += 1
    if not domains:
        return ""
    peak = max(sum(v.values()) for v in domains.values()) or 1
    out = []
    for name, v in sorted(domains.items()):
        total = sum(v.values())
        segs = "".join(f"<div title='{esc(k)}: {v[k]}' style='width:{v[k] / peak * 100:.1f}%;background:{c}'></div>"
                       for k, c in [(s, SEV[s]) for s in SEV_ORDER] + [("pass", "#2b4a66"), ("unknown", "#6b7b8c")] if v[k])
        out.append(f"<div style='display:grid;grid-template-columns:110px 1fr 50px;gap:8px;align-items:center;margin:5px 0'>"
                   f"<span style='font-size:12px'>{esc(name)}</span>"
                   f"<div style='display:flex;height:12px;border-radius:3px;overflow:hidden;background:{T['BORDER']}'>{segs}</div>"
                   f"<span style='font-size:11px;color:{T['MUTED']}'>{total}</span></div>")
    legend = " ".join(f"<span style='font-size:10px;color:{T['MUTED']}'><span style='color:{c}'>&#9632;</span> {esc(k)}</span>"
                      for k, c in [(s, SEV[s]) for s in SEV_ORDER] + [("passed", "#2b4a66"), ("unknown", "#6b7b8c")])
    return "".join(out) + f"<div style='margin-top:6px'>{legend}</div>"


def hardware_html(rows: List[dict], T: dict, error: str = "") -> str:
    """Hardware table plus a one-line total. 'Hardware' here means the compute and disk allocated to each machine."""
    def num(v, unit=""):
        return "unknown" if v is None else f"{v:g}{unit}"
    body = table_html(
        ["Name", "Kind", "Size / type", "vCPUs", "Memory", "Disk", "Location", "State", "Public IP"],
        [[r["name"], r["kind"], r["type"], num(r["vcpus"]), num(r["memory_gb"], " GB"), num(r["disk_gb"], " GB"),
          r["location"], r["state"], "n/a" if r["public_ip"] is None else yes_no(r["public_ip"], False)] for r in rows],
        T, "No virtual machines found.")
    total = ""
    if rows:
        known = [r for r in rows if r["vcpus"] is not None]
        total = (f"<div style='color:{T['MUTED']};font-size:11px;margin-top:4px'>{len(rows)} machine(s) &middot; "
                 f"{sum(r['vcpus'] for r in known)} vCPUs &middot; {sum(r['memory_gb'] or 0 for r in known):g} GB memory &middot; "
                 f"{sum(r['disk_gb'] or 0 for r in rows):g} GB attached disk</div>")
    note = f"<div style='color:{T['MUTED']};font-size:11px'>Could not read hardware: {esc(error)}</div>" if error else ""
    return body + total + note


def score_bars(scores: Dict[str, int], T: dict, counts: Dict[str, tuple] = None) -> str:
    """Domain maturity bars as ONE html block (one row per domain), so no empty space builds up between rows.
    counts maps domain -> (passed, evaluated) and is shown next to the percentage, so a 100% from one control
    is never mistaken for a 100% from twenty."""
    out = []
    for name, score in sorted(scores.items()):
        col = SEV["low"] if score >= 70 else SEV["medium"] if score >= 40 else SEV["critical"]
        n = ""
        if counts and name in counts:
            p, e = counts[name]
            n = f"<span style='font-size:10px;color:{T['MUTED']}'>{p}/{e} control{'s' if e != 1 else ''}</span>"
        out.append(f"<div style='display:grid;grid-template-columns:110px 1fr 44px 78px;gap:10px;align-items:center;margin:7px 0'>"
                   f"<span style='font-size:12px'>{esc(name)}</span>"
                   f"<div style='background:{T['BORDER']};border-radius:3px;height:8px'>"
                   f"<div style='width:{score}%;background:{col};height:8px;border-radius:3px'></div></div>"
                   f"<span style='font-size:12px;text-align:right'>{score}%</span>{n}</div>")
    return "".join(out)


def radar_svg(scores: Dict[str, int], T: dict, size: int = 380) -> str:
    """Spider (radar) chart of per-domain maturity, 0-100. Needs at least three domains to form a shape."""
    names = sorted(scores)
    n = len(names)
    if n < 3:
        return f"<div style='color:{T['MUTED']};font-size:12px'>The radar chart needs at least three domains with evaluated checks.</div>"
    w = size * 1.45                      # wider than tall so side labels are never clipped
    c, r = size / 2, size / 2 - 58
    cx = w / 2

    def pt(i, frac):
        ang = -math.pi / 2 + 2 * math.pi * i / n
        return cx + r * frac * math.cos(ang), c + r * frac * math.sin(ang)

    parts = [f"<svg viewBox='0 0 {w:.0f} {size}' width='100%' style='max-width:{w:.0f}px;display:block;margin:0 auto' "
             f"role='img' aria-label='Maturity by domain, radar chart'>"]
    for ring in (0.25, 0.5, 0.75, 1.0):
        pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in (pt(i, ring) for i in range(n)))
        parts.append(f"<polygon points='{pts}' fill='none' stroke='{T['BORDER']}' stroke-width='1'/>")
        parts.append(f"<text x='{cx + 3:.1f}' y='{c - r * ring + 10:.1f}' font-size='8' fill='{T['MUTED']}'>{int(ring * 100)}</text>")
    for i, name in enumerate(names):
        x, y = pt(i, 1.0)
        parts.append(f"<line x1='{cx:.1f}' y1='{c}' x2='{x:.1f}' y2='{y:.1f}' stroke='{T['BORDER']}' stroke-width='1'/>")
        lx, ly = pt(i, 1.17)
        anchor = "middle" if abs(lx - cx) < 8 else ("start" if lx > cx else "end")
        parts.append(f"<text x='{lx:.1f}' y='{ly + 4:.1f}' font-size='11' text-anchor='{anchor}' fill='{T['TEXT'] if 'TEXT' in T else T['MUTED']}'>"
                     f"{esc(name)} {scores[name]}%</text>")
    poly = " ".join(f"{x:.1f},{y:.1f}" for x, y in (pt(i, scores[nm] / 100) for i, nm in enumerate(names)))
    parts.append(f"<polygon points='{poly}' fill='{T['GOLD']}' fill-opacity='.28' stroke='{T['GOLD']}' stroke-width='2'/>")
    for i, nm in enumerate(names):
        x, y = pt(i, scores[nm] / 100)
        parts.append(f"<circle cx='{x:.1f}' cy='{y:.1f}' r='3.5' fill='{T['GOLD']}'><title>{esc(nm)}: {scores[nm]}%</title></circle>")
    parts.append("</svg>")
    return "".join(parts)


def _when(alert):
    """The alert's window start, or None when it has no usable timestamp."""
    raw = (alert.get("raw_event") or {}).get("window_start_utc")
    try:
        return datetime.strptime(raw, "%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return None


def mitre_grid(alerts: List[dict], T: dict) -> str:
    """ATT&CK-style matrix: every technique GUARDIAN can raise, coloured where alerts fired."""
    hits: Dict[str, dict] = {}
    for a in alerts:
        h = hits.setdefault(a["mitre_technique"], {"n": 0, "sev": "low"})
        h["n"] += 1
        if SEV_ORDER.index(a["severity"]) < SEV_ORDER.index(h["sev"]):
            h["sev"] = a["severity"]
    columns = {t: [k for k, (tac, _) in TECHNIQUES.items() if tac == t] for t in TACTICS}
    other = [k for k in hits if k not in TECHNIQUES]
    if other:
        columns["Other"] = other
    out = []
    for tactic, techs in columns.items():
        cells = []
        for t in techs:
            name = describe(t)[1]
            if t in hits:
                c = SEV[hits[t]["sev"]]
                cells.append(f"<div title='{esc(t)} {esc(name)}' style='background:{c}33;border:1px solid {c};border-radius:4px;"
                             f"padding:5px 6px;margin-bottom:5px;font-size:11px'><strong>{esc(t)}</strong> "
                             f"<span style='float:right'>{hits[t]['n']}</span><br>{esc(name)}</div>")
            else:
                cells.append(f"<div title='{esc(t)} {esc(name)}' style='border:1px dashed {T['BORDER']};border-radius:4px;"
                             f"padding:5px 6px;margin-bottom:5px;font-size:11px;color:{T['MUTED']}'>{esc(t)}<br>{esc(name)}</div>")
        out.append(f"<div><div style='font-size:10px;letter-spacing:1px;text-transform:uppercase;color:{T['MUTED']};"
                   f"margin-bottom:6px;min-height:26px'>{esc(tactic)}</div>{''.join(cells)}</div>")
    return f"<div style='display:grid;grid-template-columns:repeat({len(columns)},minmax(0,1fr));gap:8px'>{''.join(out)}</div>"


def timeline(alerts: List[dict], T: dict, max_buckets: int = 96) -> str:
    """Alerts per hour (or per 6 hours when the range is long), bar colour = worst severity."""
    if not alerts:
        return ""
    timed = [(a, _when(a)) for a in alerts]
    timed = [(a, t) for a, t in timed if t is not None]
    if not timed:
        return f"<div style='color:{T['MUTED']};font-size:12px'>These alerts carry no timestamps, so there is no timeline to draw.</div>"
    alerts, times = [a for a, _ in timed], [t for _, t in timed]
    buckets: Dict[datetime, dict] = {}
    span_hours = int((max(times) - min(times)).total_seconds() // 3600) + 1
    step = 1 if span_hours <= max_buckets else 6
    for a, t in zip(alerts, times):
        key = t.replace(minute=0, second=0).replace(hour=(t.hour // step) * step)
        b = buckets.setdefault(key, {"n": 0, "sev": "low"})
        b["n"] += 1
        if SEV_ORDER.index(a["severity"]) < SEV_ORDER.index(b["sev"]):
            b["sev"] = a["severity"]
    peak = max(b["n"] for b in buckets.values())
    first, last = min(buckets), max(buckets)
    from datetime import timedelta
    # pad a short range to at least 24 slots, centred, so one or two alerts draw as bars rather than one block
    missing = 24 - (int((last - first).total_seconds() // 3600) // step + 1)
    if missing > 0:
        first -= timedelta(hours=step * (missing // 2))
        last += timedelta(hours=step * (missing - missing // 2))
    bars, cur = [], first
    while cur <= last:
        b = buckets.get(cur)
        h = 4 if not b else 10 + int(60 * b["n"] / peak)
        color = SEV[b["sev"]] if b else T["BORDER"]
        label = f"{cur:%Y-%m-%d %H:00} UTC: {b['n'] if b else 0} alerts"
        bars.append(f"<div title='{esc(label)}' style='flex:1;min-width:3px;max-width:40px;height:{h}px;background:{color};border-radius:2px 2px 0 0'></div>")
        cur += timedelta(hours=step)
    return (f"<div style='display:flex;align-items:flex-end;justify-content:center;gap:2px;height:76px;border-bottom:1px solid {T['BORDER']}'>{''.join(bars)}</div>"
            f"<div style='display:flex;justify-content:space-between;font-size:10px;color:{T['MUTED']};margin-top:3px'>"
            f"<span>{first:%Y-%m-%d %H:00} UTC</span><span>{last:%Y-%m-%d %H:00} UTC</span></div>")


def group_findings(rows: List[dict]) -> List[dict]:
    """Groups findings by control so 17 per-region rows become one expandable line."""
    groups: Dict[str, dict] = {}
    for r in rows:
        g = groups.setdefault(r["control_id"], {"control_id": r["control_id"], "description": r["description"],
                                                 "domain": r["domain"], "severity": r["severity"],
                                                 "remediation": r["remediation"], "rows": []})
        g["rows"].append(r)
    for g in groups.values():
        g["counts"] = {s: sum(1 for r in g["rows"] if r["status"] == s) for s in ("fail", "unknown", "pass", "na")}
    # Reviewed: a status order, not a password.
    order = {"fail": 0, "unknown": 1, "pass": 2, "na": 3}  # nosec B105
    return sorted(groups.values(), key=lambda g: (order["fail" if g["counts"]["fail"] else
                                                   "unknown" if g["counts"]["unknown"] else
                                                   "pass" if g["counts"]["pass"] else "na"],
                                                  SEV_ORDER.index(g["severity"]), g["control_id"]))

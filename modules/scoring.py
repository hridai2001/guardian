"""
GUARDIAN -- control-level scoring.

A scan stores one row per resource (or per region), so a single setting that is off in all 17 AWS regions
produces 17 failed rows. Counting rows therefore measures how many regions an account has, not how many
distinct weaknesses it has: in the version 12 live scan, three default-VPC findings repeated across 17 regions
made up 51 of 76 AWS failures. Every score and headline count is therefore computed per CONTROL (one control,
one vote), and the number of affected resources is reported next to it.

A control's status:
  fail     -- at least one resource failed
  unknown  -- nothing failed, but at least one resource could not be checked (an unverified control is
              never counted as a pass)
  pass     -- every resource was checked and passed
  na       -- not applicable: nothing of this kind exists (no buckets, no instances). Shown and exported, but
              never scored, so an empty account does not earn passes it has not been tested for.
"""

from typing import Dict, List

SEV_ORDER = ["critical", "high", "medium", "low"]
WEIGHTS = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def control_summary(rows: List[dict]) -> List[dict]:
    """rows: finding rows (dicts with cloud, control_id, description, domain, severity, status, resource).
    Returns one dict per (cloud, control_id), in a stable order: failures first, then by severity."""
    from modules.cis_scanner import check_text
    groups: Dict[tuple, dict] = {}
    for r in rows:
        key = (r["cloud"], r["control_id"])
        g = groups.setdefault(key, {"cloud": r["cloud"], "control_id": r["control_id"], "domain": r["domain"],
                                    "description": r["description"], "check": check_text(r["control_id"], r["description"]),
                                    "severity": r["severity"], "remediation": r.get("remediation", ""),
                                    "resources": 0, "failing": [], "unknown": 0, "passing": 0, "na": 0})
        if r["status"] == "na":
            g["na"] += 1
            g.setdefault("na_reason", r.get("evidence", ""))
            continue
        g["resources"] += 1
        if r["status"] == "fail":
            g["failing"].append(r["resource"])
            if not g.get("_fail_seen") or SEV_ORDER.index(r["severity"]) < SEV_ORDER.index(g["severity"]):
                g["severity"], g["description"] = r["severity"], r["description"]
            g["_fail_seen"] = True
        elif r["status"] == "unknown":
            g["unknown"] += 1
        else:
            g["passing"] += 1
    out = []
    for g in groups.values():
        g.pop("_fail_seen", None)
        g["status"] = ("fail" if g["failing"] else "unknown" if g["unknown"] else "pass" if g["passing"] else "na")
        g["failing_resources"] = len(g["failing"])
        out.append(g)
    # Reviewed: a status order, not a password.
    rank = {"fail": 0, "unknown": 1, "pass": 2, "na": 3}  # nosec B105
    return sorted(out, key=lambda g: (rank[g["status"]], SEV_ORDER.index(g["severity"]), g["cloud"], g["control_id"]))


def control_risk(controls: List[dict]) -> float:
    """0-10, severity-weighted share of evaluated controls that fail. Unknown controls are excluded."""
    evaluated = [c for c in controls if c["status"] in ("pass", "fail")]
    if not evaluated:
        return 0.0
    bad = sum(WEIGHTS[c["severity"]] for c in evaluated if c["status"] == "fail")
    total = sum(WEIGHTS[c["severity"]] for c in evaluated)
    return round(bad / total * 10, 1)


def domain_scores(controls: List[dict]) -> Dict[str, dict]:
    """domain -> {"score": % of evaluated controls that pass, "passed": n, "evaluated": n}."""
    out: Dict[str, dict] = {}
    for c in controls:
        if c["status"] not in ("pass", "fail"):
            continue
        d = out.setdefault(c["domain"], {"passed": 0, "evaluated": 0})
        d["evaluated"] += 1
        d["passed"] += c["status"] == "pass"
    for d in out.values():
        d["score"] = round(100 * d["passed"] / d["evaluated"])
    return out


def headline(controls: List[dict]) -> dict:
    """The counts shown at the top of the Overview and Scan Results tabs."""
    failed = [c for c in controls if c["status"] == "fail"]
    return {"controls": len(controls),
            "evaluated": sum(1 for c in controls if c["status"] in ("pass", "fail")),
            "failed": len(failed),
            "unknown": sum(1 for c in controls if c["status"] == "unknown"),
            "not_applicable": sum(1 for c in controls if c["status"] == "na"),
            "critical": sum(1 for c in failed if c["severity"] == "critical"),
            "failing_resources": sum(c["failing_resources"] for c in failed),
            "risk": control_risk(controls)}

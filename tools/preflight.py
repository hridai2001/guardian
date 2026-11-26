#!/usr/bin/env python3
"""
Preflight for a thesis cycle. Two parts, both read-only:

  static   reads this project's source and reports every call that could create, change or delete a cloud resource in
           anything the cycle runs. It makes no network call. The seeding scripts are listed as "never run by the cycle".
  live     asks each cloud who we are, through GUARDIAN's own connectors only. Nothing else is called.
  clock    compares this machine's clock with the Date header of one read-only reply from each cloud, and fails when
           they differ by more than 60 seconds (version 20; in v19 cycle 2 a clock 18 min 47 s slow made AWS refuse
           every request).

Exit code 0 means the static audit is clean, every cloud answered and every clock agrees. `--static-only` skips the
live and clock parts. `--clock-only` runs only the clock part (the cycle runs it again at the end, which catches a
clock that stopped during a pause and was never corrected).
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Files the thesis cycle can reach. The seed scripts make changes on purpose and are excluded by name below.
CYCLE_FILES = ["modules/*.py", "tools/generate_lab_activity.py", "tools/preflight.py", "tools/thesis_cycle.py", "tools/secret_scan.py",
               "tools/_scoutsuite_launch.py", "tools/*.sh"]
NEVER_RUN = ["tools/seed_aws_lab.py", "tools/seed_gcp_lab.sh", "tools/seed_azure_lab.sh"]
# A file in this project is never read for cloud calls unless it is listed above.

# SDK verbs that change something. Matched as a method call: client.create_user( ...
_WRITE_CALL = re.compile(r"\.(create|put|delete|update|attach|detach|modify|start|stop|run_instances|terminate|authorize|"
                         r"revoke|enable|disable|add|remove|set|tag|untag|begin|upload|invoke|reboot|deregister|register)"
                         r"_[a-z0-9_]+\(")
_REST_WRITE = re.compile(r"""\.(put|patch|delete)\(\s*f?["']https?:|["'](PUT|PATCH|DELETE)["']\s*,\s*f?["']https?:""")
_CLI = re.compile(r"^\s*(?!#|echo)[^#]*\b(gcloud|gsutil|bq|terraform|stratus)\s+[a-z]|^\s*(?:run\s+)?(aws|az)\s+[a-z]+\s")
# Reviewed, harmless matches: (file suffix, text in the line, why it is allowed)
ALLOWED = [
    ("modules/cloud_connectors.py", "generate_credential_report",
     "asks IAM to prepare its credential report; creates no resource and has no cost; allowed by read-only policies"),
    ("modules/cloud_connectors.py", "set_default_client_config", "local SDK configuration, not a cloud call"),
    ("modules/cloud_connectors.py", "gcloud auth application-default", "advice text shown to a person"),
    ("modules/hints.py", "gcloud", "advice text shown to a person; GUARDIAN never runs it"),
    ("tools/generate_lab_activity.py", "gcloud auth application-default", "usage text for a person"),
    ("tools/preflight.py", "", "this file names the patterns it searches for"),
    ("", "add_argument(", "local command-line parsing, not a cloud call"),
    ("modules/db.py", "", "local SQLite helpers, not cloud calls"),
    ("modules/auth.py", "", "local password handling, not cloud calls"),
    ("modules/creds.py", "", "local credential handling, not cloud calls"),
    ("modules/exports.py", "", "local files, not cloud calls"),
    ("modules/ingest.py", "", "local files, not cloud calls"),
    ("modules/views.py", "", "local HTML, not cloud calls"),
    ("modules/threat_map.py", "", "local HTML, not cloud calls"),
]


_GENERATE = re.compile(r"\.generate_[a-z_]+\(")


def _allowed(rel: str, line: str):
    return next((why for suffix, text, why in ALLOWED if rel.endswith(suffix) and text in line), None)


def static_audit(root: Path = ROOT):
    """Returns (problems, reviewed): lines that could write to a cloud, and matched lines with a reviewed reason."""
    problems, reviewed = [], []
    for pattern in CYCLE_FILES:
        for path in sorted(root.glob(pattern)):
            rel = str(path.relative_to(root))
            if rel in NEVER_RUN:
                continue
            for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                code = line.split(" #")[0]
                if _WRITE_CALL.search(code) or _REST_WRITE.search(code) or _CLI.search(code) or _GENERATE.search(code):
                    why = _allowed(rel, line)
                    (reviewed if why else problems).append((rel, no, line.strip()[:110], why or ""))
    return problems, reviewed


def cycle_references_seed(root: Path = ROOT):
    """True if a script the cycle runs calls a seeding script."""
    for name in ("tools/run_thesis_cycle.sh", "tools/thesis_cycle.py", "tools/package_results.sh"):
        path = root / name
        if path.exists():
            text = "\n".join(l for l in path.read_text(encoding="utf-8").splitlines() if not l.lstrip().startswith("#"))
            if "seed_aws_lab" in text or "seed_gcp_lab" in text or "seed_azure_lab" in text:
                return name
    return None


def live_checks():
    """Identity only, through GUARDIAN's connectors. Returns {cloud: (ok, text)}."""
    from modules import cloud_connectors as cc, creds
    out = {}
    for cloud, section, fn in (("AWS", "aws", cc.aws_identity), ("GCP", "gcp", cc.gcp_identity),
                               ("Azure", "azure", cc.azure_identity)):
        if not creds.is_configured(section):
            out[cloud] = (False, "no credentials configured")
            continue
        try:
            info = fn()
            out[cloud] = (True, ", ".join(f"{k}={v}" for k, v in info.items()))
        except Exception as exc:                        # ConnectorError, or a missing optional SDK
            out[cloud] = (False, f"{type(exc).__name__}: {cc._clean(exc)}")
    return out


def clock_checks(limit: float = None):
    """{cloud: (ok, text)}: this machine's clock against each configured cloud's, through GUARDIAN's connectors."""
    from modules import cloud_connectors as cc, creds
    limit = cc.CLOCK_SKEW_LIMIT if limit is None else limit
    out = {}
    for cloud, section in (("AWS", "aws"), ("GCP", "gcp"), ("Azure", "azure")):
        if not creds.is_configured(section):
            out[cloud] = (False, "no credentials configured")
            continue
        try:
            got = cc.server_clock(cloud)
        except Exception as exc:
            out[cloud] = (False, f"{type(exc).__name__}: {cc._clean(exc)}")
            continue
        skew = got["skew_seconds"]
        side = "ahead of" if skew > 0 else "behind"
        out[cloud] = (abs(skew) <= limit, f"this machine is {abs(skew):.1f} s {side} the server (limit {limit:.0f} s; "
                                          f"server Date: {got['server_date']})")
    return out


def report_clocks() -> bool:
    print("== Clock check against each cloud (read-only) ==")
    ok = True
    for cloud, (fine, text) in clock_checks().items():
        print(f"  {cloud:6} {'OK  ' if fine else 'FAIL'} {text}")
        ok = ok and fine
    if not ok:
        print("  The clock must be corrected (time synchronisation on the host or VM) before a cycle can be trusted.")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--static-only", action="store_true")
    ap.add_argument("--clock-only", action="store_true")
    args = ap.parse_args()
    if args.clock_only:
        ok = report_clocks()
        print("CLOCK CHECK PASSED" if ok else "CLOCK CHECK FAILED")
        return 0 if ok else 1
    problems, reviewed = static_audit()
    print("== Static audit: cloud-changing calls in what the cycle runs ==")
    print(f"unreviewed: {len(problems)}   reviewed as harmless: {len(reviewed)}")
    for rel, no, text, _ in problems:
        print(f"  PROBLEM {rel}:{no}: {text}")
    for rel, no, text, why in reviewed:
        if "local" not in why and "text" not in why and "patterns" not in why:
            print(f"  reviewed {rel}:{no}: {text}\n           {why}")
    seeded = cycle_references_seed()
    print(f"Never run by the cycle: {', '.join(NEVER_RUN)}"
          + (f"   BUT {seeded} refers to one" if seeded else "   (confirmed: no cycle script calls them)"))
    ok = not problems and not seeded
    if not args.static_only:
        print("== Live identity checks (read-only) ==")
        for cloud, (fine, text) in live_checks().items():
            print(f"  {cloud:6} {'OK  ' if fine else 'FAIL'} {text}")
            ok = ok and fine
        ok = report_clocks() and ok
    print("PREFLIGHT PASSED" if ok else "PREFLIGHT FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

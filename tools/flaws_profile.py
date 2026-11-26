#!/usr/bin/env python3
"""Local statistics about the flaws.cloud CloudTrail dataset, read through GUARDIAN's own ingest reader. No network."""
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from modules import auth, ingest  # noqa: E402


def main(folder, cap):
    auth.enter_cli_mode()
    events, s = ingest.load_cloudtrail_folder(folder, cap, "FLAWS-PROFILE")
    print({k: v for k, v in s.items() if k not in ("failures", "folder")})
    actors, names, first = Counter(), Counter(), {}
    per = defaultdict(Counter)
    for e in events:
        actors[e["actor"]] += 1
        names[e["name"]] += 1
        per[e["actor"]][e["name"]] += 1
        first.setdefault(e["actor"], e["time"])
    for a, n in actors.most_common(25):
        print(f"{n:8} {a[:70]:70} first {first[a]:%Y-%m-%d} top {per[a].most_common(6)}")
    print("EVENTS", names.most_common(60))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))

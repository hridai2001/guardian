#!/usr/bin/env python3
"""
Looks for secret patterns (modules/redact.py) in exports, logs, the database and ScoutSuite output. Reports pattern names
and counts per file, never the matched text. No network. Exit code 1 if anything is found.

  tools/secret_scan.py [paths...]            scan
  tools/secret_scan.py --scrub DIR [DIR...]  rewrite text files under DIR with secrets removed, then scan them
"""
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from modules import redact  # noqa: E402

DEFAULT = ["exports", "logs", "modules/guardian.db"]
TEXT = (".csv", ".json", ".js", ".html", ".log", ".txt", ".md", ".jsonl")


def db_text(path: Path) -> str:
    """Every text cell of a SQLite file, joined."""
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        return "\n".join(str(v) for t in tables if t.isidentifier()
                         # Reviewed: table names come from sqlite_master and are checked with isidentifier().
                         for row in con.execute(f'SELECT * FROM "{t}"')  # nosec B608
                         for v in row if isinstance(v, str))
    finally:
        con.close()


def read(path: Path) -> str:
    if path.suffix == ".db":
        return db_text(path)
    if path.name.endswith(".gz"):
        import gzip
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    return path.read_text(encoding="utf-8", errors="replace")


def files_under(target: Path):
    if target.is_file():
        yield target
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and not p.is_symlink() and (p.suffix in TEXT or p.suffix in (".gz", ".db")):
                yield p


def scan(targets) -> int:
    hits = 0
    for t in targets:
        for path in files_under(Path(t)):
            found = redact.findings_in(read(path))
            if found:
                hits += 1
                print(f"FOUND {path}: {found}")
    print(f"secret scan: {hits} file(s) with a match")
    return hits


def scrub_dir(target: Path) -> int:
    changed = 0
    for path in files_under(target):
        if path.suffix in TEXT:
            text = path.read_text(encoding="utf-8", errors="replace")
            clean = redact.scrub(text)
            if clean != text:
                path.write_text(clean, encoding="utf-8")
                changed += 1
    print(f"{target}: {changed} file(s) scrubbed")
    return changed


def main(argv):
    if argv[:1] == ["--scrub"]:
        for d in argv[1:]:
            scrub_dir(Path(d))
        return 1 if scan(argv[1:]) else 0
    return 1 if scan(argv or DEFAULT) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

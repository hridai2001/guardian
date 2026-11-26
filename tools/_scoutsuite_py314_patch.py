"""
Compatibility patch for ScoutSuite on Python 3.12+ (verified against Python 3.14.6).

ScoutSuite is unmaintained. Its entry point (ScoutSuite/__main__.py) builds its event loop with
`asyncio.get_event_loop()` called with no loop running and none set. Up to Python 3.13 that still worked (with
a DeprecationWarning); Python 3.14 removed the fallback and made it raise outright:

    RuntimeError: There is no current event loop in thread 'MainThread'.

This script is run once, right after ScoutSuite is pip-installed into its own venv, by
tools/run_scoutsuite_aws.sh and tools/run_scoutsuite_gcp.sh. It rewrites the four lines that build the loop so
a RuntimeError is handled the same way `loop.is_closed()` already was, and the created loop is explicitly set
as current (which is what let every later `asyncio.get_event_loop()` call inside ScoutSuite's own code keep
working unchanged, since those all run while that loop is the current one).

Verified against a clean ScoutSuite 5.14.0 install on a real Python 3.14.6 interpreter: unpatched, it reproduces
the exact traceback above; patched, a full `scout aws` run against a local moto mock of AWS fetched every
service, ran the rule engine and wrote its HTML report with no Python errors.

Usage: <venv>/bin/python tools/_scoutsuite_py314_patch.py <path to the venv>
Safe to run more than once; it checks whether the patch is already applied before changing anything.
"""
import sys
from pathlib import Path

OLD = (
    "    loop = asyncio.get_event_loop()\n"
    "    if loop.is_closed():\n"
    "        loop = asyncio.new_event_loop()\n"
)
NEW = (
    "    try:\n"
    "        loop = asyncio.get_event_loop()\n"
    "        if loop.is_closed():\n"
    "            loop = asyncio.new_event_loop()\n"
    "    except RuntimeError:\n"
    "        loop = asyncio.new_event_loop()\n"
    "    asyncio.set_event_loop(loop)\n"
)


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: _scoutsuite_py314_patch.py <venv dir>", file=sys.stderr)
        return 2
    venv = Path(sys.argv[1])
    candidates = sorted(venv.glob("lib/python3.*/site-packages/ScoutSuite/__main__.py"))
    if not candidates:
        print("ScoutSuite/__main__.py not found under the venv; is ScoutSuite installed?", file=sys.stderr)
        return 1
    target = candidates[0]
    text = target.read_text()
    if NEW in text:
        print("Already patched:", target)
        return 0
    if OLD not in text:
        print("Could not find the expected lines to patch in", target, "-- ScoutSuite's internals may have "
              "changed. The event-loop RuntimeError on Python 3.12+ will need a manual look.", file=sys.stderr)
        return 1
    target.write_text(text.replace(OLD, NEW))
    print("Patched for Python 3.12+ asyncio compatibility:", target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env bash
# Packages one version with all its results as v<N>_with_all_results.zip. Run it AFTER tools/run_thesis_cycle.sh, so that
# guardian.db holds every run. It makes no cloud call. It refuses to package if a secret pattern is found, and it never
# includes credentials, password hashes, the virtual environment or the flaws.cloud dataset.
#
#   tools/package_results.sh <version>[_<label>] [scoutsuite folder]
#   tools/package_results.sh 20                 -> v20_with_all_results.zip
#   tools/package_results.sh 20_cycle2          -> v20_cycle2_with_all_results.zip
# Version 20: an existing package is never overwritten (version 19 deleted it first), and without a folder argument the
# newest per-cycle ScoutSuite folder (scoutsuite_run/cycle_*) is packaged.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

N="${1:-}"
NEWEST="$(ls -d scoutsuite_run/cycle_* 2>/dev/null | sort | tail -n 1 || true)"
SCOUT_DIR="${2:-${NEWEST:-./scoutsuite_run}}"
[[ "$N" =~ ^[0-9]+(_[a-z0-9]+)?$ ]] || { echo "Usage: $0 <version>[_<label>] [scoutsuite folder]" >&2; exit 2; }
umask 077
ZIP="v${N}_with_all_results.zip"
if [[ -e "$ZIP" ]]; then
  echo "$ZIP already exists; it is never overwritten. Use a new label, for example ${N}_cycle2." >&2
  exit 3
fi
LIST="$(mktemp -p logs package_list.XXXXXX)"
trap 'rm -f "$LIST"' EXIT

FINAL=""; [[ -d final_reports ]] && FINAL="final_reports"     # version 21: the final reports, when built
venv/bin/python tools/secret_scan.py exports logs modules/guardian.db "$SCOUT_DIR" $FINAL \
  || { echo "Secret scan found something, so nothing was packaged." >&2; exit 1; }

{
  git ls-files --cached --others --exclude-standard
  [[ -f modules/guardian.db ]] && echo modules/guardian.db
  find exports logs "$SCOUT_DIR" $FINAL -type f 2>/dev/null
} | sort -u | grep -vE '(^|/)(secrets\.toml|users\.json|lockout\.json|\.env)$|^venv/|^data/|__pycache__|\.tmp$|package_list\.' > "$LIST" || true

zip -q -X "$ZIP" -@ < "$LIST"
chmod 600 "$ZIP"
if unzip -l "$ZIP" | grep -qE 'secrets\.toml|users\.json|lockout\.json|\.guardian-env'; then
  rm -f "$ZIP"; echo "A credential file reached the package; deleted it." >&2; exit 1
fi
echo "Wrote $ZIP ($(wc -l < "$LIST") files, $(du -h "$ZIP" | cut -f1)), ScoutSuite folder: $SCOUT_DIR"

#!/usr/bin/env bash
# Run ScoutSuite against an Azure subscription so its report can be compared with GUARDIAN's Azure scan.
# ScoutSuite is the independent open-source baseline for the misconfiguration comparison (GUARDIAN vs ScoutSuite).
#
# Usage:   tools/run_scoutsuite_azure.sh [output-dir]
# Needs:   AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET and AZURE_SUBSCRIPTION_ID in the environment: the same
#          read-only service principal GUARDIAN uses. The secret is passed to ScoutSuite inside the process by
#          tools/_scoutsuite_launch.py, never on a command line.
# Output:  <output-dir>/azure-*.html plus the inc-* and scoutsuite-results folders next to it.
set -euo pipefail

OUT_DIR="${1:-./scoutsuite_azure_$(date +%Y%m%d_%H%M%S)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/_scoutsuite_common.sh
source "$SCRIPT_DIR/_scoutsuite_common.sh"
scout_refuse_existing_report "$OUT_DIR"
command -v python3 >/dev/null || { echo "Missing required tool: python3" >&2; exit 1; }
for v in AZURE_TENANT_ID AZURE_CLIENT_ID AZURE_CLIENT_SECRET AZURE_SUBSCRIPTION_ID; do
  [[ -n "${!v:-}" ]] || { echo "$v is not set." >&2; exit 2; }
done

VENV="${SCOUT_VENV:-$HOME/.venvs/scoutsuite}"
if [[ ! -x "$VENV/bin/scout" ]]; then
  echo "Installing ScoutSuite into $VENV ..."
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install --quiet --upgrade pip
  "$VENV/bin/pip" install --quiet scoutsuite
fi
"$VENV/bin/python" "$SCRIPT_DIR/_scoutsuite_py314_patch.py" "$VENV"
"$VENV/bin/python" -W ignore -c "import pkg_resources" 2>/dev/null || {
  echo "Installing setuptools<81 into the ScoutSuite venv (it needs pkg_resources) ..."
  "$VENV/bin/pip" install --quiet "setuptools<81"
}

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
echo "Running ScoutSuite against the Azure subscription (read-only) ..."
SCOUT_RC=0
SCOUT_START=$(date +%s)
"$VENV/bin/python" "$SCRIPT_DIR/_scoutsuite_launch.py" azure --report-dir "$OUT_DIR" --no-browser </dev/null || SCOUT_RC=$?

if [[ "$SCOUT_RC" -ne 0 && "$SCOUT_RC" -ne 200 ]]; then
  echo "ScoutSuite stopped with exit code $SCOUT_RC before writing a report. See the message above." >&2
  exit "$SCOUT_RC"
fi
scout_require_new_report "$OUT_DIR" "$SCOUT_START"
REPORT="$(find "$OUT_DIR" -maxdepth 2 -name '*.html' -print | head -n 1)"
echo
if [[ "$SCOUT_RC" -eq 200 ]]; then
  echo "ScoutSuite finished, but some API calls failed. Those gaps are listed in"
  echo "  $OUT_DIR/scoutsuite-results/scoutsuite_errors_*.json"
fi
echo "Done. ScoutSuite wrote its report here:"
echo "  ${REPORT:-$OUT_DIR (no .html found; check the output above for errors)}"

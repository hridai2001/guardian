#!/usr/bin/env bash
# Run ScoutSuite against a GCP project so its report can be compared with GUARDIAN's GCP scan.
# ScoutSuite is the independent open-source baseline for hypothesis pair 1 (GUARDIAN vs ScoutSuite).
#
# Usage:   tools/run_scoutsuite_gcp.sh <PROJECT_ID> [output-dir]
# Needs:   python3 -m venv, pip, and Application Default Credentials that can read the project (on the author's
#          machine these impersonate the read-only guardian-reader service account). The Cloud Resource Manager API
#          must already be enabled on the project.
#          Before version 18 this script ran "gcloud services enable" and "gcloud auth application-default
#          print-access-token". Both are gone: this script must never change a cloud resource, and it never touches a
#          token. If an API is disabled ScoutSuite reports it and the gap appears in scoutsuite_errors_*.json.
#          ScoutSuite is unmaintained and its event-loop setup breaks under Python 3.12+ (verified on 3.14);
#          this script patches that one spot automatically after installing it (and pins setuptools<81,
#          because ScoutSuite's Google libraries still import pkg_resources) -- see
#          tools/_scoutsuite_py314_patch.py and docs/SCOUTSUITE_BASELINE.md for what it does and why.
#          ScoutSuite calls google.auth.default() with no scope, which impersonated credentials refuse, so it is
#          started through tools/_scoutsuite_launch.py, which states the scope and changes nothing else.
# Output:  <output-dir>/gcp-<PROJECT_ID>.html plus the inc-* and scoutsuite-results folders next to it; keep the whole
#          folder together, the HTML page loads its data from them. The script prints the path it finds.
set -euo pipefail

PROJECT_ID="${1:-}"
OUT_DIR="${2:-./scoutsuite_gcp_$(date +%Y%m%d_%H%M%S)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/_scoutsuite_common.sh
source "$SCRIPT_DIR/_scoutsuite_common.sh"
scout_refuse_existing_report "$OUT_DIR"
if [[ -z "$PROJECT_ID" ]]; then
  echo "Usage: $0 <PROJECT_ID> [output-dir]" >&2
  exit 2
fi
command -v python3 >/dev/null || { echo "Missing required tool: python3" >&2; exit 1; }

VENV="${SCOUT_VENV:-$HOME/.venvs/scoutsuite}"
if [[ ! -x "$VENV/bin/scout" ]]; then
  echo "Installing ScoutSuite into $VENV ..."
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install --quiet --upgrade pip
  "$VENV/bin/pip" install --quiet scoutsuite
fi
"$VENV/bin/python" "$SCRIPT_DIR/_scoutsuite_py314_patch.py" "$VENV"
# ScoutSuite's pinned Google libraries still import pkg_resources, which setuptools 82+ no longer ships.
"$VENV/bin/python" -W ignore -c "import pkg_resources" 2>/dev/null || {
  echo "Installing setuptools<81 into the ScoutSuite venv (it needs pkg_resources) ..."
  "$VENV/bin/pip" install --quiet "setuptools<81"
}

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
echo "Running ScoutSuite against $PROJECT_ID (read-only) ..."
SCOUT_RC=0
SCOUT_START=$(date +%s)
"$VENV/bin/python" "$SCRIPT_DIR/_scoutsuite_launch.py" gcp --user-account --project-id "$PROJECT_ID" \
  --report-dir "$OUT_DIR" --no-browser </dev/null || SCOUT_RC=$?

# ScoutSuite exits 200 when it finished and wrote the report but some individual API calls failed (a service not
# enabled, a missing permission). That is normal on real accounts; any other non-zero code is a real failure.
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
  echo "and show up as missing data in the report (usually a missing permission or a disabled API)."
fi
echo "Done. ScoutSuite wrote its report here:"
echo "  ${REPORT:-$OUT_DIR (no .html found; check the output above for errors)}"
echo "Open it in a browser. Keep the whole folder together: the page reads its data from scoutsuite-results/."

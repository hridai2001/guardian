#!/usr/bin/env bash
# Run ScoutSuite against an AWS account so its report can be compared with GUARDIAN's AWS scan.
# ScoutSuite is the independent open-source baseline for the misconfiguration comparison (GUARDIAN vs ScoutSuite).
#
# Usage:   tools/run_scoutsuite_aws.sh <PROFILE_OR_empty> [output-dir]
#          tools/run_scoutsuite_aws.sh ""            # uses AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY from the environment
#          tools/run_scoutsuite_aws.sh lab-readonly   # uses the named profile from ~/.aws/credentials
# Needs:   python3 -m venv, pip, and read-only AWS credentials, either exported as AWS_ACCESS_KEY_ID /
#          AWS_SECRET_ACCESS_KEY (and optionally AWS_SESSION_TOKEN), or a profile configured with
#          `aws configure --profile <name>`. The AWS managed policy SecurityAudit (plus ViewOnlyAccess for a
#          few services ScoutSuite also reads) covers what it needs; GUARDIAN's own least-privilege policy in
#          tools/aws_guardian_policy.json is narrower and NOT enough for a full ScoutSuite run.
#          ScoutSuite is unmaintained and its event-loop setup breaks under Python 3.12+ (verified on 3.14);
#          this script patches that one spot automatically after installing it (and pins setuptools<81,
#          because ScoutSuite's Google libraries still import pkg_resources) -- see
#          tools/_scoutsuite_py314_patch.py and docs/SCOUTSUITE_BASELINE.md for what it does and why.
# Output:  <output-dir>/aws-<ACCOUNT_ID>.html plus the inc-* and scoutsuite-results folders next to it; keep the whole
#          folder together, the HTML page loads its data from them. The script prints the path it finds.
set -euo pipefail

PROFILE="${1:-}"
OUT_DIR="${2:-./scoutsuite_aws_$(date +%Y%m%d_%H%M%S)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/_scoutsuite_common.sh
source "$SCRIPT_DIR/_scoutsuite_common.sh"
scout_refuse_existing_report "$OUT_DIR"
command -v python3 >/dev/null || { echo "Missing required tool: python3" >&2; exit 1; }

if [[ "$PROFILE" =~ ^(AKIA|ASIA)[A-Z0-9]{16}$ ]]; then
  echo "'$PROFILE' looks like an access key ID, but the first argument is a profile NAME, not a key." >&2
  echo "Do not put keys on the command line (they end up in your shell history). Instead:" >&2
  echo "  read -rp 'Access key ID: ' AWS_ACCESS_KEY_ID; read -rsp 'Secret access key: ' AWS_SECRET_ACCESS_KEY; echo" >&2
  echo "  export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY" >&2
  echo "  $0 \"\"" >&2
  exit 2
fi

if [[ -z "$PROFILE" && -z "${AWS_ACCESS_KEY_ID:-}" ]]; then
  echo "No AWS profile given and no AWS_ACCESS_KEY_ID in the environment." >&2
  echo "Either run:  export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=...   then re-run this script with no argument," >&2
  echo "or:          aws configure --profile <name>   then re-run as: $0 <name>" >&2
  exit 2
fi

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
echo "Running ScoutSuite against the AWS account (read-only) ..."
SCOUT_RC=0
SCOUT_START=$(date +%s)
if [[ -n "$PROFILE" ]]; then
  "$VENV/bin/scout" aws --profile "$PROFILE" --report-dir "$OUT_DIR" --no-browser </dev/null || SCOUT_RC=$?
else
  "$VENV/bin/scout" aws --report-dir "$OUT_DIR" --no-browser </dev/null || SCOUT_RC=$?
fi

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

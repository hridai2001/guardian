#!/usr/bin/env bash
# One full thesis cycle on AWS, GCP and Azure. Read-only: it calls GUARDIAN's own code and the tools/ scripts, and it never
# runs the seeding scripts. Run it in the background; with the baseline it takes about three hours.
#
#   tools/run_thesis_cycle.sh                 everything, baseline first
#   SKIP_BASELINE=1 tools/run_thesis_cycle.sh  when the baseline has just been run
#   LOG_WAIT=900 BASELINE_MINUTES=125 tools/run_thesis_cycle.sh
#   BASELINE_CLOUDS="aws gcp"   (default) Azure is left out: its Activity Log does not record read calls, so a read-only
#                               baseline cannot reach it. The Azure burst still runs, as evidence of exactly that.
#
# Order (version 18): checks, baseline on every cloud, scans and ScoutSuite, bursts, wait for the logs, hunts, threat
# intelligence, comparison, flaws.cloud, ground truth, scorecard, permissions and secret scan. guardian.db is packaged only
# afterwards, by tools/package_results.sh, so the package holds every run. A failed step is reported and the rest continue,
# EXCEPT the preflight: when it fails (a cloud does not answer, or this machine's clock is more than 60 s off a cloud's),
# the cycle stops before touching anything (version 20).
#
# Version 20 also: ScoutSuite writes to a new folder per cycle (scoutsuite_run/cycle_<stamp>), so a second cycle never
# meets ScoutSuite's overwrite prompt; a step that fails for one cloud is FAIL, not OK; later steps refuse scans and
# reports older than this cycle; the log shows each failed step's real exit code; and the clock is checked against
# every cloud again at the end, which catches a clock that stopped during a pause and was never corrected.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

PY=venv/bin/python
BASELINE_MINUTES="${BASELINE_MINUTES:-125}"
LOG_WAIT="${LOG_WAIT:-900}"
STAMP="$(date +%Y%m%d_%H%M%S)"
SCOUT_DIR="${SCOUT_DIR:-./scoutsuite_run/cycle_$STAMP}"
FLAWS_DIR="${FLAWS_DIR:-data/flaws_dataset}"
STRATUS_LABELS="${STRATUS_LABELS:-data/stratus_labels.txt}"   # the author's labels of the Stratus Red Team runs (v20)
umask 077
mkdir -p logs
chmod 700 logs
LOG="logs/cycle_$STAMP.log"
CYCLE_WALL0=$(date +%s); CYCLE_UP0=$(cut -d' ' -f1 /proc/uptime | cut -d. -f1)
export GUARDIAN_CYCLE_START="$(date -u '+%Y-%m-%d %H:%M:%S')"
FAILED=()

clock_note() {  # wall clock beside the guest's own uptime: if wall time runs ahead of uptime, the VM was paused
  echo "$(date -u +%FT%TZ) uptime $(cut -d' ' -f1 /proc/uptime)s"
}

step() {        # step <name> <command...>; returns the command's exit code
  local name="$1" rc=0; shift
  echo "=== $(clock_note) START $name" | tee -a "$LOG"
  "$@" >>"$LOG" 2>&1 || rc=$?       # read the code here: "$(clock_note)" below would reset $? (v19 logged "exit 0")
  if (( rc == 0 )); then
    echo "=== $(clock_note) OK    $name" | tee -a "$LOG"
  else
    echo "=== $(clock_note) FAIL  $name (exit $rc)" | tee -a "$LOG"
    FAILED+=("$name")
  fi
  return "$rc"
}

stop_cycle() {  # stop_cycle <reason>: ends the cycle at once, as failed
  echo "=== $(clock_note) CYCLE STOPPED: $1. Nothing after this point ran." | tee -a "$LOG"
  echo "=== cycle finished $(date -u +%FT%TZ). Failed steps: ${FAILED[*]:-none}" | tee -a "$LOG"
  exit 1
}

baseline() {
  local pids=() c
  for c in ${BASELINE_CLOUDS:-aws gcp}; do
    case "$c" in
      aws)   $PY -u tools/generate_lab_activity.py baseline --minutes "$BASELINE_MINUTES" > logs/baseline_aws.log 2>&1 & pids+=($!) ;;
      gcp)   $PY -u tools/generate_lab_activity.py baseline --cloud gcp --project "$GCP_PROJECT_ID" --minutes "$BASELINE_MINUTES" > logs/baseline_gcp.log 2>&1 & pids+=($!) ;;
      azure) $PY -u tools/generate_lab_activity.py baseline --cloud azure --minutes "$BASELINE_MINUTES" > logs/baseline_azure.log 2>&1 & pids+=($!) ;;
    esac
  done
  local rc=0 p
  for p in "${pids[@]}"; do wait "$p" || rc=1; done
  return $rc
}

secure_outputs() {
  chmod 700 exports logs .streamlit 2>/dev/null
  find exports logs -type d -exec chmod 700 {} + 2>/dev/null
  find exports logs -type f -exec chmod 600 {} + 2>/dev/null
  chmod 600 modules/guardian.db modules/*.bak .streamlit/secrets.toml .streamlit/users.json .streamlit/lockout.json 2>/dev/null
  find . -maxdepth 1 -type d -name 'scoutsuite_*' -exec chmod -R go-rwx {} + 2>/dev/null
  return 0
}

time_sync_note() {   # what this machine believes about its clock. Only the check against the clouds is authoritative:
  # after a pause, timesyncd and chrony may still say "synchronised" until their next poll (v20 cycle 1).
  echo "=== time sync ($1): NTPSynchronized=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)" | tee -a "$LOG"
  if command -v chronyc >/dev/null 2>&1; then
    chronyc -n tracking 2>/dev/null | grep -E '^(Reference ID|System time|Last offset|Leap status)' | sed 's/^/    chrony: /' | tee -a "$LOG"
  fi
}

# cycle_results.json collects every step's numbers. A previous cycle's file is set aside, never deleted, so no number from
# an earlier cycle (or an earlier failed step) can be read as this cycle's.
if [[ -f exports/cycle_results.json ]]; then
  mv exports/cycle_results.json "exports/cycle_results_before_$STAMP.json"
fi
echo "=== ScoutSuite folder: $SCOUT_DIR" | tee -a "$LOG"
time_sync_note start
step preflight        $PY tools/preflight.py || stop_cycle "the preflight failed (see its output above: a cloud did not answer, the static audit found a problem, or the clock is off)"
step benchmark-start  $PY tools/thesis_cycle.py benchmark start
step tests            $PY -m pytest tests -q --no-header -p no:logging
step pyflakes         $PY -m pyflakes app.py modules tools tests
step bandit           venv/bin/bandit -q -r app.py modules tools
step pip-audit        venv/bin/pip-audit --local

[[ -n "${SKIP_BASELINE:-}" ]] || step baseline baseline

step scan             $PY tools/thesis_cycle.py scan
if [[ -e "$SCOUT_DIR" ]] && [[ -n "$(ls -A "$SCOUT_DIR" 2>/dev/null)" ]]; then
  stop_cycle "the ScoutSuite folder $SCOUT_DIR is not empty; each cycle needs a new one"
fi
mkdir -p "$SCOUT_DIR"
chmod 700 "$(dirname "$SCOUT_DIR")" "$SCOUT_DIR" 2>/dev/null
step scoutsuite-aws   tools/run_scoutsuite_aws.sh "" "$SCOUT_DIR/aws"
step scoutsuite-gcp   tools/run_scoutsuite_gcp.sh "$GCP_PROJECT_ID" "$SCOUT_DIR/gcp"
step scoutsuite-azure tools/run_scoutsuite_azure.sh "$SCOUT_DIR/azure"
step scrub-scoutsuite $PY tools/secret_scan.py --scrub "$SCOUT_DIR"

step burst-aws        $PY tools/generate_lab_activity.py burst
step burst-gcp        $PY tools/generate_lab_activity.py burst --cloud gcp --project "$GCP_PROJECT_ID"
step burst-azure      $PY tools/generate_lab_activity.py burst --cloud azure
echo "Waiting $LOG_WAIT seconds for the audit logs to catch up." | tee -a "$LOG"
sleep "$LOG_WAIT"

step hunt             $PY tools/thesis_cycle.py hunt
if [[ -f "$STRATUS_LABELS" ]]; then
  step stratus        $PY tools/thesis_cycle.py stratus "$STRATUS_LABELS"
else
  echo "Stratus labels missing: $STRATUS_LABELS" | tee -a "$LOG"; FAILED+=("stratus (no labels)")
fi
step feeds            $PY tools/thesis_cycle.py feeds
step intel            $PY tools/thesis_cycle.py intel
step compare          $PY tools/thesis_cycle.py compare "$SCOUT_DIR"
if ls "$FLAWS_DIR"/* >/dev/null 2>&1; then
  step flaws          $PY tools/thesis_cycle.py flaws "$FLAWS_DIR"
else
  echo "flaws.cloud dataset missing from $FLAWS_DIR" | tee -a "$LOG"; FAILED+=("flaws (no data)")
fi
step truth            $PY tools/thesis_cycle.py truth "$SCOUT_DIR"
step scorecard        $PY tools/thesis_cycle.py scorecard
secure_outputs
step secret-scan      $PY tools/secret_scan.py exports logs modules/guardian.db "$SCOUT_DIR"
step benchmark-end    $PY tools/thesis_cycle.py benchmark end
time_sync_note end
step clock-end        $PY tools/preflight.py --clock-only

PAUSED=$(( $(date +%s) - CYCLE_WALL0 - ($(cut -d' ' -f1 /proc/uptime | cut -d. -f1) - CYCLE_UP0) ))
if (( PAUSED > 60 )); then
  echo "=== WARNING: the machine was paused for about $PAUSED s during this cycle (wall clock ran ahead of uptime, as when the host sleeps). Step durations include the pause; results are not affected." | tee -a "$LOG"
fi
echo "=== cycle finished $(date -u +%FT%TZ). ScoutSuite reports: $SCOUT_DIR. Failed steps: ${FAILED[*]:-none}" | tee -a "$LOG"
[[ ${#FAILED[@]} -eq 0 ]]

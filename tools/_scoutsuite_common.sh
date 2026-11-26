# Shared by tools/run_scoutsuite_{aws,gcp,azure}.sh (version 20). Sourced, not run.
#
# ScoutSuite asks "File ... already exists. Do you want to overwrite it (y/n)?" when its output folder already holds a
# report. In the second v19 cycle that prompt met a closed input and the GCP and Azure runs ended with exit 109 and no
# new report, while the old report stayed in place and was compared as if it were new. So:
#   - a folder that already holds a report is refused before anything runs (the cycle gives each run a new folder);
#   - ScoutSuite's input is /dev/null, so if it ever asks anything it fails at once instead of waiting;
#   - after the run, a results file written by THIS run must exist, or the script fails.

scout_refuse_existing_report() {   # scout_refuse_existing_report <dir>
  local found
  found="$(find "$1" -path '*scoutsuite-results/scoutsuite_results_*.js' -print -quit 2>/dev/null || true)"
  if [[ -n "$found" ]]; then
    echo "Refusing to run: $1 already holds a ScoutSuite report ($found)." >&2
    echo "Give this run a new, empty folder (tools/run_thesis_cycle.sh does that for every cycle)." >&2
    exit 3
  fi
}

scout_require_new_report() {       # scout_require_new_report <dir> <epoch seconds when the run started>
  local found
  found="$(find "$1" -path '*scoutsuite-results/scoutsuite_results_*.js' -newermt "@$(( $2 - 1 ))" -print -quit 2>/dev/null || true)"
  if [[ -z "$found" ]]; then
    echo "ScoutSuite wrote no new results file under $1, so this run has no report." >&2
    exit 4
  fi
}

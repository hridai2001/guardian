# ScoutSuite baseline for AWS, GCP and Azure

ScoutSuite is the independent open-source tool GUARDIAN's misconfiguration scan is compared against. This page
explains how to produce ScoutSuite reports for **AWS**, **GCP** and **Azure** so each can sit next to GUARDIAN's own
scan of the same account, project or subscription.

## Before you start

Each report needs a live, read-only sign-in to a real account. The scripts below do it in one command on a machine
that has that access.

## Run it: AWS

```bash
tools/run_scoutsuite_aws.sh [profile] [output-dir]
```

Give it an AWS CLI profile name (`aws configure --profile lab-readonly` first), or leave the first argument
empty (`tools/run_scoutsuite_aws.sh ""`) and export `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (and
`AWS_SESSION_TOKEN` if using temporary credentials) instead. The script installs ScoutSuite into
`~/.venvs/scoutsuite` on first run, then calls:

```bash
scout aws [--profile <name>] --report-dir <output-dir> --no-browser
```

and prints the path of the HTML report it finds.

### AWS permissions

ScoutSuite reads far more services than GUARDIAN's own scanner does, so GUARDIAN's least-privilege policy
(`tools/aws_guardian_policy.json`) is **not enough** for a full ScoutSuite run. Attach the AWS-managed
**SecurityAudit** policy to the IAM user or role instead (add **ViewOnlyAccess** too if ScoutSuite reports gaps
for services SecurityAudit does not cover). Use an account or a set of resources you are comfortable scanning;
both policies are read-only.

## Run it: GCP

```bash
tools/run_scoutsuite_gcp.sh <PROJECT_ID> [output-dir]
```

What the script does, in order: installs ScoutSuite into `~/.venvs/scoutsuite`, enables the Cloud Resource
Manager API on the project, starts `gcloud auth application-default login` if you are not signed in, then runs

```bash
scout gcp --user-account --project-id <PROJECT_ID> --report-dir <output-dir> --no-browser
```

and prints the path of the HTML report it finds. Nothing is changed in the project apart from enabling that API.

### GCP permissions

The signed-in user needs the **Viewer**, **Security Reviewer** and **Stackdriver Account Viewer** roles on the
project (the roles ScoutSuite's own GCP guide asks for). Use a project that holds only lab resources.

## Comparing either one with GUARDIAN

1. Scan the same account or project in GUARDIAN (Connect tab) on the same day.
2. Export GUARDIAN's findings (Scan Results, Export for research).
3. Keep the ScoutSuite report folder with the export, so both describe the same state of the account.
4. On **Scan Results**, open **Compare with ScoutSuite**, point it at the folder holding the ScoutSuite report folders
   (by default the GUARDIAN folder, where the two scripts write them) and click **Compare and export**. GUARDIAN reads
   the newest report per cloud, pairs each GUARDIAN control with the ScoutSuite rules that check the same thing (the
   fixed, citable table in `modules/tool_compare.py`) and writes `tool_comparison_scoutsuite_<time>.csv`: one row per
   topic with both tools' counts and an agreement column (both flag, both clean, only one flags, nothing to check, or
   checked by one tool only). See RESEARCH_EXPORTS.md for every column. The summary is also saved in the database as an
   evaluation run.

Counts are often in different units (ScoutSuite counts subnets where GUARDIAN counts VPCs; it counts a log metric and
its alert separately), so agreement is judged on whether each tool flagged anything. Where a pair is only partly the
same question (for example ScoutSuite's "any export sink exists" against CIS 2.2's "a sink with no filter"), the row is
marked `partial` and the note says how they differ.

## ScoutSuite and newer Python

ScoutSuite is unmaintained. Its entry point builds its event loop with `asyncio.get_event_loop()` called before
anything is running and with no loop set. Up to Python 3.13 that still worked, with a deprecation warning;
Python 3.14 removed the fallback and made it raise:

```
RuntimeError: There is no current event loop in thread 'MainThread'.
```

This is a known break in ScoutSuite's own code, not a sign of a missing dependency or a bad install, and it
will not go away by trying a different `pip install` or a clean venv on the same Python. Both scripts fix it
themselves: right after installing ScoutSuite into its venv, each one runs
`tools/_scoutsuite_py314_patch.py`, which rewrites the four lines in `ScoutSuite/__main__.py` that build the
loop so a `RuntimeError` there is handled the same way `loop.is_closed()` already was, and the new loop is
explicitly set as current. That one change is enough: every other `asyncio.get_event_loop()` call inside
ScoutSuite runs while that loop is already current, so it is unaffected either way. The patch is applied
in-place inside the venv (never touches anything outside it), prints one line saying what it did, and is safe
to run again -- it checks whether the patch is already there before changing anything.

Verified against a clean ScoutSuite 5.14.0 install on a real Python 3.14.6 interpreter: unpatched, it
reproduces the exact traceback above on the first `scout` call; patched, a complete `scout aws` run against a
local moto mock of AWS fetched every service, ran the rule engine and wrote `aws-<account>.html` with no Python
errors. No separate older Python needs installing --
whatever `python3` ScoutSuite ends up using is fine, including Kali's rolling-release default, which does not
carry older Python versions as separate apt packages.

If a future ScoutSuite release changes those four lines, `_scoutsuite_py314_patch.py` will say it could not
find the pattern to patch rather than silently doing nothing; that is the signal to come back and adjust it.

## Other ScoutSuite problems the scripts handle

- **`Initialization failure: No module named 'pkg_resources'`** (seen on GCP). ScoutSuite pins old Google
  libraries that still import `pkg_resources`, and `setuptools` 82 and newer no longer ships it. Both scripts
  check for it and install `setuptools<81` into the ScoutSuite venv if it is missing.
- **Exit code 200.** ScoutSuite returns 200 when it finished and wrote its report but some API calls failed,
  which is normal on a real account (a service not enabled, a permission missing). The scripts treat that as a
  finished run, point you to `scoutsuite-results/scoutsuite_errors_*.json` for the gaps, and print the report
  path. Any other non-zero code is reported as a failure.
- **The AWS script's first argument is a profile name, not a key.** To use access keys, export them and pass an
  empty profile; the script refuses an argument that looks like an access key ID and prints the safe way to do it:

```bash
read -rp 'Access key ID: ' AWS_ACCESS_KEY_ID; read -rsp 'Secret access key: ' AWS_SECRET_ACCESS_KEY; echo
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
tools/run_scoutsuite_aws.sh ""
```

## Known limits

- ScoutSuite writes `aws-<account>.html` or `gcp-<project>.html` at the top of the output folder, with `inc-*` and
  `scoutsuite-results/` folders beside it. Keep the folder together; the page loads its data from them.
- ScoutSuite and GUARDIAN do not use the same check set, so a difference in counts is expected and is part of
  what the comparison measures, not a fault in either tool.
- The AWS run needs broader read access (SecurityAudit) than GUARDIAN's scanner does; the two tools are
  therefore not run under identical credentials, which is worth stating plainly when the two are compared.
- ScoutSuite reads what each provider's APIs return; an API that is disabled on the account shows up as missing
  data in both tools.

## Azure and safety notes

- Azure is covered: `tools/run_scoutsuite_azure.sh`, with the rule-to-control table in `modules/tool_compare.py`, built from rule IDs in a real ScoutSuite Azure results file. Its secret reaches ScoutSuite inside the process (`tools/_scoutsuite_launch.py`), never on a command line.
- `tools/run_scoutsuite_gcp.sh` never runs `gcloud services enable` or prints an access token. It needs no gcloud at all. The launcher gives `google.auth.default()` the scope that impersonated credentials need.
- ScoutSuite's output lists access key IDs, so the cycle scrubs it with `tools/secret_scan.py --scrub` straight after each run.

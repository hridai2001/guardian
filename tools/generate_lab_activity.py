"""
Generates harmless, READ-ONLY API activity in YOUR OWN lab account (AWS), project (Google Cloud) or subscription
(Azure) so the audit logs have something for GUARDIAN to hunt through. It never creates, changes or deletes anything.

  baseline  - one small, regular round of normal-looking calls every 5 minutes (builds history)
  burst     - a fast discovery burst, calls in other regions, and calls that fail
              (these are the patterns the Isolation Forest should flag)

Every call carries the user agent tag "guardian-lab-activity/22". GUARDIAN's hunt analyses these calls like any
other activity (they are NOT set aside as GUARDIAN's own scan calls), and the events export marks them in the
lab_activity_call column, so lab traffic can always be told apart from real activity afterwards.

Credentials:
  AWS - your normal AWS credential chain (environment variables or ~/.aws).
  GCP - Application Default Credentials: run  gcloud auth application-default login  first. Only google-auth and
        requests are needed (both are in requirements-gcp.txt); the calls go to Google's REST APIs directly.
  Azure - AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET and AZURE_SUBSCRIPTION_ID in the environment.
        Limitation: the Azure Activity Log records writes, not plain reads, so these calls are NOT expected to appear in
        it. They carry the tag, and a run shows how much (if anything) reached the log.
Usage:
  python tools/generate_lab_activity.py baseline --minutes 120
  python tools/generate_lab_activity.py burst
  python tools/generate_lab_activity.py baseline --cloud gcp --project YOUR_PROJECT_ID --minutes 120
  python tools/generate_lab_activity.py burst --cloud gcp --project YOUR_PROJECT_ID
  python tools/generate_lab_activity.py baseline --cloud azure --minutes 120
  python tools/generate_lab_activity.py burst --cloud azure
Wait 5-15 minutes afterwards, then use "Hunt AWS", "Hunt GCP" or "Hunt Azure" in GUARDIAN.

Failed calls are counted by kind (version 20). Only the deliberate reads of nonexistent targets may fail, and only
with a "not found" or "access denied" answer: those are "refused as intended". A refused signature, an expired or
invalid credential, or a clock the cloud does not accept is an AUTHENTICATION failure: the cloud never evaluated the
call, so it says nothing about the lab. Any authentication failure, or a failed call that was meant to succeed, makes
the script exit non-zero, so the cycle reports the burst as failed. Version 19 counted all 144 calls of a burst that
AWS rejected for a slow clock as "refused, as intended".
"""
import argparse
import os
import secrets
import string
import time

LAB_UA = "guardian-lab-activity/22"


# --------------------------------------------------------------------------- AWS

def aws_session():
    import boto3
    from botocore.config import Config
    sess = boto3.Session()
    cfg = Config(user_agent_extra=LAB_UA)
    return sess, cfg


CALLS = {"ok": 0, "refused_as_intended": 0, "auth_failed": 0, "unexpected_failure": 0}
EXAMPLES = {}                   # the first error text of each failing kind, printed at the end

# AWS error codes that mean the request was not authenticated, so the call was never evaluated
AWS_AUTH_CODES = {"SignatureDoesNotMatch", "InvalidSignatureException", "IncompleteSignature", "RequestExpired",
                  "RequestTimeTooSkewed", "InvalidClientTokenId", "UnrecognizedClientException", "ExpiredToken",
                  "ExpiredTokenException", "InvalidAccessKeyId", "AuthFailure", "MissingAuthenticationToken",
                  "InvalidToken", "TokenRefreshRequired"}


def tally(kind: str, intended: bool, detail: str = "") -> None:
    """Counts one call. kind: "ok", "auth" or "refused" (the cloud evaluated the call and said no)."""
    if kind == "ok":
        CALLS["ok"] += 1
        return
    key = "auth_failed" if kind == "auth" else ("refused_as_intended" if intended else "unexpected_failure")
    CALLS[key] += 1
    EXAMPLES.setdefault(key, detail[:200])


def aws_kind(code: str) -> str:
    return "auth" if code in AWS_AUTH_CODES else "refused"


def http_kind(status: int) -> str:
    """Google and Azure REST: 401 is an authentication failure; other 4xx/5xx answers are refusals or errors."""
    return "ok" if status < 400 else ("auth" if status == 401 else "refused")


def summary(wait_text: str) -> int:
    """Prints what happened and returns the exit code: 1 when any call failed authentication or a call meant to work
    failed."""
    print(f"done: {CALLS['ok']} calls succeeded, {CALLS['refused_as_intended']} were refused as intended (reads of "
          f"nonexistent targets), {CALLS['auth_failed']} failed authentication, {CALLS['unexpected_failure']} other "
          f"calls failed.")
    for key, text in EXAMPLES.items():
        print(f"  first {key.replace('_', ' ')}: {text}")
    bad = CALLS["auth_failed"] or CALLS["unexpected_failure"]
    if CALLS["auth_failed"]:
        print("BURST FAILED: the cloud did not accept the credentials or the request signature (check this machine's "
              "clock: tools/preflight.py --clock-only). These calls were never evaluated, so they are not lab activity.")
    elif bad:
        print("BURST FAILED: calls that should have worked were refused (see above).")
    else:
        print(wait_text)
    return 1 if bad else 0


def ghost_name() -> str:
    """A random name that cannot exist, for the reads that are meant to fail."""
    return "guardian-" + "".join(secrets.choice(string.ascii_lowercase) for _ in range(12))


def quiet(fn, *a, _intended=False, **k):
    """One AWS read. _intended=True marks the deliberate reads of nonexistent targets."""
    from botocore.exceptions import ClientError
    try:
        fn(*a, **k)
        tally("ok", _intended)
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code", "")
        tally(aws_kind(code), _intended, f"{code}: {exc}")


def normal_round(sess, cfg):
    quiet(sess.client("sts", config=cfg).get_caller_identity)
    quiet(sess.client("s3", config=cfg).list_buckets)
    quiet(sess.client("ec2", config=cfg).describe_security_groups)
    quiet(sess.client("iam", config=cfg).get_account_summary)


def aws_baseline(minutes):
    sess, cfg = aws_session()
    end = time.time() + minutes * 60
    n = 0
    while time.time() < end:
        normal_round(sess, cfg)
        n += 1
        print(f"baseline round {n} done; next in 5 minutes (Ctrl+C to stop)")
        time.sleep(300)
    return summary("Baseline finished.")


def aws_burst():
    sess, cfg = aws_session()
    s3, ec2, iam = sess.client("s3", config=cfg), sess.client("ec2", config=cfg), sess.client("iam", config=cfg)
    print("discovery burst: 120 rapid calls")
    for _ in range(60):
        quiet(s3.list_buckets)
        quiet(ec2.describe_security_groups)
    for region in ("eu-west-1", "ap-southeast-1", "us-west-2", "sa-east-1"):
        print("calls from", region)
        quiet(sess.client("ec2", region_name=region, config=cfg).describe_security_groups)
        quiet(sess.client("sts", region_name=region, config=cfg).get_caller_identity)
    print("calls that fail (read-only, nonexistent targets)")
    for _ in range(8):
        ghost = ghost_name()
        quiet(s3.get_bucket_policy, Bucket=ghost, _intended=True)
        quiet(iam.get_user, UserName=ghost, _intended=True)
    return summary("Wait 5-15 minutes for CloudTrail.")


# --------------------------------------------------------------------------- Google Cloud (REST, no client libraries)

def gcp_session():
    import google.auth
    from google.auth.transport.requests import AuthorizedSession
    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    session = AuthorizedSession(creds)
    session.headers["User-Agent"] = f"{LAB_UA} {session.headers.get('User-Agent', '')}".strip()
    return session


def _try(session, method, url, _intended=False, **kw):
    """One Google REST call. Version 19 never looked at the HTTP status, so a refused call counted as nothing."""
    from google.auth.exceptions import GoogleAuthError
    try:
        resp = session.request(method, url, timeout=30, **kw)
    except GoogleAuthError as exc:                 # the token could not be obtained or refreshed
        tally("auth", _intended, str(exc))
        return
    except OSError as exc:
        tally("refused", False, f"no answer: {exc}")
        return
    tally(http_kind(resp.status_code), _intended, f"HTTP {resp.status_code} {url.split('?')[0][-80:]}")


def gcp_round(session, project):
    """Harmless reads in your own project; each becomes a Data Access audit log entry."""
    _try(session, "GET", "https://storage.googleapis.com/storage/v1/b", params={"project": project})
    _try(session, "GET", f"https://iam.googleapis.com/v1/projects/{project}/serviceAccounts")
    _try(session, "POST", f"https://cloudresourcemanager.googleapis.com/v3/projects/{project}:getIamPolicy", json={})
    _try(session, "GET", f"https://logging.googleapis.com/v2/projects/{project}/sinks")


def gcp_run(mode, project, minutes):
    session = gcp_session()
    if mode == "burst":
        print("discovery burst: 30 rounds of 4 calls")
        for _ in range(30):
            gcp_round(session, project)
        print("calls that fail (read-only, nonexistent buckets)")
        for _ in range(8):
            _try(session, "GET", f"https://storage.googleapis.com/storage/v1/b/{ghost_name()}", _intended=True)
        return summary("Wait 5-15 minutes for Cloud Audit Logs, then hunt in GUARDIAN.")
    end = time.time() + minutes * 60
    n = 0
    while time.time() < end:
        gcp_round(session, project)
        n += 1
        print(f"gcp round {n} done; next in 5 minutes (Ctrl+C to stop)")
        time.sleep(300)
    return summary("Baseline finished.")


# --------------------------------------------------------------------------- Azure (SDK, read calls only)

def azure_clients():
    from azure.identity import ClientSecretCredential
    from azure.mgmt.compute import ComputeManagementClient
    from azure.mgmt.network import NetworkManagementClient
    from azure.mgmt.resource.subscriptions import SubscriptionClient
    from azure.mgmt.storage import StorageManagementClient
    cred = ClientSecretCredential(os.environ["AZURE_TENANT_ID"], os.environ["AZURE_CLIENT_ID"],
                                  os.environ["AZURE_CLIENT_SECRET"])
    sub = os.environ["AZURE_SUBSCRIPTION_ID"]
    return {"sub": sub, "subs": SubscriptionClient(cred, user_agent=LAB_UA),
            "storage": StorageManagementClient(cred, sub, user_agent=LAB_UA),
            "network": NetworkManagementClient(cred, sub, user_agent=LAB_UA),
            "compute": ComputeManagementClient(cred, sub, user_agent=LAB_UA)}


def _az(fn, *a, _intended=False, **k):
    """One read. Results are consumed because Azure list calls are lazy. ClientAuthenticationError is a subclass of
    HttpResponseError, so it is checked first (version 19 counted it as an intended refusal)."""
    from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
    try:
        out = fn(*a, **k)
        out = list(out) if hasattr(out, "__iter__") and not isinstance(out, (dict, str)) else out
        tally("ok", _intended)
        return out
    except ClientAuthenticationError as exc:
        tally("auth", _intended, str(exc))
    except HttpResponseError as exc:
        tally(http_kind(exc.status_code or 500), _intended, str(exc))
    return None


def azure_round(c):
    _az(c["subs"].subscriptions.get, c["sub"])
    _az(c["storage"].storage_accounts.list)
    _az(c["network"].network_security_groups.list_all)
    _az(c["compute"].virtual_machines.list_all)


def azure_run(mode, minutes):
    clients = azure_clients()
    if mode == "burst":
        print("discovery burst: 30 rounds of 4 calls")
        for _ in range(30):
            azure_round(clients)
        print("calls that fail (read-only, nonexistent storage accounts)")
        for _ in range(8):
            _az(clients["storage"].storage_accounts.get_properties, ghost_name(), ghost_name()[:24], _intended=True)
        return summary("Wait 15 minutes for the Activity Log.")
    end = time.time() + minutes * 60
    n = 0
    while time.time() < end:
        azure_round(clients)
        n += 1
        print(f"azure round {n} done; next in 5 minutes (Ctrl+C to stop)")
        time.sleep(300)
    return summary("Baseline finished.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["baseline", "burst"])
    ap.add_argument("--minutes", type=int, default=120)
    ap.add_argument("--cloud", choices=["aws", "gcp", "azure"], default="aws")
    ap.add_argument("--project", default=None, help="GCP project ID (required for --cloud gcp)")
    args = ap.parse_args()
    if args.cloud == "gcp":
        if not args.project:
            raise SystemExit("--project is required for --cloud gcp")
        rc = gcp_run(args.mode, args.project, args.minutes)
    elif args.cloud == "azure":
        rc = azure_run(args.mode, args.minutes)
    elif args.mode == "baseline":
        rc = aws_baseline(args.minutes)
    else:
        rc = aws_burst()
    raise SystemExit(rc or 0)

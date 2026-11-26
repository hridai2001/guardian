"""
Starts ScoutSuite with two small, in-process adjustments, so nothing is patched on disk and no secret reaches a
command line (where any local user could read it with ps):

  gcp    google.auth.default() is called with the cloud-platform scope. ScoutSuite passes no scope, and impersonated
         Application Default Credentials are refused without one.
  azure  the service principal's values are read from GUARDIAN's usual environment variables and handed to ScoutSuite
         inside this process.

Run by tools/run_scoutsuite_gcp.sh and tools/run_scoutsuite_azure.sh with the ScoutSuite venv's own python. It uses only
ScoutSuite's read-only collection; it makes no cloud call of its own.
"""
import os
import sys

SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]


def _scope_google_default():
    import google.auth
    original = google.auth.default

    def scoped(scopes=None, **kw):
        return original(scopes=scopes or SCOPES, **kw)

    google.auth.default = scoped


def main():
    args = sys.argv[1:]
    if not args:
        raise SystemExit("usage: _scoutsuite_launch.py <gcp|azure> [scout options]")
    provider = args[0]
    if provider == "gcp":
        _scope_google_default()
    elif provider == "azure":
        missing = [v for v in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_SUBSCRIPTION_ID")
                   if not os.environ.get(v)]
        if missing:
            raise SystemExit(f"Missing environment variables: {', '.join(missing)}")
        args += ["--service-principal", "--tenant", os.environ["AZURE_TENANT_ID"],
                 "--client-id", os.environ["AZURE_CLIENT_ID"], "--client-secret", os.environ["AZURE_CLIENT_SECRET"],
                 "--subscriptions", os.environ["AZURE_SUBSCRIPTION_ID"]]
    sys.argv = ["scout"] + args
    from ScoutSuite.__main__ import run_from_cli
    sys.exit(run_from_cli())


if __name__ == "__main__":
    main()

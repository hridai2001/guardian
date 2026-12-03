import os

# The role-based login is covered by its own tests; every other UI test runs as the owner.
os.environ.setdefault("GUARDIAN_AUTH_DISABLED", "1")

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _never_touch_the_real_database_or_exports(tmp_path, monkeypatch):
    """Every test gets its own database and exports folder, so running the tests never changes the user's data."""
    from modules import auth, db, exports, ingest, threat_intel
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "guardian_test.db")
    monkeypatch.setattr(auth, "LOCKOUT_PATH", tmp_path / "lockout.json")
    # tests that run a command-line tool switch on CLI mode; every test starts without it, whatever ran before
    monkeypatch.setattr(auth, "_cli_mode", False)
    # older tests use one-word advisory text; the too-little-text gate has its own tests in test_read_only_guards_and_review.py
    monkeypatch.setattr(threat_intel, "MIN_TEXT_WORDS", 0)
    # this shell may hold real cloud credentials; a test must never see them or the real secrets file
    for name in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_SUBSCRIPTION_ID", "GCP_PROJECT_ID",
                 "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "OTX_API_KEY", "ABUSEIPDB_API_KEY", "NVD_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("modules.creds.SECRETS_PATH", tmp_path / "secrets.toml")
    monkeypatch.setenv("GUARDIAN_INGEST_ROOT", str(tmp_path))
    monkeypatch.setattr(exports, "EXPORT_DIR", tmp_path / "exports")
    # the real expected-administrator list (data/, the author's account) must never reach a test
    monkeypatch.setattr("modules.anomaly_hunt.EXPECTED_ADMINS_FILE", tmp_path / "expected_administrators.txt")
    if hasattr(ingest, "SPOOL_DIR"):
        monkeypatch.setattr(ingest, "SPOOL_DIR", tmp_path / "exports" / "ingested")
    db.init_db()

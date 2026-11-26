"""Version 22: a threat feed that answers with an HTTP 5xx server error is retried before it fails (W6).

No network: requests.get is replaced by a scripted fake and the pauses are recorded instead of slept."""

import json

import pytest
import requests

from modules import db, threat_feeds as tf
from tools import thesis_cycle as tc

OTX_PAGE = {"results": [{"id": "abc123def456", "name": "AWS campaign", "description": "d", "tags": ["aws"],
                         "attack_ids": [], "modified": "2026-11-01T00:00:00"}]}
KEV_PAGE = {"vulnerabilities": []}
NVD_PAGE = {"vulnerabilities": []}


class Resp:
    def __init__(self, status, data=None):
        self.status_code, self._data = status, data or {}

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)


@pytest.fixture
def net(monkeypatch):
    """Scripted answers per URL; records every call and every pause."""
    state = {"script": {}, "calls": [], "pauses": []}

    def fake_get(url, **kwargs):
        state["calls"].append(url)
        answers = state["script"][url]
        return answers.pop(0) if len(answers) > 1 else answers[0]
    monkeypatch.setattr(tf.requests, "get", fake_get)
    monkeypatch.setattr(tf, "_sleep", state["pauses"].append)
    monkeypatch.setattr(tf.creds, "get", lambda s, k: "KEY" if s == "otx" else None)
    tf._retries.clear()
    return state


def test_a_502_followed_by_success_is_retried_and_the_feed_succeeds(net):
    net["script"][tf.OTX_URL] = [Resp(502), Resp(200, OTX_PAGE)]
    items, msg = tf.fetch_otx(queries=("aws",))
    assert [i["advisory_id"] for i in items] == ["OTX:abc123def456"]
    assert net["calls"] == [tf.OTX_URL, tf.OTX_URL]
    assert net["pauses"] == [tf.RETRY_BACKOFF_SECONDS[0]]


def test_persistent_5xx_fails_the_feed_after_two_retries(net):
    net["script"][tf.OTX_URL] = [Resp(503)]
    assert tf.fetch_otx(queries=("aws",)) == ([], "HTTP 503")
    assert len(net["calls"]) == 3 and net["pauses"] == list(tf.RETRY_BACKOFF_SECONDS)


@pytest.mark.parametrize("status", [400, 401, 403, 404, 429])
def test_a_4xx_answer_is_not_retried(net, status):
    net["script"][tf.KEV_URL] = [Resp(status), Resp(200, KEV_PAGE)]
    items, msg = tf.fetch_kev()
    assert items == [] and net["calls"] == [tf.KEV_URL] and net["pauses"] == []


def test_a_network_error_is_not_retried(monkeypatch, net):
    def boom(url, **kwargs):
        net["calls"].append(url)
        raise requests.ConnectionError("x")
    monkeypatch.setattr(tf.requests, "get", boom)
    assert tf.fetch_kev() == ([], "network error (ConnectionError)")
    assert len(net["calls"]) == 1 and net["pauses"] == []


def test_every_attempt_has_a_timeout(monkeypatch, net):
    seen = []
    monkeypatch.setattr(tf.requests, "get", lambda url, **kw: seen.append(kw.get("timeout")) or Resp(503))
    tf.fetch_kev()
    assert seen == [tf.TIMEOUT] * 3


def test_backoff_is_short_and_at_most_two_retries():
    assert len(tf.RETRY_BACKOFF_SECONDS) == 2 and sum(tf.RETRY_BACKOFF_SECONDS) <= 10


def _run_feeds_step(results, monkeypatch):
    monkeypatch.setattr(tc, "RESULTS", results)
    monkeypatch.setattr(db, "save_advisories", lambda items, status: None)
    tc.PROBLEMS.clear()
    return tc.main(["feeds"]), json.loads(results.read_text())


def test_feeds_step_passes_after_a_transient_502_and_names_the_retry(tmp_path, monkeypatch, net):
    net["script"].update({tf.KEV_URL: [Resp(200, {"vulnerabilities": [{
        "cveID": "CVE-2026-1234", "vendorProject": "Acme", "product": "Cloud", "vulnerabilityName": "RCE",
        "dateAdded": "2099-01-01"}]})],
        tf.NVD_URL: [Resp(200, {"vulnerabilities": [{"cve": {"id": "CVE-2026-5678", "descriptions": [
            {"lang": "en", "value": "x"}]}}]})],
        tf.OTX_URL: [Resp(502), Resp(200, OTX_PAGE)]})
    monkeypatch.setattr(tf.time, "sleep", lambda s: None)       # NVD's pause between keywords
    code, out = _run_feeds_step(tmp_path / "cycle_results.json", monkeypatch)
    assert code == 0 and "problems_feeds" not in out
    otx = out["feeds"]["AlienVault OTX"]
    assert otx["ok"] and otx["message"].endswith("(after 1 retry: HTTP 502)")
    assert "retr" not in out["feeds"]["CISA KEV"]["message"]


def test_feeds_step_still_fails_on_persistent_5xx(tmp_path, monkeypatch, net):
    net["script"].update({tf.KEV_URL: [Resp(200, KEV_PAGE)], tf.NVD_URL: [Resp(200, NVD_PAGE)],
                          tf.OTX_URL: [Resp(502)]})
    monkeypatch.setattr(tf.time, "sleep", lambda s: None)
    code, out = _run_feeds_step(tmp_path / "cycle_results.json", monkeypatch)
    assert code == 1
    assert "feed AlienVault OTX failed: HTTP 502 (after 2 retries: HTTP 502, HTTP 502)" in out["problems_feeds"]
    assert out["feeds"]["AlienVault OTX"]["ok"] is False

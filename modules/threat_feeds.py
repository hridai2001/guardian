"""
GUARDIAN -- free threat intelligence feeds (Pillar 2 input).

CISA KEV and NVD need no key. OTX and AbuseIPDB need a free key. Every URL is a
fixed constant; the only user-influenced value sent anywhere is an IP address, and
only after it has been validated as a public IP. Feed text is untrusted: the UI
escapes it before display.

Each fetcher returns (advisories, message). It never raises.

Version 22: a feed that answers with an HTTP 5xx server error is retried up to RETRY_BACKOFF_SECONDS times with a
short pause before it fails. A 4xx answer, a timeout or a network error fails at once, as before, and a feed that
still answers 5xx after the retries fails as before. Retries are named in the feed's message.
"""

import ipaddress
import re
import time
from datetime import datetime, timedelta, timezone

import requests

from modules import auth, creds

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OTX_URL = "https://otx.alienvault.com/api/v1/search/pulses"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
HEADERS = {"User-Agent": "GUARDIAN-research/1.0"}
TIMEOUT = 20
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
ID_RE = re.compile(r"^[A-Za-z0-9]{6,40}$")
RETRY_BACKOFF_SECONDS = (2, 5)     # pause before retry 1 and retry 2 after a 5xx answer
_sleep = time.sleep                # replaced in tests
_retries = []                      # "HTTP 502" for each retry since the last reset


def _get(url, timeout=TIMEOUT, **kwargs):
    """requests.get + raise_for_status, retrying a 5xx answer after each pause in RETRY_BACKOFF_SECONDS. Every
    attempt has a timeout (TIMEOUT unless the caller gives one)."""
    for attempt in range(len(RETRY_BACKOFF_SECONDS) + 1):
        r = requests.get(url, timeout=timeout, **kwargs)
        code = getattr(r, "status_code", None)
        if not isinstance(code, int) or code < 500 or attempt == len(RETRY_BACKOFF_SECONDS):
            r.raise_for_status()
            return r
        _retries.append(f"HTTP {code}")
        _sleep(RETRY_BACKOFF_SECONDS[attempt])


def _err(exc) -> str:
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        code = exc.response.status_code
        return {401: "rejected the API key", 403: "rejected the API key or blocked the request",
                429: "rate limited, try again in a minute"}.get(code, f"HTTP {code}")
    return f"network error ({type(exc).__name__})"


def fetch_kev(days: int = 180, limit: int = 300):
    try:
        r = _get(KEV_URL, headers=HEADERS, timeout=TIMEOUT)
        r.raise_for_status()
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
        items = []
        for v in r.json().get("vulnerabilities", []):
            cve = v.get("cveID", "")
            if not CVE_RE.match(cve) or v.get("dateAdded", "") < cutoff:
                continue
            items.append({
                "vendor": v.get("vendorProject", ""), "product": v.get("product", ""),
                "advisory_id": f"KEV:{cve}",
                "title": f"{cve}: {v.get('vendorProject', '')} {v.get('product', '')} - {v.get('vulnerabilityName', '')}",
                "source": "CISA KEV", "mitre_technique": "-",
                "text": " ".join([v.get("vendorProject", ""), v.get("product", ""), v.get("vulnerabilityName", ""),
                                  v.get("shortDescription", ""), v.get("requiredAction", "")]),
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "published": v.get("dateAdded", "")})
        items.sort(key=lambda i: i["published"], reverse=True)
        return items[:limit], f"{min(len(items), limit)} actively exploited CVEs from the last {days} days"
    except Exception as exc:
        return [], _err(exc)


def cvss_from_metrics(metrics: dict):
    """(score, version) from an NVD 'metrics' object, preferring v3.1, then v4.0, v3.0, v2.0; (None, '') if absent."""
    for key, label in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0"),
                       ("cvssMetricV2", "2.0")):
        entries = (metrics or {}).get(key) or []
        if entries:
            try:
                return float(entries[0]["cvssData"]["baseScore"]), label
            except (KeyError, TypeError, ValueError):
                continue
    return None, ""


def cpe_vendor_product(cve: dict):
    """(vendor, product) from the first CPE in an NVD record's configurations, made readable
    ('google', 'cloud_shell' -> 'Google', 'Cloud Shell'); ('', '') when NVD has no CPE data yet, which is common
    for recent CVEs."""
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = (m.get("criteria") or "").split(":")
                if len(parts) > 4 and parts[3] not in ("*", "-"):
                    def pretty(x):
                        return " ".join(w.capitalize() if w.islower() else w for w in x.replace("_", " ").split())
                    return pretty(parts[3]), pretty(parts[4])
    return "", ""


def _nvd_headers() -> dict:
    key = creds.get("nvd", "api_key")
    return {**HEADERS, "apiKey": key} if key else dict(HEADERS)


def fetch_cvss(cve_id: str):
    """CVSS base score for one CVE from NVD. Returns (score, version, message); score is None when unavailable."""
    if not CVE_RE.match(cve_id or ""):
        return None, "", "not a CVE id"
    try:
        r = _get(NVD_URL, headers=_nvd_headers(), timeout=TIMEOUT, params={"cveId": cve_id})
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities", [])
        if not vulns:
            return None, "", "not found in NVD"
        score, ver = cvss_from_metrics(vulns[0].get("cve", {}).get("metrics", {}))
        return score, ver, "ok" if score is not None else "NVD has no CVSS score for this CVE yet"
    except Exception as exc:
        return None, "", _err(exc)


def cvss_pause() -> float:
    """Seconds to wait between NVD calls: 5 requests per 30 s without a key, 50 per 30 s with one."""
    return 0.7 if creds.get("nvd", "api_key") else 6.5


def fetch_nvd(days: int = 30, keywords=("AWS", "Azure", "Google Cloud")):
    items, end = [], datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    try:
        for i, kw in enumerate(keywords):
            if i:
                time.sleep(1.2)
            r = _get(NVD_URL, headers=_nvd_headers(), timeout=TIMEOUT, params={
                "keywordSearch": kw, "lastModStartDate": start.strftime(fmt),
                "lastModEndDate": end.strftime(fmt), "resultsPerPage": 20})
            r.raise_for_status()
            for v in r.json().get("vulnerabilities", []):
                cve = v.get("cve", {})
                cid = cve.get("id", "")
                if not CVE_RE.match(cid):
                    continue
                desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
                cvss, cvss_ver = cvss_from_metrics(cve.get("metrics", {}))
                score = f" (CVSS {cvss})" if cvss is not None else ""
                vendor, product = cpe_vendor_product(cve)
                items.append({"advisory_id": f"NVD:{cid}", "title": f"{cid}{score}: {desc[:110]}",
                              "vendor": vendor, "product": product,
                              "cvss": cvss, "cvss_version": cvss_ver,
                              "source": "NVD", "mitre_technique": "-", "text": desc,
                              "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
                              "published": cve.get("published", "")[:10]})
        # A CVE that matches more than one keyword comes back once per keyword; it is one advisory (version 16 said
        # "59" while 57 distinct CVEs were stored).
        unique = list({i["advisory_id"]: i for i in items}.values())
        dup = len(items) - len(unique)
        return unique, (f"{len(unique)} recently modified CVEs matching {', '.join(keywords)}"
                        + (f" ({dup} matched more than one keyword)" if dup else ""))
    except Exception as exc:
        return [], _err(exc)


def fetch_otx(queries=("aws", "azure", "gcp", "cloud"), per_query: int = 15):
    key = creds.get("otx", "api_key")
    if not key:
        return [], "no OTX API key configured (free at otx.alienvault.com)"
    items = []
    try:
        for q in queries:
            r = _get(OTX_URL, headers={**HEADERS, "X-OTX-API-KEY": key}, timeout=TIMEOUT,
                             params={"q": q, "limit": per_query, "sort": "-modified"})
            r.raise_for_status()
            for p in r.json().get("results", []):
                pid = str(p.get("id", ""))
                if not ID_RE.match(pid):
                    continue
                attack = p.get("attack_ids") or []
                tech = attack[0].get("id", "-") if attack else "-"
                names = " ".join(a.get("name", "") for a in attack)
                items.append({"advisory_id": f"OTX:{pid}", "title": str(p.get("name", ""))[:200],
                              "source": "AlienVault OTX", "mitre_technique": tech,
                              "text": " ".join([str(p.get("name", "")), str(p.get("description", "")),
                                                " ".join(map(str, p.get("tags") or [])), names]),
                              "url": f"https://otx.alienvault.com/pulse/{pid}",
                              "published": str(p.get("modified", ""))[:10]})
        unique = list({i["advisory_id"]: i for i in items}.values())
        merged = merge_recurring(unique)
        dropped = len(unique) - len(merged)
        note = f" ({dropped} repeat editions of recurring pulses merged)" if dropped else ""
        return merged, f"{len(merged)} cloud-related pulses{note}"
    except Exception as exc:
        return [], _err(exc)


_MONTHS = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*"
_EDITION_PARTS = [
    re.compile(r"\b\d{4}-\d{2}(?:-\d{2})?\b"),                                  # 2026-10-21, 2026-10
    re.compile(rf"\b{_MONTHS}\.? \d{{1,2}},? \d{{4}}\b", re.I),                     # Oct 23, 2026
    re.compile(rf"\b\d{{1,2}} {_MONTHS} \d{{4}}\b", re.I),                            # 23 Oct 2026
    re.compile(r"\bpart \d+\s*/\s*\d+\b", re.I),                                    # Part 53/566
    re.compile(r"\b(?:for|on)\s*$", re.I),
]


def edition_key(title: str) -> str:
    """A pulse title with its dates and part numbers removed, so daily or split editions of one recurring feed
    ("Phishing | Oct 22, 2026 | Part 106/566", "AWS Credentials File Grab Hosts for 2026-10-21") share a key."""
    t = title or ""
    for rx in _EDITION_PARTS[:-1]:
        t = rx.sub(" ", t)
    t = re.sub(r"[\s|,\-]+", " ", t).strip().lower()
    return _EDITION_PARTS[-1].sub("", t).strip()


def merge_recurring(items: list) -> list:
    """Keeps the newest edition of each recurring OTX pulse (same title once dates and part numbers are removed,
    including exact repeats) and notes in its text how many editions were merged, so one IOC series does not take
    several places in the ranking. Items whose title is only a date are left alone."""
    groups = {}
    for i in items:
        key = edition_key(i.get("title", ""))
        groups.setdefault(key or i["advisory_id"], []).append(i)
    out = []
    for group in groups.values():
        group.sort(key=lambda i: (i.get("published", ""), i["advisory_id"]), reverse=True)
        keep = dict(group[0])
        if len(group) > 1:
            keep["text"] = f"{keep.get('text', '')} Recurring pulse: {len(group)} editions merged, newest kept."
            keep["editions"] = len(group)
        out.append(keep)
    return out


@auth.requires("refresh_feeds")
def refresh_all():
    """Returns (advisories, {feed: (ok, message, count)})."""
    out, status = {}, {}
    for name, fn in (("CISA KEV", fetch_kev), ("NVD", fetch_nvd), ("AlienVault OTX", fetch_otx)):
        _retries.clear()
        items, msg = fn()
        if _retries:
            msg = f"{msg} (after {len(_retries)} retr{'y' if len(_retries) == 1 else 'ies'}: {', '.join(_retries)})"
        status[name] = (bool(items), msg, len(items))
        for i in items:
            out[i["advisory_id"]] = i
    return list(out.values()), status


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


@auth.requires("lookup_ip")
def abuseipdb_lookup(ip: str):
    """Returns (result_dict | None, message)."""
    if not is_public_ip(ip):
        return None, "private or non-routable address skipped"
    key = creds.get("abuseipdb", "api_key")
    if not key:
        return None, "no AbuseIPDB API key configured"
    try:
        r = _get(ABUSE_URL, headers={**HEADERS, "Key": key, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=TIMEOUT)
        r.raise_for_status()
        d = r.json()["data"]
        return {"score": int(d.get("abuseConfidenceScore", 0)), "country": d.get("countryCode") or "",
                "isp": d.get("isp") or "", "reports": int(d.get("totalReports", 0))}, "ok"
    except Exception as exc:
        return None, _err(exc)

"""
GUARDIAN -- real log sources for Pillar 3 (read-only).

AWS: CloudTrail LookupEvents (management events, last 90 days, no trail required;
     events appear 5-15 minutes after they happen), read from every enabled region.
GCP: Cloud Audit Logs, Admin Activity and Data Access, via Cloud Logging.
Azure: the subscription's Activity Log (read-only, 90 days, Reader role). It records control-plane writes and actions,
       not plain reads, so a read-only scanner or lab script leaves little or nothing in it, and it does not record a
       user agent, so calls cannot be recognised by tag. Each operation appears as Started then Succeeded or Failed;
       only the final record is kept, so one call counts once.

All are normalised to: time (aware datetime), actor, ip, region, name, service,
error, root, raw.
"""

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

from modules import auth, cloud_connectors as cc


def _valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return value
    except (ValueError, TypeError):
        return None


def is_service_linked_role(ident: dict) -> bool:
    """True for AWS service-linked roles (AWSServiceRoleForAccessAnalyzer, ...ForResourceExplorer, ...). Only the
    owning AWS service can assume them, so their calls are AWS's own automation, not a person in the account."""
    arn = str(ident.get("arn") or "")
    issuer = str((((ident.get("sessionContext") or {}).get("sessionIssuer")) or {}).get("arn") or "")
    return ":assumed-role/AWSServiceRoleFor" in arn or "/aws-service-role/" in issuer


def console_login_failure(rec: dict):
    """CloudTrail records a failed console sign-in with no errorCode, only responseElements.ConsoleLogin = "Failure"."""
    resp = rec.get("responseElements")
    if rec.get("eventName") == "ConsoleLogin" and isinstance(resp, dict) and resp.get("ConsoleLogin") == "Failure":
        msg = rec.get("errorMessage")
        return msg if isinstance(msg, str) and msg else "ConsoleLogin failed"
    return None


def normalize_cloudtrail(evt: dict):
    detail = json.loads(evt.get("CloudTrailEvent") or "{}")
    ident = detail.get("userIdentity", {})
    if ident.get("type") == "AWSService":
        return None
    actor = ident.get("userName") or ident.get("arn") or evt.get("Username") or "unknown"
    when = evt["EventTime"] if evt["EventTime"].tzinfo else evt["EventTime"].replace(tzinfo=timezone.utc)
    return {
        "time": when.astimezone(timezone.utc),      # boto3 returns the laptop's local time zone; exports say UTC
        "service_role": is_service_linked_role(ident),
        "actor": actor,
        "ip": _valid_ip(detail.get("sourceIPAddress")),
        "region": detail.get("awsRegion"),
        "name": evt.get("EventName", ""),
        "service": evt.get("EventSource", ""),
        "error": detail.get("errorCode") or console_login_failure(detail),
        "root": ident.get("type") == "Root",
        "agent": str(detail.get("userAgent") or ""),
        "raw": detail,
    }


WRITE_CAP = 20000          # per region; write events are what attacks change, so this limit is set high


@auth.requires("run_hunt")
def fetch_aws_events(hours: int = 72, max_events: int = 3000, info: dict = None, write_cap: int = WRITE_CAP) -> list:
    """CloudTrail LookupEvents from EVERY enabled region, read in parallel. LookupEvents is regional: each region
    only returns the management events that happened in it (global services such as IAM appear in us-east-1),
    so reading just the home region would miss, for example, instances launched in an unused region.

    Two passes per region (version 16). Write events (ReadOnly = false) are read first, up to write_cap; read-only
    events are read second, up to max_events. Before version 16 one newest-first pass was capped at max_events,
    and scanners' read calls (GUARDIAN's, ScoutSuite's) filled the cap in the home region, so a 7-day look-back
    there only reached back about two days. Writes -- where account changes and most attacks show up -- are now
    never crowded out by reads. info (if given) receives what was read, capped or unreadable in each region."""
    session, home = cc.aws_session()
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    try:
        regions = sorted(r["RegionName"] for r in session.client("ec2").describe_regions()["Regions"])
    except Exception as exc:
        regions = sorted({home, "us-east-1"})
        if info is not None:
            info["region_list_error"] = cc._clean(exc)

    # clients are created here, in this thread (a boto3 Session is not thread-safe; its clients are)
    clients = {reg: session.client("cloudtrail", region_name=reg) for reg in regions}

    def one(reg):
        try:
            client = clients[reg]
            got = {}
            for flag, cap in (("false", write_cap), ("true", max_events)):
                got[flag] = []
                for page in client.get_paginator("lookup_events").paginate(
                        LookupAttributes=[{"AttributeKey": "ReadOnly", "AttributeValue": flag}],
                        StartTime=start, EndTime=end, PaginationConfig={"MaxItems": cap}):
                    got[flag].extend(page["Events"])
            return reg, got, None
        except Exception as exc:
            return reg, {}, cc._clean(exc)

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(one, regions))
    failed = {reg: err for reg, _, err in results if err}
    if len(failed) == len(results):
        reg, err = next(iter(failed.items()))
        raise cc.ConnectorError(f"CloudTrail lookup failed in every region (first: {reg}: {err})")
    events, seen = [], set()
    writes, reads, reached = {}, {}, {}
    for reg, got, err in results:
        if err:
            continue
        writes[reg], reads[reg] = len(got["false"]), len(got["true"])
        if reads[reg] >= max_events and got["true"]:
            # newest first, so the oldest read-only event read is how far back that region's read history reaches
            oldest = min(e["EventTime"] for e in got["true"])
            oldest = oldest if oldest.tzinfo else oldest.replace(tzinfo=timezone.utc)
            reached[reg] = oldest.astimezone(timezone.utc)
        for evt in got["false"] + got["true"]:
            if evt["EventId"] in seen:
                continue
            seen.add(evt["EventId"])
            norm = normalize_cloudtrail(evt)
            if norm:
                events.append(norm)
    if info is not None:
        info.update({"regions_read": sorted(writes), "regions_failed": failed,
                     "regions_capped": sorted(r for r, n in reads.items() if n >= max_events),
                     "regions_write_capped": sorted(r for r, n in writes.items() if n >= write_cap),
                     "events_by_region": {r: writes[r] + reads[r] for r in writes if writes[r] + reads[r]},
                     "writes_by_region": {r: n for r, n in writes.items() if n},
                     "read_limit": max_events, "look_back_start": start,
                     "read_reached": reached})
    return events


def describe_fetch(info: dict) -> str:
    """One sentence for the hunt note: how many regions were read and where something was missed."""
    if info and "gcp_entries_read" in info:
        return (f"{info['gcp_entries_read']} Cloud Audit Log entries read"
                + (", stopping at the event limit, so older entries were not read." if info.get("gcp_capped") else "."))
    if info and "azure_records_read" in info:
        return (f"{info['azure_records_read']} Activity Log records read, {'stopping at the event limit' if info.get('azure_capped') else 'all in the look-back'}. "
                "The Activity Log records writes and actions, not plain reads, and no user agent, so read-only lab or "
                "scan calls are not expected in it.")
    if not info or "regions_read" not in info:
        return ""
    busy = ", ".join(f"{r} {n}" for r, n in sorted(info["events_by_region"].items(), key=lambda kv: -kv[1]))
    out = f"CloudTrail read in {len(info['regions_read'])} regions (events per region: {busy or 'none'})."
    if "writes_by_region" in info:
        total = sum(info["writes_by_region"].values())
        lead = "" if info.get("regions_write_capped") else "All "
        out += f" {lead}{total} write events in the look-back were read first."
    if info.get("regions_write_capped"):
        out += (f" Write events reached the limit in {', '.join(info['regions_write_capped'])}, so the oldest writes "
                f"there were not read.")
    if info.get("regions_capped"):
        limit = info.get("read_limit")
        reached = info.get("read_reached") or {}
        start = info.get("look_back_start")
        where = "; ".join(f"{r} back to {reached[r]:%Y-%m-%d %H:%M} UTC" if r in reached else r
                          for r in info["regions_capped"])
        out += (f" Read-only events reached the per-region limit{f' of {limit:,}' if limit else ''} in "
                f"{len(info['regions_capped'])} region(s), so read-only history there is shorter than the look-back"
                f"{f' (which starts {start:%Y-%m-%d %H:%M} UTC)' if start else ''}: {where}. Write events were all "
                f"read. Raise the read-only limit to read further back.")
    if info.get("regions_failed"):
        out += f" Could not read {', '.join(sorted(info['regions_failed']))}."
    if info.get("region_list_error"):
        out += " The region list could not be read, so only the home region and us-east-1 were searched."
    return out


def _parse_ts(ts: str):
    ts = re.sub(r"(\.\d{6})\d+", r"\1", ts).replace("Z", "+00:00")
    return datetime.fromisoformat(ts)


def normalize_gcp(entry: dict):
    payload = entry.get("protoPayload") or {}
    if not payload:
        return None
    code = (payload.get("status") or {}).get("code")
    labels = (entry.get("resource") or {}).get("labels") or {}
    meta = payload.get("requestMetadata") or {}
    return {
        "time": _parse_ts(entry["timestamp"]),
        "actor": (payload.get("authenticationInfo") or {}).get("principalEmail", "unknown"),
        "ip": _valid_ip(meta.get("callerIp")),
        "region": labels.get("location") or labels.get("region") or labels.get("zone"),
        "name": payload.get("methodName", ""),
        "service": payload.get("serviceName", ""),
        "error": None if code in (None, 0) else f"code {code}",
        "root": False,
        "agent": str(meta.get("callerSuppliedUserAgent") or ""),
        "raw": entry,          # the whole log entry (insertId, timestamp, logName, resource, protoPayload, ...)
    }


@auth.requires("run_hunt")
def fetch_gcp_events(hours: int = 72, max_events: int = 1500, info: dict = None) -> list:
    """Cloud Audit Log entries over the Logging REST API (entries:list), through the GUARDIAN-tagged session, so
    the hunt's own log reads are recognisable too. Entries come back in their JSON form, newest first."""
    project, credentials = cc.gcp_credentials()
    session = cc.gcp_rest_session(credentials)
    start = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {"resourceNames": [f"projects/{project}"],
            "filter": f'logName:"cloudaudit.googleapis.com" AND timestamp>="{start}"',
            "orderBy": "timestamp desc", "pageSize": min(1000, max_events)}
    events, raw = [], 0
    try:
        for _ in range(100):
            page = cc._gcp_post(session, f"{cc.GCP_LOGGING}/entries:list", body, project)
            for entry in page.get("entries", []):
                raw += 1
                norm = normalize_gcp(entry)
                if norm:
                    events.append(norm)
                if raw >= max_events:
                    break
            token = page.get("nextPageToken")
            if raw >= max_events or not token:
                break
            body = {**body, "pageToken": token}
    except Exception as exc:
        raise cc.ConnectorError(f"Cloud Logging query failed: {cc._clean(exc)}")
    if info is not None:
        info["gcp_entries_read"] = raw
        info["gcp_capped"] = raw >= max_events
    return events


def _text(value) -> str:
    """Azure gives some fields as {"value": ..., "localized_value": ...}."""
    if isinstance(value, dict):
        return str(value.get("value") or value.get("localized_value") or "")
    return str(value or "")


def _azure_time(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return _parse_ts(str(value)).astimezone(timezone.utc)


def normalize_azure(rec: dict):
    """One Activity Log record (EventData.as_dict(): snake_case keys) -> event, or None for the 'Started' half of an
    operation, and for records with no operation or time. claims, authorization and the raw properties are dropped: they
    hold token details that an audit export does not need."""
    status = _text(rec.get("status"))
    name = _text(rec.get("operation_name"))
    stamp = rec.get("event_timestamp")
    if not name or not stamp or status in ("Started", "Accepted", "Running"):
        return None
    http = rec.get("http_request") if isinstance(rec.get("http_request"), dict) else {}
    claims = rec.get("claims") if isinstance(rec.get("claims"), dict) else {}
    keep = ("event_timestamp", "operation_name", "status", "sub_status", "caller", "resource_id", "resource_group_name",
            "resource_provider_name", "resource_type", "category", "level", "correlation_id", "event_data_id")
    raw = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in rec.items() if k in keep}
    if http.get("method"):
        raw["http_method"] = http["method"]
    return {
        "time": _azure_time(stamp),
        "actor": str(rec.get("caller") or "unknown")[:200],
        "ip": _valid_ip(http.get("client_ip_address") or claims.get("ipaddr")),
        "region": None,
        "name": name,
        "service": _text(rec.get("resource_provider_name")),
        "error": (_text(rec.get("sub_status")) or status) if status == "Failed" else None,
        "root": False,
        "agent": "",
        "raw": raw,
    }


@auth.requires("run_hunt")
def fetch_azure_events(hours: int = 72, max_events: int = 20000, info: dict = None) -> list:
    """The subscription's Activity Log over the same look-back, newest first, through the Azure SDK (read-only)."""
    cred, sub = cc.azure_credential()
    try:
        from azure.mgmt.monitor import MonitorManagementClient
    except ImportError:
        raise cc.ConnectorError("azure-mgmt-monitor is not installed. Run: ./install.sh --azure")
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    window = f"eventTimestamp ge '{start:%Y-%m-%dT%H:%M:%SZ}' and eventTimestamp le '{end:%Y-%m-%dT%H:%M:%SZ}'"
    events, raw = [], 0
    try:
        for rec in MonitorManagementClient(cred, sub, user_agent=cc.GUARDIAN_UA).activity_logs.list(filter=window):
            raw += 1
            norm = normalize_azure(rec.as_dict())
            if norm:
                events.append(norm)
            if raw >= max_events:
                break
    except Exception as exc:
        raise cc.ConnectorError(f"Azure Activity Log query failed: {cc._clean(exc)}")
    if info is not None:
        info["azure_records_read"] = raw
        info["azure_capped"] = raw >= max_events
    return events

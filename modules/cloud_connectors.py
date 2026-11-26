"""
GUARDIAN -- live cloud connectors (read-only).

Every function raises ConnectorError with a readable message when credentials are missing or rejected.
Individual checks that fail (access denied, API not enabled) are recorded in facts["errors"] and surface as
'unknown' findings. Nothing here ever falls back to demo data.

AWS is scanned across every enabled region in parallel. Facts also carry an "inventory" (what exists in the
account) and a list of native security services with their status, for the Inventory and Overview tabs.
"""

import csv
import io
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from modules import auth, creds
from modules.redact import scrub


class ConnectorError(Exception):
    pass


# Every request GUARDIAN makes carries this tag in its user agent. CloudTrail records it in "userAgent" and Cloud
# Audit Logs in "callerSuppliedUserAgent", so the hunt can set GUARDIAN's own read-only calls aside by the tag
# instead of by account name: GCP scans run under the user's own Google login, and an attacker using a stolen
# scanner key would not carry the tag.
GUARDIAN_UA = "GUARDIAN/22"
UA_TAG = "GUARDIAN/"
GCP_SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]


def boto3_session(ak: str, sk: str, region: str):
    """A boto3 session whose every client sends the GUARDIAN user-agent tag."""
    try:
        import boto3
        import botocore.session
        from botocore.config import Config
    except ImportError:
        raise ConnectorError("boto3 is not installed. Run: ./install.sh")
    core = botocore.session.get_session()
    core.set_default_client_config(Config(user_agent_extra=GUARDIAN_UA))
    return boto3.Session(botocore_session=core, aws_access_key_id=ak, aws_secret_access_key=sk, region_name=region)


def gcp_rest_session(credentials):
    """An authorised requests session for Google REST APIs, tagged like the client libraries."""
    from google.auth.transport.requests import AuthorizedSession
    session = AuthorizedSession(credentials)
    session.headers["User-Agent"] = f"{GUARDIAN_UA} {session.headers.get('User-Agent', '')}".strip()
    return session


def _clean(exc: Exception) -> str:
    """An error as one short line for the screen, database and logs, with any secret removed."""
    return scrub(" ".join(str(exc).split()))[:300]


# ---------------------------------------------------------------------------
# Clock skew (version 20)
# ---------------------------------------------------------------------------
# In the second v19 cycle this machine's clock was 18 min 47 s slow: AWS rejected every signed request, and nothing
# in GUARDIAN noticed before the cycle had run. Each cloud's HTTP "Date" header carries the server's own time, on
# success and on error replies alike, so it can be read even when the skew makes the request itself fail.
CLOCK_SKEW_LIMIT = 60.0       # seconds; AWS refuses signatures beyond 5 to 15 minutes, so 60 s leaves a wide margin


def clock_skew(date_header: str, sent: float, received: float) -> float:
    """Seconds this machine's clock is AHEAD of the server (negative: behind). The Date header has whole seconds and is
    stamped while the request is in flight, so the local time compared is the midpoint of sending and receiving, and
    the server time is taken half a second into its stated second."""
    from email.utils import parsedate_to_datetime
    if not date_header:
        raise ConnectorError("the reply carried no Date header")
    server = parsedate_to_datetime(date_header).timestamp() + 0.5
    return round((sent + received) / 2 - server, 1)


def _requests_skew(resp) -> float:
    """Skew from a requests response: resp.elapsed covers only the request itself, not a token refresh before it."""
    received = time.time()
    return clock_skew(resp.headers.get("Date", ""), received - resp.elapsed.total_seconds(), received)


def server_clock(cloud: str) -> dict:
    """{"cloud", "skew_seconds", "server_date"} from one read-only identity request to the cloud. The reply's status does
    not matter, only its Date header. Raises ConnectorError when no reply arrives at all."""
    if cloud == "AWS":
        from botocore.config import Config
        from botocore.exceptions import ClientError
        session, _ = aws_session()
        sts = session.client("sts", config=Config(retries={"max_attempts": 1, "mode": "standard"}))
        sent = time.time()
        try:
            headers = sts.get_caller_identity()["ResponseMetadata"]["HTTPHeaders"]
        except ClientError as exc:          # a refused request (for example "Signature expired") still has the header
            headers = (exc.response.get("ResponseMetadata") or {}).get("HTTPHeaders") or {}
        except Exception as exc:
            raise ConnectorError(f"AWS did not answer: {_clean(exc)}")
        received = time.time()
        date = headers.get("date", "")
        return {"cloud": cloud, "skew_seconds": clock_skew(date, sent, received), "server_date": date}
    if cloud == "GCP":
        project, credentials = gcp_credentials()
        try:
            resp = gcp_rest_session(credentials).get(f"{GCP_CRM}/projects/{project}", timeout=20)
        except Exception as exc:
            raise ConnectorError(f"GCP did not answer: {_clean(exc)}")
        return {"cloud": cloud, "skew_seconds": _requests_skew(resp), "server_date": resp.headers.get("Date", "")}
    if cloud == "Azure":
        import requests
        cred, sub = azure_credential()
        try:
            token = cred.get_token("https://management.azure.com/.default").token
            resp = requests.get(f"https://management.azure.com/subscriptions/{sub}", params={"api-version": "2022-12-01"},
                                headers={"Authorization": f"Bearer {token}", "User-Agent": GUARDIAN_UA}, timeout=20)
        except Exception as exc:
            raise ConnectorError(f"Azure did not answer: {_clean(exc)}")
        return {"cloud": cloud, "skew_seconds": _requests_skew(resp), "server_date": resp.headers.get("Date", "")}
    raise ValueError(f"unknown cloud {cloud}")


# ---------------------------------------------------------------------------
# AWS: pure helpers (unit tested)
# ---------------------------------------------------------------------------

def open_sgs(security_groups: list) -> list:
    """Security groups open to 0.0.0.0/0 or ::/0 on SSH, RDP, or all traffic."""
    found = []
    for sg in security_groups:
        ports = []
        for perm in sg.get("IpPermissions", []):
            world = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])) or \
                    any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
            if not world:
                continue
            proto = perm.get("IpProtocol")
            lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
            if proto == "-1":
                ports.append("all traffic")
            elif lo is not None and hi is not None and (lo <= 22 <= hi or lo <= 3389 <= hi):
                ports.append(f"{lo}" if lo == hi else f"{lo}-{hi}")
        if ports:
            found.append({"id": sg["GroupId"], "name": sg.get("GroupName", ""), "ports": ", ".join(sorted(set(ports))),
                          "admin": True})
    return found


ADMIN_PORTS = (22, 3389)


def nacl_open_admin(acl: dict) -> str:
    """Which admin ports (22, 3389) a network ACL lets in from 0.0.0.0/0 or ::/0, as '22, 3389' or ''. NACL rules
    are evaluated in rule-number order and the first match wins, so a lower-numbered deny protects the port even
    when a later rule allows everything (the default NACL's rule 100 allows all traffic)."""
    rules = sorted((e for e in acl.get("Entries", []) if not e.get("Egress")), key=lambda e: e.get("RuleNumber", 32767))
    open_ports = []
    for port in ADMIN_PORTS:
        for e in rules:
            if e.get("CidrBlock") != "0.0.0.0/0" and e.get("Ipv6CidrBlock") != "::/0":
                continue
            proto = str(e.get("Protocol"))
            rng = e.get("PortRange") or {}
            if proto == "-1" or (proto == "6" and rng.get("From", 0) <= port <= rng.get("To", 65535)):
                if e.get("RuleAction") == "allow":
                    open_ports.append(str(port))
                break
    return ", ".join(open_ports)


def policy_is_full_admin(document: dict) -> bool:
    """True when a policy document has an Allow statement for Action '*' on Resource '*' (CIS 'full *:*')."""
    stmts = document.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st_ in stmts:
        if st_.get("Effect") != "Allow" or st_.get("Condition"):
            continue
        actions = st_.get("Action", [])
        resources = st_.get("Resource", [])
        actions = [actions] if isinstance(actions, str) else actions
        resources = [resources] if isinstance(resources, str) else resources
        if "*" in actions and "*" in resources:
            return True
    return False


def policy_allows_public(policy: dict) -> bool:
    """True if any unconditional Allow statement grants access to Principal '*'."""
    stmts = policy.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st_ in stmts:
        if st_.get("Effect") != "Allow" or st_.get("Condition"):
            continue
        principal = st_.get("Principal")
        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"])):
            return True
    return False


def policy_enforces_tls(policy: dict) -> bool:
    """True if the policy denies requests made without TLS (aws:SecureTransport = false)."""
    stmts = policy.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st_ in stmts:
        if st_.get("Effect") != "Deny":
            continue
        cond = json.dumps(st_.get("Condition", {})).lower().replace(" ", "")
        if "securetransport" in cond and "false" in cond:
            return True
    return False


def _days_since(value, now):
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    try:
        return (now - datetime.fromisoformat(value.replace("Z", "+00:00"))).days
    except ValueError:
        return None


def _is_stale(has_pw: bool, pw_days, age: int, keys: list) -> bool:
    """Credentials count as stale when unused for more than 45 days (never used counts from creation)."""
    if has_pw and ((pw_days is None and age > 45) or (pw_days is not None and pw_days > 45)):
        return True
    return any((k["last_used_days"] is None and k["rotated_days"] > 45) or
               (k["last_used_days"] is not None and k["last_used_days"] > 45) for k in keys)


def parse_credential_report(rows: list, now: datetime = None) -> dict:
    """Turns the IAM credential report into the root summary and a list of users."""
    now = now or datetime.now(timezone.utc)
    root, users = None, []
    for r in rows:
        keys = []
        for n in ("1", "2"):
            if r.get(f"access_key_{n}_active") == "true":
                keys.append({"n": n, "active": True,
                             "rotated_days": _days_since(r.get(f"access_key_{n}_last_rotated"), now) or 0,
                             "last_used_days": _days_since(r.get(f"access_key_{n}_last_used_date"), now)})
        pw_used = _days_since(r.get("password_last_used"), now)
        if r["user"] == "<root_account>":
            used = [d for d in [pw_used] + [k["last_used_days"] for k in keys] if d is not None]
            root = {"mfa": r.get("mfa_active") == "true", "access_keys": bool(keys),
                    "used_recently": any(d <= 30 for d in used), "last_used_days": min(used) if used else None,
                    "key_count": len(keys)}
            continue
        has_pw = r.get("password_enabled") == "true"
        age = _days_since(r.get("user_creation_time"), now) or 0
        users.append({"name": r["user"], "has_password": has_pw, "mfa": r.get("mfa_active") == "true",
                      "keys": keys, "stale": _is_stale(has_pw, pw_used, age, keys), "age_days": age,
                      "password_last_used_days": pw_used})
    return {"root": root, "users": users}


# ---------------------------------------------------------------------------
# AWS: collection
# ---------------------------------------------------------------------------

def _aws_creds():
    ak = creds.get("aws", "access_key_id")
    sk = creds.get("aws", "secret_access_key")
    if not (ak and sk):
        raise ConnectorError("No AWS credentials configured.")
    return ak, sk, creds.get("aws", "region") or "us-east-1"


def aws_session():
    ak, sk, region = _aws_creds()
    return boto3_session(ak, sk, region), region


def aws_identity() -> dict:
    session, region = aws_session()
    try:
        ident = session.client("sts").get_caller_identity()
    except Exception as exc:
        raise ConnectorError(f"AWS rejected the credentials: {_clean(exc)}")
    return {"account_id": ident["Account"], "arn": ident["Arn"], "region": region}


def _bucket_public(s3, name: str):
    """True / False, or None when access was denied and nothing proved the bucket public."""
    from botocore.exceptions import ClientError
    unresolved = False
    try:
        if s3.get_bucket_policy_status(Bucket=name).get("PolicyStatus", {}).get("IsPublic"):
            return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
            unresolved = True
    try:
        cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        if all(cfg.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls",
                                    "BlockPublicPolicy", "RestrictPublicBuckets")):
            return False
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            unresolved = True
    try:
        if policy_allows_public(json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])):
            return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
            unresolved = True
    try:
        for grant in s3.get_bucket_acl(Bucket=name).get("Grants", []):
            uri = grant.get("Grantee", {}).get("URI", "")
            if uri.endswith("/AllUsers") or uri.endswith("/AuthenticatedUsers"):
                return True
    except ClientError:
        unresolved = True
    return None if unresolved else False


def _bucket_details(s3, name: str) -> dict:
    from botocore.exceptions import ClientError
    d = {"name": name, "public": _bucket_public(s3, name), "versioning": None, "logging": None, "ssl_only": None,
         "mfa_delete": None}
    try:
        ver = s3.get_bucket_versioning(Bucket=name)
        d["versioning"] = ver.get("Status") == "Enabled"
        d["mfa_delete"] = ver.get("MFADelete") == "Enabled"
    except ClientError:
        pass
    try:
        d["logging"] = "LoggingEnabled" in s3.get_bucket_logging(Bucket=name)
    except ClientError:
        pass
    try:
        d["ssl_only"] = policy_enforces_tls(json.loads(s3.get_bucket_policy(Bucket=name)["Policy"]))
    except ClientError as exc:
        d["ssl_only"] = False if exc.response["Error"]["Code"] == "NoSuchBucketPolicy" else None
    return d


_REPORT_TIME = {}


def _credential_report(iam) -> list:
    """The IAM credential report rows. AWS regenerates the report at most every 4 hours, so its 'last used' dates can
    be hours old; the time it was generated is kept in _REPORT_TIME for the evidence text."""
    for _ in range(12):
        if iam.generate_credential_report().get("State") == "COMPLETE":
            break
        time.sleep(1.5)
    report = iam.get_credential_report()
    _REPORT_TIME["generated"] = report.get("GeneratedTime")
    return list(csv.DictReader(io.StringIO(report["Content"].decode())))


def root_activity_from_cloudtrail(session, regions, days: int = 30):
    """Most recent root-user event in CloudTrail event history (LookupEvents, Username = root) within `days`, as
    {"time", "event", "region", "signin"}, or None when there was none; "signin" is the most recent ConsoleLogin as
    {"time", "region"} (or None). Raises when CloudTrail could not be read anywhere.

    Every region given is searched (version 17). AWS sign-in is regional: a console sign-in through
    us-west-2.signin.aws.amazon.com is recorded in us-west-2, so version 16, which searched only the home region and
    us-east-1, reported an 11-day-old sign-in while a sign-in from the evening before sat in us-west-2. Regions are
    read in parallel; each needs two short lookups."""
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    wanted = sorted(set(regions) | {"us-east-1"})
    clients = {reg: session.client("cloudtrail", region_name=reg) for reg in wanted}   # created here: thread safety

    def when_of(evt):
        t = evt["EventTime"] if evt["EventTime"].tzinfo else evt["EventTime"].replace(tzinfo=timezone.utc)
        return t.astimezone(timezone.utc)

    def one(reg):
        ct, best, signin, errs = clients[reg], None, None, []
        try:
            for page in ct.get_paginator("lookup_events").paginate(
                    LookupAttributes=[{"AttributeKey": "Username", "AttributeValue": "root"}],
                    StartTime=start, EndTime=end, PaginationConfig={"MaxItems": 50}):
                for evt in page.get("Events", []):
                    when = when_of(evt)
                    if best is None or when > best["time"]:
                        best = {"time": when, "event": evt.get("EventName", ""), "region": reg}
                    if evt.get("EventName") == "ConsoleLogin" and (signin is None or when > signin["time"]):
                        signin = {"time": when, "region": reg}
        except Exception as exc:
            errs.append(_clean(exc))
        try:
            # A busy console session can push the sign-in past the 50 newest root events, so sign-ins are looked up
            # on their own as well (LookupEvents takes one attribute, so this is a ConsoleLogin query filtered to root).
            for page in ct.get_paginator("lookup_events").paginate(
                    LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "ConsoleLogin"}],
                    StartTime=start, EndTime=end, PaginationConfig={"MaxItems": 200}):
                for evt in page.get("Events", []):
                    ident = (json.loads(evt.get("CloudTrailEvent") or "{}").get("userIdentity") or {})
                    if ident.get("type") != "Root":
                        continue
                    when = when_of(evt)
                    if signin is None or when > signin["time"]:
                        signin = {"time": when, "region": reg}
                    if best is None or when > best["time"]:
                        best = {"time": when, "event": "ConsoleLogin", "region": reg}
        except Exception as exc:
            errs.append(_clean(exc))
        # a region counts as unreadable only when both lookups failed
        return best, signin, (errs[0] if len(errs) == 2 else None)

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(one, wanted))
    failures = [err for _, _, err in results if err]
    if len(failures) == len(wanted):
        raise ConnectorError(failures[0])
    bests = [b for b, _, _ in results if b]
    signins = [g for _, g, _ in results if g]
    if not bests:
        return None
    best = max(bests, key=lambda x: x["time"])
    best["signin"] = max(signins, key=lambda x: x["time"]) if signins else None
    return best


def build_users_live(iam, now: datetime = None, limit: int = 100) -> list:
    """Real-time user facts. AWS only refreshes the credential report every 4 hours, so a user created
    minutes ago would be invisible to a report-based scan; these direct calls see it immediately."""
    now = now or datetime.now(timezone.utc)
    users = []
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            if len(users) >= limit:
                return users
            name = u["UserName"]
            try:
                iam.get_login_profile(UserName=name)
                has_pw = True
            except iam.exceptions.NoSuchEntityException:
                has_pw = False
            mfa = bool(iam.list_mfa_devices(UserName=name).get("MFADevices"))
            keys = []
            for k in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
                if k.get("Status") != "Active":
                    continue
                last = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"]).get("AccessKeyLastUsed", {}).get("LastUsedDate")
                keys.append({"n": str(len(keys) + 1), "active": True, "rotated_days": (now - k["CreateDate"]).days,
                             "last_used_days": None if not last else (now - last).days})
            pw_used = u.get("PasswordLastUsed")
            pw_days = None if not pw_used else (now - pw_used).days
            age = (now - u["CreateDate"]).days
            users.append({"name": name, "has_password": has_pw, "mfa": mfa, "keys": keys, "age_days": age,
                          "stale": _is_stale(has_pw, pw_days, age, keys), "password_last_used_days": pw_days})
    return users


def hardware_row(name, ident, kind, type_, vcpus, memory_gb, disk_gb, location, state, public_ip):
    """One line of the Inventory hardware table. Cloud 'hardware' is the compute and disk a customer is
    allocated, not a physical server, so every figure is the size of what was provisioned."""
    return {"name": name or ident, "id": ident, "kind": kind, "type": type_, "vcpus": vcpus,
            "memory_gb": memory_gb, "disk_gb": disk_gb, "location": location, "state": state, "public_ip": public_ip}


def build_aws_hardware(raw_instances: list, specs: dict, volumes: list, region: str) -> list:
    """raw_instances: describe_instances items. specs: {type: (vcpus, memory_gb)}. volumes: describe_volumes items."""
    sizes = {v["VolumeId"]: v.get("Size", 0) for v in volumes}
    rows = []
    for i in raw_instances:
        tags = {t.get("Key"): t.get("Value") for t in i.get("Tags", [])}
        disk = sum(sizes.get(b["Ebs"]["VolumeId"], 0) for b in i.get("BlockDeviceMappings", []) if "Ebs" in b)
        vcpu, mem = specs.get(i.get("InstanceType"), (None, None))
        rows.append(hardware_row(tags.get("Name"), i["InstanceId"], "EC2 instance", i.get("InstanceType", ""), vcpu, mem,
                                 disk, i.get("Placement", {}).get("AvailabilityZone", region), i["State"]["Name"],
                                 bool(i.get("PublicIpAddress"))))
    return rows


def _aws_instance_specs(ec2, types: list) -> dict:
    specs = {}
    for k in range(0, len(types), 100):
        for t in ec2.describe_instance_types(InstanceTypes=types[k:k + 100])["InstanceTypes"]:
            specs[t["InstanceType"]] = (t["VCpuInfo"]["DefaultVCpus"], round(t["MemoryInfo"]["SizeInMiB"] / 1024, 1))
    return specs


def kms_customer_keys(kms) -> list:
    """Customer-managed symmetric keys that KMS can rotate, with their rotation status. AWS-managed keys rotate
    on their own and asymmetric, HMAC and imported keys cannot use automatic rotation, so those are left out;
    keys already scheduled for deletion are left out too."""
    aliases = {}
    for page in kms.get_paginator("list_aliases").paginate():
        for a in page["Aliases"]:
            if a.get("TargetKeyId"):
                aliases.setdefault(a["TargetKeyId"], a["AliasName"])
    keys = []
    for page in kms.get_paginator("list_keys").paginate():
        for k in page["Keys"]:
            meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
            if meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState", "").startswith("Pending"):
                continue
            if meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT" or meta.get("Origin", "AWS_KMS") != "AWS_KMS":
                continue
            rotation = kms.get_key_rotation_status(KeyId=k["KeyId"]).get("KeyRotationEnabled", False)
            keys.append({"id": k["KeyId"], "alias": aliases.get(k["KeyId"], ""), "state": meta.get("KeyState", ""),
                         "rotation": bool(rotation)})
    return keys


def s3_data_event_coverage(selectors: dict) -> str:
    """'all', 'some' or 'none': whether a trail records S3 object-level (data) events, from GetEventSelectors.
    Handles both classic event selectors and advanced event selectors."""
    best = "none"
    for sel in selectors.get("EventSelectors") or []:
        for res in sel.get("DataResources") or []:
            if res.get("Type") != "AWS::S3::Object":
                continue
            values = res.get("Values") or []
            if any(v.rstrip("/") in ("arn:aws:s3", "arn:aws:s3:::") for v in values):
                return "all"
            if values:
                best = "some"
    for sel in selectors.get("AdvancedEventSelectors") or []:
        fields = {f.get("Field"): f for f in sel.get("FieldSelectors") or []}
        cat, rtype = fields.get("eventCategory", {}), fields.get("resources.type", {})
        if "Data" in (cat.get("Equals") or []) and "AWS::S3::Object" in (rtype.get("Equals") or []):
            arn = fields.get("resources.ARN")
            if not arn:
                return "all"
            best = "some"
    return best


def _scan_region(ak: str, sk: str, region: str) -> dict:
    """Everything regional, collected with its own session so it is safe to run in a thread."""
    sess = boto3_session(ak, sk, region)
    out = {"region": region, "errors": {}}

    def attempt(key, fn, default=None):
        try:
            return fn()
        except Exception as exc:
            out["errors"][key] = _clean(exc)
            return default

    ec2 = sess.client("ec2")
    groups = attempt("security_groups", lambda: [g for p in ec2.get_paginator("describe_security_groups").paginate()
                                                 for g in p["SecurityGroups"]])
    out["open_sgs"] = None if groups is None else open_sgs(groups)
    out["sg_count"] = None if groups is None else len(groups)
    exposed = {g["id"]: g["ports"] for g in (out["open_sgs"] or [])}
    out["sgs"] = None if groups is None else [
        {"id": g["GroupId"], "name": g.get("GroupName", ""), "default": g.get("GroupName") == "default",
         "vpc": g.get("VpcId", ""), "open": exposed.get(g["GroupId"], ""),
         "rules": len(g.get("IpPermissions") or []) + len(g.get("IpPermissionsEgress") or [])} for g in groups]
    out["default_sgs"] = None if groups is None else [g["GroupId"] for g in groups if g.get("GroupName") == "default"]
    out["default_sgs_open"] = None if groups is None else [
        g["GroupId"] for g in groups if g.get("GroupName") == "default" and (g.get("IpPermissions") or g.get("IpPermissionsEgress"))]
    in_use = attempt("network_interfaces", lambda: {grp["GroupId"] for p in ec2.get_paginator("describe_network_interfaces").paginate()
                                                     for ni in p["NetworkInterfaces"] for grp in ni.get("Groups", [])})
    out["unused_sgs"] = None if (groups is None or in_use is None) else [
        g["GroupId"] for g in groups if g.get("GroupName") != "default" and g["GroupId"] not in in_use]
    out["custom_sgs"] = None if groups is None else [g["GroupId"] for g in groups if g.get("GroupName") != "default"]
    acls = attempt("network_acls", lambda: [a for p in ec2.get_paginator("describe_network_acls").paginate()
                                            for a in p["NetworkAcls"]])
    out["nacls"] = None if acls is None else [
        {"id": a["NetworkAclId"], "default": bool(a.get("IsDefault")), "vpc": a.get("VpcId", ""),
         "open": nacl_open_admin(a)} for a in acls]
    vpcs = attempt("vpcs", lambda: [v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]])
    out["vpcs"] = vpcs
    flows = attempt("flow_logs", lambda: {f["ResourceId"] for f in ec2.describe_flow_logs()["FlowLogs"]})
    out["vpc_count"] = None if vpcs is None else len(vpcs)
    out["vpcs_without_flow_logs"] = None if (vpcs is None or flows is None) else [v for v in vpcs if v not in flows]
    insts = attempt("instances", lambda: [i for p in ec2.get_paginator("describe_instances").paginate()
                                          for r in p["Reservations"] for i in r["Instances"]])
    out["instances"] = None if insts is None else [
        {"id": i["InstanceId"], "state": i["State"]["Name"], "type": i.get("InstanceType", ""),
         "imds_required": i.get("MetadataOptions", {}).get("HttpTokens") == "required",
         "public_ip": bool(i.get("PublicIpAddress"))} for i in insts]
    vols = attempt("volumes", lambda: [v for p in ec2.get_paginator("describe_volumes").paginate() for v in p["Volumes"]])
    out["volumes"] = None if vols is None else [
        {"id": v["VolumeId"], "encrypted": v.get("Encrypted", False), "attached": bool(v.get("Attachments"))} for v in vols]
    if insts is None:
        out["hardware"] = None
    else:
        types = sorted({i["InstanceType"] for i in insts if i.get("InstanceType")})
        specs = attempt("instance_types", lambda: _aws_instance_specs(ec2, types), {}) if types else {}
        out["hardware"] = build_aws_hardware(insts, specs, vols or [], region)
    out["ebs_default_encryption"] = attempt("ebs_default",
                                            lambda: ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"])
    out["kms_keys"] = attempt("kms", lambda: kms_customer_keys(sess.client("kms")))
    # CIS asks for an external-access analyzer (account or organization zone of trust) in every region
    out["access_analyzer"] = attempt("access_analyzer", lambda: any(
        a.get("status") == "ACTIVE" and a.get("type") in ("ACCOUNT", "ORGANIZATION")
        for p in sess.client("accessanalyzer").get_paginator("list_analyzers").paginate() for a in p.get("analyzers", [])))
    out["lambda_count"] = attempt("lambda", lambda: len(sess.client("lambda").list_functions().get("Functions", [])))
    out["sns_count"] = attempt("sns", lambda: len(sess.client("sns").list_topics().get("Topics", [])))
    out["sqs_count"] = attempt("sqs", lambda: len(sess.client("sqs").list_queues().get("QueueUrls", []) or []))
    out["dynamodb_count"] = attempt("dynamodb", lambda: len(sess.client("dynamodb").list_tables().get("TableNames", [])))
    return out


def _service(name, status, cost, detail="", findings=None, note="", error=""):
    """detail is what the service does; note is a short reason shown under the status; error is the raw API
    message, kept for the Scan Results evidence and never shown in the services table itself."""
    return {"name": name, "status": status, "cost": cost, "detail": detail, "findings": findings,
            "note": note, "error": error}


NOT_SUBSCRIBED_CODES = ("SubscriptionRequiredException", "OptInRequired")


def _service_from_error(name, cost, detail, exc) -> dict:
    """An account that has never signed up for a service gets SubscriptionRequiredException: the service is
    definitely not enabled, so that is reported as 'not enabled' rather than 'unknown'."""
    code = ((getattr(exc, "response", None) or {}).get("Error") or {}).get("Code", "")
    raw = _clean(exc)
    if code in NOT_SUBSCRIBED_CODES or any(c in raw for c in NOT_SUBSCRIBED_CODES):
        return _service(name, "not enabled", cost, detail, None,
                        "Not activated: this account is not subscribed to the service", raw)
    if "AccessDenied" in code or "AccessDenied" in raw or "UnauthorizedOperation" in raw:
        return _service(name, "unknown", cost, detail, None, "Access denied to the scanner", raw)
    return _service(name, "unknown", cost, detail, None, "Could not be read (see Scan Results)", raw)


def _guardduty_severity(score) -> str:
    """GuardDuty scores findings 0.1-8.9 with no 'critical' band of its own; 8.5+ is treated as critical here
    because that range is reserved for findings AWS itself calls out as needing immediate action."""
    if score is None:
        return "medium"
    if score >= 8.5:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _access_analyzer_findings(aa, analyzer_arn: str, limit: int = 25) -> list:
    raw = aa.list_findings(analyzerArn=analyzer_arn, filter={"status": {"eq": ["ACTIVE"]}}).get("findings", [])
    return [{"title": f"{f.get('resourceType', 'resource')} is reachable from outside the account",
            "severity": "high" if f.get("isPublic") else "medium",
            "resource": f.get("resource", ""), "detail": f.get("id", "")} for f in raw[:limit]]


def _guardduty_findings(gd, detector_id: str, limit: int = 25) -> list:
    ids = gd.list_findings(DetectorId=detector_id, FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}},
                           MaxResults=limit).get("FindingIds", [])
    if not ids:
        return []
    raw = gd.get_findings(DetectorId=detector_id, FindingIds=ids).get("Findings", [])
    out = []
    for f in raw:
        res = f.get("Resource", {}) or {}
        resource = (res.get("InstanceDetails", {}) or {}).get("InstanceId") or res.get("ResourceType", "")
        out.append({"title": f.get("Title") or f.get("Type", "finding"),
                   "severity": _guardduty_severity(f.get("Severity")), "resource": resource, "detail": f.get("Type", "")})
    return out


def _security_hub_findings(sh, limit: int = 25) -> list:
    raw = sh.get_findings(Filters={"RecordState": [{"Comparison": "EQUALS", "Value": "ACTIVE"}],
                                   "WorkflowStatus": [{"Comparison": "EQUALS", "Value": "NEW"}]},
                          MaxResults=limit).get("Findings", [])
    out = []
    for f in raw:
        resources = f.get("Resources") or [{}]
        out.append({"title": f.get("Title", ""), "severity": (f.get("Severity", {}).get("Label") or "").lower(),
                   "resource": resources[0].get("Id", ""), "detail": f.get("ProductName", "")})
    return out


def aws_trails(session, regions):
    """Every CloudTrail trail in the account, each with a client for its HOME region: [(trail, client)], and {region: error}
    for regions that could not be read. describe_trails(includeShadowTrails=False) in one region returns only the trails
    homed there, so every region is asked (version 18 asked only the scanner's region, and missed a single-region trail in
    ap-southeast-1 that ScoutSuite found). Returns (None, errors) when no region could be read."""
    found, failed = {}, {}
    for reg in regions:
        try:
            client = session.client("cloudtrail", region_name=reg)
            for t in client.describe_trails(includeShadowTrails=False).get("trailList", []):
                found.setdefault(t["TrailARN"], (t, client))
        except Exception as exc:
            failed[reg] = _clean(exc)
    if failed and len(failed) == len(regions):
        return None, failed
    return list(found.values()), failed


def _aws_services(session, account_id: str) -> list:
    """Status of AWS's own security services in the home region, plus, for GuardDuty, Security Hub and IAM
    Access Analyzer, their own active findings (not just whether the service is switched on). Reading status
    and findings from these three is free; AWS Config is a paid service and is reported as status only."""
    from botocore.exceptions import ClientError
    out = []
    try:
        aa = session.client("accessanalyzer")
        analyzers = [a for a in aa.list_analyzers(type="ACCOUNT").get("analyzers", []) if a.get("status") == "ACTIVE"]
        findings = _access_analyzer_findings(aa, analyzers[0]["arn"]) if analyzers else None
        out.append(_service("IAM Access Analyzer", "enabled" if analyzers else "not enabled", "free",
                            "Finds resources shared outside the account", findings))
    except Exception as exc:
        out.append(_service_from_error("IAM Access Analyzer", "free", "Finds resources shared outside the account", exc))
    try:
        gd = session.client("guardduty")
        detectors = gd.list_detectors().get("DetectorIds", [])
        findings = _guardduty_findings(gd, detectors[0]) if detectors else None
        out.append(_service("Amazon GuardDuty", "enabled" if detectors else "not enabled", "30-day trial, then paid",
                            "Threat detection on logs and network activity", findings))
    except Exception as exc:
        out.append(_service_from_error("Amazon GuardDuty", "30-day trial, then paid",
                                       "Threat detection on logs and network activity", exc))
    try:
        sh = session.client("securityhub")
        sh.describe_hub()
        findings = _security_hub_findings(sh)
        out.append(_service("AWS Security Hub", "enabled", "30-day trial, then paid", "Aggregates security findings", findings))
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("InvalidAccessException", "ResourceNotFoundException"):
            out.append(_service("AWS Security Hub", "not enabled", "30-day trial, then paid", "Aggregates security findings"))
        else:
            out.append(_service_from_error("AWS Security Hub", "30-day trial, then paid", "Aggregates security findings", exc))
    except Exception as exc:
        out.append(_service_from_error("AWS Security Hub", "30-day trial, then paid", "Aggregates security findings", exc))
    try:
        rec = session.client("config").describe_configuration_recorders().get("ConfigurationRecorders", [])
        out.append(_service("AWS Config", "enabled" if rec else "not enabled", "paid",
                            "Records resource configuration changes"))
    except Exception as exc:
        out.append(_service_from_error("AWS Config", "paid", "Records resource configuration changes", exc))
    return out


@auth.requires("run_scan")
def fetch_aws_facts() -> dict:
    session, region = aws_session()
    ak, sk, _ = _aws_creds()
    ident = aws_identity()
    account = ident["account_id"]
    facts = {"account_id": account, "region": region, "errors": {}}
    err = facts["errors"]
    inv = {"counts": {}, "users": [], "buckets": [], "instances": [], "trails": [], "regions": []}
    facts["inventory"] = inv

    iam = session.client("iam")
    parsed = {"root": None, "users": None}
    try:
        parsed = parse_credential_report(_credential_report(iam))
        gen = _REPORT_TIME.get("generated")
        if parsed["root"] is not None and gen is not None:
            gen = gen if gen.tzinfo else gen.replace(tzinfo=timezone.utc)
            parsed["root"]["report_generated"] = gen.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        if parsed["root"] is None:
            for cid in ("AWS-IAM-01", "AWS-IAM-02", "AWS-IAM-06"):
                err[cid] = "The IAM credential report contained no root account entry."
    except Exception as exc:
        for cid in ("AWS-IAM-01", "AWS-IAM-02", "AWS-IAM-06"):
            err[cid] = _clean(exc)
    facts["root"] = parsed["root"]
    if facts["root"] is not None:
        # The credential report can be up to 4 hours old; CloudTrail event history shows root use within minutes.
        try:
            try:
                all_regions = [r["RegionName"] for r in session.client("ec2").describe_regions()["Regions"]]
            except Exception:
                all_regions = [region]
            seen = root_activity_from_cloudtrail(session, all_regions)
            facts["root"]["cloudtrail_checked"] = True
            facts["root"]["cloudtrail_regions"] = len(set(all_regions) | {"us-east-1"})
            if seen:
                ago = datetime.now(timezone.utc) - seen["time"]
                days = ago.days
                facts["root"]["cloudtrail_last"] = {"days": days, "hours": int(ago.total_seconds() // 3600),
                                                    "event": seen["event"], "region": seen["region"],
                                                    "time": seen["time"].strftime("%Y-%m-%d %H:%M UTC")}
                if seen.get("signin"):
                    facts["root"]["cloudtrail_signin"] = seen["signin"]["time"].strftime("%Y-%m-%d %H:%M UTC")
                    facts["root"]["cloudtrail_signin_region"] = seen["signin"]["region"]
                facts["root"]["used_recently"] = facts["root"]["used_recently"] or days <= 30
                last = facts["root"].get("last_used_days")
                facts["root"]["report_last_used_days"] = last
                facts["root"]["last_used_days"] = days if last is None else min(last, days)
        except Exception as exc:
            facts["root"]["cloudtrail_checked"] = False
            err.setdefault("AWS-IAM-06:cloudtrail", _clean(exc))
    try:
        facts["users"] = build_users_live(iam)
    except Exception as exc:
        facts["users"] = parsed["users"]
        err["AWS-IAM-07"] = (f"Live user lookup failed ({_clean(exc)}); used the IAM credential report instead, "
                             f"which AWS refreshes only every 4 hours, so very new users may be missing.")
    try:
        pol = iam.get_account_password_policy()["PasswordPolicy"]
        facts["password_policy"] = {"min_length": pol.get("MinimumPasswordLength", 0),
                                    "reuse": pol.get("PasswordReusePrevention", 0),
                                    "max_age": pol.get("MaxPasswordAge", 0)}
    except iam.exceptions.NoSuchEntityException:
        facts["password_policy"] = {}
    except Exception as exc:
        facts["password_policy"] = None
        err["AWS-IAM-03"] = err["AWS-IAM-04"] = err["AWS-IAM-05"] = _clean(exc)
    for u in facts.get("users") or []:
        try:
            att = iam.list_attached_user_policies(UserName=u["name"]).get("AttachedPolicies", [])
            inline = iam.list_user_policies(UserName=u["name"]).get("PolicyNames", [])
            u["direct_policies"] = len(att) + len(inline)
            u["managed_policies"], u["inline_policies"] = len(att), len(inline)
            u["admin"] = any(p["PolicyName"] == "AdministratorAccess" for p in att)
        except Exception as exc:
            u["direct_policies"], u["admin"] = 0, False
            u["managed_policies"] = u["inline_policies"] = None
            err.setdefault("AWS-IAM-10", _clean(exc))
            err.setdefault("AWS-IAM-13", _clean(exc))
    for u in facts.get("users") or []:
        if u.get("admin"):
            u["admin_via"] = "AdministratorAccess attached directly"
    # Root MFA type (CIS 1.5 in v5.0): a virtual MFA device assigned to root means the root MFA is not hardware.
    try:
        virtual = [d for p in iam.get_paginator("list_virtual_mfa_devices").paginate(AssignmentStatus="Assigned")
                   for d in p["VirtualMFADevices"]]
        facts["root_virtual_mfa"] = any((d.get("User") or {}).get("Arn", "").endswith(":root") for d in virtual)
    except Exception as exc:
        facts["root_virtual_mfa"] = None
        err["AWS-IAM-14"] = _clean(exc)
    # Attached policies (customer-managed and AWS-managed) that grant full "*:*" (CIS 1.15 in v5.0).
    try:
        pols = []
        for page in iam.get_paginator("list_policies").paginate(Scope="All", OnlyAttached=True):
            for pol in page["Policies"]:
                doc = iam.get_policy_version(PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"])["PolicyVersion"]["Document"]
                if isinstance(doc, str):
                    from urllib.parse import unquote
                    doc = json.loads(unquote(doc))
                pols.append({"name": pol["PolicyName"], "attachments": pol.get("AttachmentCount", 0),
                             "aws_managed": ":aws:policy/" in pol["Arn"], "full_admin": policy_is_full_admin(doc)})
        facts["attached_policies"] = pols
    except Exception as exc:
        facts["attached_policies"] = None
        err["AWS-IAM-15"] = _clean(exc)
    # IAM groups and how many users each has.
    try:
        groups = []
        for page in iam.get_paginator("list_groups").paginate():
            for g in page["Groups"]:
                members = sum(len(p2["Users"]) for p2 in iam.get_paginator("get_group").paginate(GroupName=g["GroupName"]))
                groups.append({"name": g["GroupName"], "users": members})
        facts["groups"] = groups
    except Exception as exc:
        facts["groups"] = None
        err["AWS-IAM-16"] = _clean(exc)
    for label, fn in (("IAM users", lambda: len(facts.get("users") or [])),
                      ("IAM roles", lambda: sum(len(p["Roles"]) for p in iam.get_paginator("list_roles").paginate())),
                      ("IAM groups", lambda: sum(len(p["Groups"]) for p in iam.get_paginator("list_groups").paginate())),
                      ("Customer managed policies", lambda: sum(len(p["Policies"]) for p in
                                                                iam.get_paginator("list_policies").paginate(Scope="Local")))):
        try:
            inv["counts"][label] = fn()
        except Exception:
            inv["counts"][label] = None
    inv["users"] = [{"name": u["name"], "console": u["has_password"], "mfa": u["mfa"], "active_keys": len(u["keys"]),
                     "direct_policies": u.get("direct_policies", 0), "inline_policies": u.get("inline_policies")}
                    for u in facts.get("users") or []]

    s3 = session.client("s3")
    try:
        from botocore.exceptions import ClientError
        try:
            cfg = session.client("s3control").get_public_access_block(AccountId=account)["PublicAccessBlockConfiguration"]
            facts["s3_account_bpa"] = all(cfg.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls",
                                                                "BlockPublicPolicy", "RestrictPublicBuckets"))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                facts["s3_account_bpa"] = False
            else:
                raise
    except Exception as exc:
        facts["s3_account_bpa"] = None
        err["AWS-S3-02"] = _clean(exc)
    try:
        names = [b["Name"] for b in s3.list_buckets().get("Buckets", [])][:50]
    except Exception as exc:
        names = []
        err["AWS-S3-01"] = _clean(exc)
    facts["buckets"] = [_bucket_details(s3, n) for n in names]
    inv["buckets"] = facts["buckets"]
    inv["counts"]["S3 buckets"] = len(names)

    try:
        trail_regions = [r["RegionName"] for r in session.client("ec2").describe_regions()["Regions"]]
    except Exception:
        trail_regions = [region]
    found, failed = aws_trails(session, sorted(set(trail_regions) | {region}))
    if found is None:
        facts["trails"] = None
        err["AWS-LOG-01"] = "; ".join(f"{r}: {e}" for r, e in sorted(failed.items()))[:300]
    else:
        trails = []
        for t, home in found:
            try:
                logging_on = home.get_trail_status(Name=t["TrailARN"]).get("IsLogging", False)
            except Exception as exc:
                logging_on = None
                err.setdefault("AWS-LOG-01", _clean(exc))
            try:
                data_events = s3_data_event_coverage(home.get_event_selectors(TrailName=t["TrailARN"]))
            except Exception as exc:
                data_events = None
                err.setdefault("AWS-LOG-06", _clean(exc))
            trails.append({"name": t["Name"], "region": t.get("HomeRegion", ""), "multi": bool(t.get("IsMultiRegionTrail")),
                           "logging": logging_on, "validation": bool(t.get("LogFileValidationEnabled")),
                           "kms": bool(t.get("KmsKeyId")), "cloudwatch": bool(t.get("CloudWatchLogsLogGroupArn")),
                           "s3_data_events": data_events})
        facts["trails"] = trails
        facts["trail_regions_failed"] = sorted(failed)
        inv["trails"] = trails
    inv["counts"]["CloudTrail trails"] = len(facts["trails"] or [])

    services = _aws_services(session, account)
    facts["services"] = services
    inv["services"] = services

    try:
        regions = [r["RegionName"] for r in session.client("ec2").describe_regions()["Regions"]]
    except Exception as exc:
        regions = [region]
        err["AWS-NET-01"] = _clean(exc)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda r: _scan_region(ak, sk, r), sorted(regions)))
    facts["regions"] = {r["region"]: r for r in results}
    inv["regions"] = sorted(regions)
    total = lambda key: sum((r.get(key) or 0) for r in results)  # noqa: E731
    inv["counts"].update({
        "Regions scanned": len(regions), "VPCs": total("vpc_count"), "Security groups": total("sg_count"),
        "EC2 instances": sum(len(r.get("instances") or []) for r in results),
        "EBS volumes": sum(len(r.get("volumes") or []) for r in results),
        "Lambda functions": total("lambda_count"), "SNS topics": total("sns_count"),
        "SQS queues": total("sqs_count"), "DynamoDB tables": total("dynamodb_count"),
        "KMS keys (customer managed)": sum(len(r.get("kms_keys") or []) for r in results)})
    inv["kms_keys"] = [{**k, "region": r["region"]} for r in results for k in (r.get("kms_keys") or [])]
    inv["instances"] = [{**i, "region": r["region"]} for r in results for i in (r.get("instances") or [])]
    inv["hardware"] = [h for r in results for h in (r.get("hardware") or [])]
    if any(r.get("hardware") is None for r in results):
        inv["hardware_error"] = "Some regions could not be read (needs ec2:DescribeInstances)."
    return facts


# ---------------------------------------------------------------------------
# GCP (Application Default Credentials, no key file)
# ---------------------------------------------------------------------------

def gcp_credentials():
    project = creds.get("gcp", "project_id")
    if not project:
        raise ConnectorError("No GCP project ID configured.")
    try:
        import google.auth
        # Impersonated credentials (ADC here is a login impersonating the read-only guardian-reader account) carry no
        # scope of their own and are refused without one, so the scope is always stated.
        credentials, _ = google.auth.default(scopes=GCP_SCOPES)
    except ImportError:
        raise ConnectorError("GCP libraries not installed. Run: ./install.sh --gcp")
    except Exception:
        raise ConnectorError("No Application Default Credentials found. "
                             "Run in a terminal: gcloud auth application-default login")
    return project, credentials


def gcp_identity() -> dict:
    project, credentials = gcp_credentials()
    try:
        _gcp_get(gcp_rest_session(credentials), f"{GCP_CRM}/projects/{project}", project)
    except Exception as exc:
        raise ConnectorError(f"GCP rejected the request: {_clean(exc)}")
    return {"project_id": project}


# Every GCP call goes over plain REST through gcp_rest_session(), so the GUARDIAN tag sits in the User-Agent
# header that Cloud Audit Logs records as callerSuppliedUserAgent. Version 14 used the google-cloud client
# libraries: the gRPC-based ones (IAM, Resource Manager, Service Usage, Logging) and even their REST modes put the
# tag only in x-goog-api-client, which the audit log does not keep, so those scan calls looked like the user's own.
GCP_CRM = "https://cloudresourcemanager.googleapis.com/v3"
GCP_IAM = "https://iam.googleapis.com/v1"
GCP_LOGGING = "https://logging.googleapis.com/v2"
GCP_STORAGE = "https://storage.googleapis.com/storage/v1"
GCP_COMPUTE = "https://compute.googleapis.com/compute/v1"
GCP_SERVICEUSAGE = "https://serviceusage.googleapis.com/v1"


def _api_message(resp) -> str:
    try:
        err = resp.json().get("error", {})
        return err.get("message") or json.dumps(err)[:300]
    except Exception:
        return (getattr(resp, "text", "") or "")[:300]


def _gcp_send(session, method: str, url: str, project: str = "", body=None, params=None) -> dict:
    """One Google REST call, repeated once with the scanned project as the quota project when user credentials
    without one are rejected (see _gcp_list). Errors carry Google's own message, e.g. 'Compute Engine API has not
    been used in project ...', so hints.explain() can turn them into a fix."""
    headers = {}
    for _ in range(2):
        resp = session.request(method, url, params=params, json=body, headers=headers or None, timeout=30)
        if resp.status_code == 403 and project and not headers and "quota project" in (resp.text or "").lower():
            headers = {"x-goog-user-project": project}
            continue
        break
    if resp.status_code >= 400:
        raise ConnectorError(f"{resp.status_code} {method} {url.split('?')[0]}: {_api_message(resp)}")
    return resp.json() if resp.content else {}


def _gcp_get(session, url: str, project: str = "", params=None) -> dict:
    return _gcp_send(session, "GET", url, project, params=params)


def _gcp_post(session, url: str, body: dict, project: str = "") -> dict:
    return _gcp_send(session, "POST", url, project, body=body)


def _gcp_pages(session, url: str, key: str, project: str = "", params=None) -> list:
    """All pages of a GET list call, through _gcp_send (so errors keep Google's message)."""
    items, token = [], None
    for _ in range(50):                                   # hard stop: 50 pages
        p = dict(params or {})
        if token:
            p["pageToken"] = token
        body = _gcp_get(session, url, project, p or None)
        got = body.get(key, [])
        items.extend(got.values() if isinstance(got, dict) else got)
        token = body.get("nextPageToken")
        if not token:
            break
    return items


def gcp_friendly(error: str) -> str:
    """A plain sentence for errors shown in the Inventory and as evidence; the raw text stays in the diagnostics."""
    low = (error or "").lower()
    if "compute.googleapis.com" in low and ("has not been used" in low or "disabled" in low or "billing" in low):
        return ("Compute Engine API is not enabled for this project (it needs a billing account), so virtual machines "
                "and firewall rules cannot be read.")
    return error


def gcp_hardware(session, project: str) -> list:
    cache, rows = {}, []
    zones = _gcp_pages(session, f"{GCP_COMPUTE}/projects/{project}/aggregated/instances", "items", project)
    for scope in zones:
        for inst in scope.get("instances", []):
            zone = inst.get("zone", "").rsplit("/", 1)[-1]
            mtype = inst.get("machineType", "").rsplit("/", 1)[-1]
            spec = gcp_custom_machine(mtype)
            if spec is None:
                key = (zone, mtype)
                if key not in cache:
                    try:
                        mt = _gcp_get(session, f"{GCP_COMPUTE}/projects/{project}/zones/{zone}/machineTypes/{mtype}", project)
                        cache[key] = (mt.get("guestCpus"), round(mt.get("memoryMb", 0) / 1024, 1))
                    except Exception:
                        cache[key] = (None, None)
                spec = cache[key]
            disk = sum(int(d.get("diskSizeGb") or 0) for d in inst.get("disks", []))
            public = any(ac.get("natIP") for n in inst.get("networkInterfaces", []) for ac in n.get("accessConfigs", []))
            rows.append(hardware_row(inst.get("name"), str(inst.get("id", "")), "Compute Engine VM", mtype, spec[0], spec[1],
                                     disk, zone, str(inst.get("status", "")).lower(), public))
    return rows


def parse_ports(allowed: list) -> str:
    """Admin-relevant exposure from a firewall 'allowed' list; '' when SSH/RDP are not exposed."""
    hits = []
    for a in allowed:
        proto = (a.get("ip_protocol") or a.get("IPProtocol") or "").lower()
        ports = a.get("ports") or []
        if proto == "all":
            hits.append("all traffic")
        elif proto == "tcp" and not ports:
            hits.append("all tcp ports")
        elif proto == "tcp":
            for p in ports:
                lo, _, hi = str(p).partition("-")
                lo_i, hi_i = int(lo), int(hi or lo)
                if lo_i <= 22 <= hi_i or lo_i <= 3389 <= hi_i:
                    hits.append(str(p))
    return ", ".join(sorted(set(hits)))


def log_type_name(value) -> str:
    """Audit log types arrive as names over REST ("DATA_READ") and as integers from the protobuf library; both
    become DATA_READ, DATA_WRITE, ..."""
    try:
        from google.iam.v1 import policy_pb2
        return policy_pb2.AuditLogConfig.LogType.Name(int(value))
    except Exception:
        return getattr(value, "name", str(value))


def gcp_custom_machine(name: str):
    """'custom-4-8192' -> (4, 8.0); 'n2-custom-4-8192' too. None for a predefined type."""
    parts = name.split("-")
    if "custom" in parts:
        try:
            tail = parts[parts.index("custom") + 1:]
            return int(tail[0]), round(int(tail[1]) / 1024, 1)
        except (IndexError, ValueError):
            return None
    return None


# CIS GCP Foundations 2.4-2.11: each needs a log-based metric with exactly this filter AND an alert policy on it.
# The filter strings are the ones the benchmark gives (Prowler's checks use the same strings). Matching ignores
# white space and letter case, so a metric typed with different spacing still counts.
GCP_MONITORING_FILTERS = {
    "GCP-MON-01": '(protoPayload.serviceName="cloudresourcemanager.googleapis.com") AND (ProjectOwnership OR '
                  'projectOwnerInvitee) OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE" AND '
                  'protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner") OR '
                  '(protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" AND '
                  'protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")',
    "GCP-MON-02": 'protoPayload.methodName="SetIamPolicy" AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*',
    "GCP-MON-03": 'resource.type="iam_role" AND (protoPayload.methodName="google.iam.admin.v1.CreateRole" OR '
                  'protoPayload.methodName="google.iam.admin.v1.DeleteRole" OR '
                  'protoPayload.methodName="google.iam.admin.v1.UpdateRole")',
    "GCP-MON-04": 'resource.type="gce_firewall_rule" AND (protoPayload.methodName:"compute.firewalls.patch" OR '
                  'protoPayload.methodName:"compute.firewalls.insert" OR protoPayload.methodName:"compute.firewalls.delete")',
    "GCP-MON-05": 'resource.type="gce_route" AND (protoPayload.methodName:"compute.routes.delete" OR '
                  'protoPayload.methodName:"compute.routes.insert")',
    "GCP-MON-06": 'resource.type="gce_network" AND (protoPayload.methodName:"compute.networks.insert" OR '
                  'protoPayload.methodName:"compute.networks.patch" OR protoPayload.methodName:"compute.networks.delete" OR '
                  'protoPayload.methodName:"compute.networks.removePeering" OR '
                  'protoPayload.methodName:"compute.networks.addPeering")',
    "GCP-MON-07": 'resource.type="gcs_bucket" AND protoPayload.methodName="storage.setIamPermissions"',
    "GCP-MON-08": 'protoPayload.methodName="cloudsql.instances.update"',
}


def _norm_filter(text: str) -> str:
    return "".join((text or "").split()).lower()


def monitoring_coverage(metrics: list, policies) -> dict:
    """control_id -> {"metrics": [names whose filter contains the CIS filter], "alerted": [those with an enabled
    alert policy]}. policies is None when alert policies could not be read; "alerted" is then None."""
    out = {}
    for cid, cis_filter in GCP_MONITORING_FILTERS.items():
        want = _norm_filter(cis_filter)
        names = [m["name"] for m in metrics if want in _norm_filter(m.get("filter", ""))]
        alerted = None
        if policies is not None:
            alerted = [n for n in names
                       if any(p.get("enabled", True) and any(f"logging.googleapis.com/user/{n}".lower() in _norm_filter(f)
                                                            for f in p.get("filters", [])) for p in policies)]
        out[cid] = {"metrics": names, "alerted": alerted}
    return out


def _gcp_list(session, url: str, key: str, project: str = "") -> list:
    """All pages of a Google REST list call. User credentials from 'gcloud auth application-default login' that
    carry no quota project are rejected by some APIs; the call is then repeated naming the scanned project as the
    quota project (the signed-in user needs serviceusage.services.use on it, which Owner and Editor include)."""
    items, token, headers = [], None, {}
    for _ in range(50):                                   # hard stop: 50 pages
        resp = session.get(url, params={"pageToken": token} if token else None, headers=headers, timeout=30)
        if resp.status_code == 403 and project and not headers and "quota project" in resp.text.lower():
            headers = {"x-goog-user-project": project}
            resp = session.get(url, params={"pageToken": token} if token else None, headers=headers, timeout=30)
        resp.raise_for_status()
        body = resp.json()
        items.extend(body.get(key, []))
        token = body.get("nextPageToken")
        if not token:
            break
    return items


def _alert_filters(policy: dict) -> list:
    out = []
    for c in policy.get("conditions", []):
        for kind in ("conditionThreshold", "conditionAbsent", "conditionMatchedLog", "conditionMonitoringQueryLanguage",
                     "conditionPrometheusQueryLanguage"):
            body = c.get(kind) or {}
            out.extend(str(body.get(k, "")) for k in ("filter", "query") if body.get(k))
    return out


def gcp_monitoring_facts(credentials, project: str):
    """Log-based metrics (Cloud Logging API) and alert policies (Cloud Monitoring API), read over REST with the same
    credentials. Returns (metrics or None, policies or None, error text)."""
    session, errors = gcp_rest_session(credentials), []
    metrics = policies = None
    try:
        raw = _gcp_list(session, f"https://logging.googleapis.com/v2/projects/{project}/metrics", "metrics", project)
        metrics = [{"name": m.get("name", "").rsplit("/", 1)[-1], "filter": m.get("filter", "")} for m in raw]
    except Exception as exc:
        errors.append(f"log metrics: {_clean(exc)}")
    try:
        raw = _gcp_list(session, f"https://monitoring.googleapis.com/v3/projects/{project}/alertPolicies", "alertPolicies",
                        project)
        policies = [{"name": p.get("displayName") or p.get("name", ""), "enabled": p.get("enabled", True) is not False,
                     "filters": _alert_filters(p)} for p in raw]
    except Exception as exc:
        errors.append(f"alert policies: {_clean(exc)}")
    return metrics, policies, "; ".join(errors)


@auth.requires("run_scan")
def fetch_gcp_facts() -> dict:
    project, credentials = gcp_credentials()
    session = gcp_rest_session(credentials)
    facts = {"project_id": project, "errors": {}}
    err = facts["errors"]
    inv = {"counts": {}, "buckets": [], "service_accounts": [], "enabled_services": [], "sinks": []}
    facts["inventory"] = inv

    try:
        buckets = []
        for b in _gcp_pages(session, f"{GCP_STORAGE}/b", "items", project, {"project": project}):
            try:
                pol = _gcp_get(session, f"{GCP_STORAGE}/b/{b['name']}/iam", project, {"optionsRequestedPolicyVersion": 3})
                public = any(m in ("allUsers", "allAuthenticatedUsers")
                             for binding in pol.get("bindings", []) for m in binding.get("members", []))
            except Exception:
                public = None
            buckets.append({"name": b["name"], "public": public,
                            "uniform_access": bool(((b.get("iamConfiguration") or {}).get("uniformBucketLevelAccess")
                                                    or {}).get("enabled")),
                            "versioning": bool((b.get("versioning") or {}).get("enabled"))})
        facts["buckets"] = buckets
        inv["buckets"] = buckets
    except Exception as exc:
        facts["buckets"] = None
        err["GCP-STO-01"] = _clean(exc)

    try:
        rules, total = [], 0
        for rule in _gcp_pages(session, f"{GCP_COMPUTE}/projects/{project}/global/firewalls", "items", project):
            total += 1
            if rule.get("direction", "INGRESS") != "INGRESS" or rule.get("disabled") or \
                    "0.0.0.0/0" not in rule.get("sourceRanges", []):
                continue
            ports = parse_ports(rule.get("allowed", []))
            if ports:
                rules.append({"name": rule["name"], "ports": ports})
        facts["open_firewalls"] = rules
        facts["firewall_count"] = total
    except Exception as exc:
        facts["open_firewalls"] = None
        err["GCP-NET-01"] = _clean(exc)      # raw, so the Scan Results tip (hints.explain) can name the API to enable

    try:
        policy = _gcp_post(session, f"{GCP_CRM}/projects/{project}:getIamPolicy",
                           {"options": {"requestedPolicyVersion": 3}}, project)
        facts["iam_bindings"] = [{"role": b["role"], "members": list(b.get("members", []))}
                                 for b in policy.get("bindings", [])]
        ok = False
        for cfg in policy.get("auditConfigs", []):
            if cfg.get("service") == "allServices":
                types = {log_type_name(c.get("logType")) for c in cfg.get("auditLogConfigs", [])}
                ok = {"DATA_READ", "DATA_WRITE"} <= types
        facts["data_access_logs"] = ok
    except Exception as exc:
        facts["iam_bindings"], facts["data_access_logs"] = None, None
        err["GCP-LOG-01"] = err["GCP-IAM-01"] = _clean(exc)

    try:
        sas = []
        for sa in _gcp_pages(session, f"{GCP_IAM}/projects/{project}/serviceAccounts", "accounts", project):
            keys = _gcp_get(session, f"{GCP_IAM}/projects/{project}/serviceAccounts/{sa['email']}/keys", project,
                            {"keyTypes": "USER_MANAGED"}).get("keys", [])
            sas.append({"email": sa["email"], "disabled": bool(sa.get("disabled")), "user_keys": len(keys)})
        facts["service_accounts"] = sas
        inv["service_accounts"] = sas
    except Exception as exc:
        facts["service_accounts"] = None
        err["GCP-IAM-02"] = err["GCP-IAM-04"] = _clean(exc)

    try:
        sinks = [{"name": s["name"], "filter": s.get("filter", ""), "destination": s.get("destination", "")}
                 for s in _gcp_pages(session, f"{GCP_LOGGING}/projects/{project}/sinks", "sinks", project)]
        facts["sinks"] = sinks
        inv["sinks"] = sinks
    except Exception as exc:
        facts["sinks"] = None
        err["GCP-LOG-02"] = _clean(exc)

    enabled = None
    try:
        enabled = [s["config"]["name"] for s in _gcp_pages(
            session, f"{GCP_SERVICEUSAGE}/projects/{project}/services", "services", project,
            {"filter": "state:ENABLED", "pageSize": 200})]
        inv["enabled_services"] = sorted(enabled)
    except Exception as exc:
        err["GCP-SVC"] = _clean(exc)

    # Compute Engine API off: the project cannot contain VPC networks or firewall rules, so the firewall check has a
    # known answer ("not applicable"), not an unknown one (version 16 reported "unknown" from the 403).
    if facts.get("open_firewalls") is None:
        fw_err = (err.get("GCP-NET-01") or "").lower()
        api_off = (enabled is not None and "compute.googleapis.com" not in enabled) or \
            "service_disabled" in fw_err or ("compute engine api" in fw_err and "disabled" in fw_err)
        if api_off:
            facts["open_firewalls"], facts["firewall_count"], facts["compute_disabled"] = [], 0, True
            err.pop("GCP-NET-01", None)

    try:
        metrics, policies, why = gcp_monitoring_facts(credentials, project)
    except Exception as exc:
        metrics, policies, why = None, None, _clean(exc)
    facts["log_metrics"], facts["alert_policies"] = metrics, policies
    inv["log_metrics"], inv["alert_policies"] = metrics or [], policies or []
    if why:
        for cid in GCP_MONITORING_FILTERS:
            err[cid] = why

    try:
        inv["hardware"] = gcp_hardware(session, project)
    except Exception as exc:
        inv["hardware"] = []
        inv["hardware_error"] = gcp_friendly(_clean(exc))

    bindings = facts.get("iam_bindings") or []
    principals = {m for b in bindings for m in b["members"]}
    inv["counts"] = {"Cloud Storage buckets": len(facts["buckets"] or []),
                     "Service accounts": len(facts.get("service_accounts") or []),
                     "IAM role grants": len(bindings), "IAM principals": len(principals),
                     "Enabled APIs": len(enabled or []), "Log sinks": len(facts.get("sinks") or []),
                     "Firewall rules open to internet": (None if facts.get("open_firewalls") is None
                                                         else len(facts["open_firewalls"])),
                     "Log-based metrics": None if metrics is None else len(metrics),
                     "Alert policies": None if policies is None else len(policies)}
    ens = set(enabled or [])
    inv["services"] = [
        _service("Cloud Audit Logs (Admin Activity)", "enabled", "free", "Always on, cannot be disabled"),
        _service("Cloud Audit Logs (Data Access)", "unknown" if facts["data_access_logs"] is None else
                 ("enabled" if facts["data_access_logs"] else "not enabled"), "free (first 50 GiB/month)",
                 "Records who reads data"),
        _service("Cloud Logging export sinks", "unknown" if facts.get("sinks") is None else
                 ("enabled" if any(not s["filter"] for s in facts["sinks"]) else "not enabled"), "free",
                 "A sink that exports all log entries"),
        _service("Security Command Center", "unknown" if enabled is None else
                 ("enabled" if "securitycenter.googleapis.com" in ens else "not enabled"), "Standard tier needs an organisation",
                 "Personal projects without an organisation cannot use it"),
        _service("Cloud Asset Inventory", "unknown" if enabled is None else
                 ("enabled" if "cloudasset.googleapis.com" in ens else "not enabled"), "free", "Resource inventory API"),
    ]
    facts["services"] = inv["services"]
    return facts



# ---------------------------------------------------------------------------
# Azure (service principal via azure-identity + azure-mgmt-*; Entra ID checks use Microsoft Graph directly)
# ---------------------------------------------------------------------------

def _azure_creds():
    tenant = creds.get("azure", "tenant_id")
    client_id = creds.get("azure", "client_id")
    secret = creds.get("azure", "client_secret")
    sub = creds.get("azure", "subscription_id")
    if not (tenant and client_id and secret and sub):
        raise ConnectorError("No Azure credentials configured.")
    return tenant, client_id, secret, sub


def azure_credential():
    tenant, client_id, secret, sub = _azure_creds()
    try:
        from azure.identity import ClientSecretCredential
    except ImportError:
        raise ConnectorError("azure-identity is not installed. Run: ./install.sh --azure")
    return ClientSecretCredential(tenant_id=tenant, client_id=client_id, client_secret=secret), sub


def azure_identity() -> dict:
    cred, sub = azure_credential()
    try:
        from azure.mgmt.resource.subscriptions import SubscriptionClient
        info = SubscriptionClient(cred).subscriptions.get(sub)
    except ImportError:
        raise ConnectorError("azure-mgmt-resource-subscriptions is not installed. Run: ./install.sh --azure")
    except Exception as exc:
        raise ConnectorError(f"Azure rejected the credentials: {_clean(exc)}")
    return {"subscription_id": sub, "display_name": info.display_name}


def _graph_get(cred, path: str, params: dict = None) -> dict:
    """One Microsoft Graph GET call, using the same service-principal credential as the ARM calls but a Graph
    access token. Raises on any HTTP error so the caller can record exactly why a check could not run -- almost
    always a missing application permission (User.Read.All, Policy.Read.All, Application.Read.All)."""
    import requests
    token = cred.get_token("https://graph.microsoft.com/.default").token
    resp = requests.get(f"https://graph.microsoft.com/v1.0/{path}",
                        headers={"Authorization": f"Bearer {token}"}, params=params or {}, timeout=20)
    resp.raise_for_status()
    return resp.json()


def azure_security_defaults(cred) -> bool:
    return bool(_graph_get(cred, "policies/identitySecurityDefaultsEnforcementPolicy").get("isEnabled"))


def azure_guest_admins(cred, limit: int = 50) -> dict:
    """Guest accounts (userType 'Guest') holding at least one directory role, capped at `limit` guests so a large
    tenant does not turn one scan into hundreds of Graph calls. Returns {'guests': [...], 'total': n}."""
    body = _graph_get(cred, "users", {"$filter": "userType eq 'Guest'",
                                      "$select": "id,displayName,userPrincipalName", "$top": limit})
    all_guests = body.get("value", [])
    out = []
    for u in all_guests[:limit]:
        roles = _graph_get(cred, f"users/{u['id']}/memberOf/microsoft.graph.directoryRole")
        if roles.get("value"):
            out.append({"upn": u.get("userPrincipalName", u["id"]), "roles": [r["displayName"] for r in roles["value"]]})
    return {"guests": out, "total": len(all_guests)}


def azure_app_secrets(cred, max_age_days: int = 180) -> dict:
    """App registration client secrets (passwordCredentials) older than max_age_days. Reads startDateTime, since
    an app can rotate a secret without ever letting the old one expire. Returns {'stale': [...], 'checked': n}."""
    from datetime import datetime, timezone
    body = _graph_get(cred, "applications", {"$select": "id,displayName,passwordCredentials", "$top": 200})
    apps = body.get("value", [])
    now, stale = datetime.now(timezone.utc), []
    for a in apps:
        for pc in a.get("passwordCredentials") or []:
            started = pc.get("startDateTime")
            if not started:
                continue
            age = (now - datetime.fromisoformat(started.replace("Z", "+00:00"))).days
            if age > max_age_days:
                stale.append({"app": a.get("displayName") or a["id"], "age_days": age})
    return {"stale": stale, "checked": len(apps)}


def azure_storage_accounts(cred, sub: str) -> list:
    from azure.mgmt.storage import StorageManagementClient
    client = StorageManagementClient(cred, sub)
    out = []
    for sa in client.storage_accounts.list():
        rg = sa.id.split("/")[4]
        soft_delete = None
        try:
            props = client.blob_services.get_service_properties(rg, sa.name)
            soft_delete = bool(props.delete_retention_policy and props.delete_retention_policy.enabled)
        except Exception:
            soft_delete = None                    # unreadable stays None, which the scanner reports as unknown
        out.append({"name": sa.name, "resource_group": rg,
                    "public_access": bool(sa.allow_blob_public_access),
                    "secure_transfer": bool(sa.enable_https_traffic_only),
                    "min_tls_ok": (sa.minimum_tls_version or "TLS1_0") == "TLS1_2",
                    "soft_delete": soft_delete})
    return out


def azure_open_nsg_rules(cred, sub: str) -> list:
    from azure.mgmt.network import NetworkManagementClient
    client = NetworkManagementClient(cred, sub)
    out = []
    for nsg in client.network_security_groups.list_all():
        ports = set()
        for rule in (nsg.security_rules or []):
            if rule.direction != "Inbound" or rule.access != "Allow":
                continue
            if (rule.source_address_prefix or "").strip() not in ("*", "0.0.0.0/0", "Internet", "any"):
                continue
            ranges = rule.destination_port_ranges or ([rule.destination_port_range] if rule.destination_port_range else [])
            for p in ranges:
                if p == "*":
                    ports.add("all ports")
                    continue
                try:
                    lo, _, hi = str(p).partition("-")
                    lo_i, hi_i = int(lo), int(hi or lo)
                except ValueError:
                    continue
                if lo_i <= 22 <= hi_i:
                    ports.add("22")
                if lo_i <= 3389 <= hi_i:
                    ports.add("3389")
        if ports:
            out.append({"name": nsg.name, "ports": sorted(ports)})
    return out


def azure_nsg_flow_logs(cred, sub: str) -> dict:
    """{NSG name: True when an enabled Network Watcher flow log covers it}. A flow log covers an NSG when it targets the
    NSG itself (an NSG flow log) or the subnet or virtual network the NSG is attached to (a VNet flow log, which Azure now
    recommends instead of NSG flow logs). Read-only: it lists network watchers and their flow logs."""
    from azure.mgmt.network import NetworkManagementClient
    client = NetworkManagementClient(cred, sub)
    targets = set()
    for watcher in client.network_watchers.list_all():
        group = watcher.id.split("/")[4]
        for fl in client.flow_logs.list(group, watcher.name):
            if fl.enabled and fl.target_resource_id:
                targets.add(fl.target_resource_id.lower())
    out = {}
    for nsg in client.network_security_groups.list_all():
        ids = {nsg.id.lower()}
        for subnet in nsg.subnets or []:
            sid = (subnet.id or "").lower()
            ids |= {sid, sid.split("/subnets/")[0]}
        out[nsg.name] = bool(ids & targets)
    return out


def azure_nsg_count(cred, sub: str) -> int:
    from azure.mgmt.network import NetworkManagementClient
    return sum(1 for _ in NetworkManagementClient(cred, sub).network_security_groups.list_all())


def _arm_get(cred, path: str, api_version: str) -> dict:
    """One read-only Azure Resource Manager GET. azure-mgmt-monitor 7 removed diagnostic settings from the SDK, so the
    two checks that need them use the REST API (raises on any HTTP error, so the check reports why it could not run)."""
    import requests
    token = cred.get_token("https://management.azure.com/.default").token
    resp = requests.get(f"https://management.azure.com/{path.lstrip('/')}", params={"api-version": api_version},
                        headers={"Authorization": f"Bearer {token}", "User-Agent": GUARDIAN_UA}, timeout=20)
    resp.raise_for_status()
    return resp.json()


DIAGNOSTIC_API = "2021-05-01-preview"


def _diagnostic_settings(cred, resource_id: str) -> list:
    body = _arm_get(cred, f"{resource_id}/providers/microsoft.insights/diagnosticSettings", DIAGNOSTIC_API)
    return [v.get("properties") or {} for v in body.get("value", [])]


def azure_activity_log_exported(cred, sub: str) -> bool:
    """True when a subscription diagnostic setting sends the Activity Log somewhere."""
    return any(p.get("logs") or p.get("eventHubAuthorizationRuleId") or p.get("storageAccountId") or p.get("workspaceId")
               for p in _diagnostic_settings(cred, f"/subscriptions/{sub}"))


def azure_keyvault_logging(cred, sub: str) -> dict:
    """Key vaults with no diagnostic setting exporting logs. Returns {'bad': [names], 'total': n}."""
    from azure.mgmt.keyvault import KeyVaultManagementClient
    vaults = list(KeyVaultManagementClient(cred, sub).vaults.list())
    bad = [v.name for v in vaults if not any(p.get("logs") for p in _diagnostic_settings(cred, v.id))]
    return {"bad": bad, "total": len(vaults)}


def _azure_security_center(cred, sub: str):
    from azure.mgmt.security import SecurityCenter
    try:
        return SecurityCenter(cred, sub)
    except TypeError:
        return SecurityCenter(cred, sub, asc_location="centralus")


def azure_defender_plans(cred, sub: str) -> list:
    client = _azure_security_center(cred, sub)
    return [{"name": p.name, "status": p.pricing_tier} for p in client.pricings.list(scope_id=f"subscriptions/{sub}").value]


def azure_defender_findings(cred, sub: str, limit: int = 25) -> list:
    """Microsoft Defender for Cloud's own security assessments -- its actual findings, not just whether each
    plan is switched on. An assessment with status 'Unhealthy' is a real finding; 'Healthy' and 'NotApplicable'
    are not returned."""
    client = _azure_security_center(cred, sub)
    out = []
    for a in client.assessments.list(scope=f"/subscriptions/{sub}"):
        status = getattr(a.status, "code", "") if getattr(a, "status", None) else ""
        if status != "Unhealthy":
            continue
        resource_id = ""
        rd = getattr(a, "resource_details", None)
        if rd is not None:
            resource_id = getattr(rd, "id", "") or getattr(rd, "source", "")
        out.append({"title": getattr(a, "display_name", None) or a.name, "severity": "medium",
                   "resource": resource_id, "detail": status})
        if len(out) >= limit:
            break
    return out


def azure_policy_assignment_count(cred, sub: str) -> int:
    from azure.mgmt.resource.policy import PolicyClient
    return sum(1 for _ in PolicyClient(cred, sub).policy_assignments.list())


def azure_vms(cred, sub: str) -> list:
    from azure.mgmt.compute import ComputeManagementClient
    from azure.mgmt.network import NetworkManagementClient
    compute = ComputeManagementClient(cred, sub)
    network = NetworkManagementClient(cred, sub)
    pub_nics = {nic.id.lower() for nic in network.network_interfaces.list_all()
               if any(ipc.public_ip_address for ipc in (nic.ip_configurations or []))}
    out = []
    for vm in compute.virtual_machines.list_all():
        nic_ids = [n.id.lower() for n in (vm.network_profile.network_interfaces or [])] if vm.network_profile else []
        rg = vm.id.split("/")[4]
        try:
            exts = compute.virtual_machine_extensions.list(rg, vm.name)
            has_enc = any("diskencryption" in (e.name or "").lower() for e in (exts.value or []))
        except Exception:
            has_enc = None
        out.append({"name": vm.name, "public_ip": any(n in pub_nics for n in nic_ids), "disk_encryption_ext": has_enc})
    return out


def azure_hardware(cred, sub: str) -> list:
    from azure.mgmt.compute import ComputeManagementClient
    compute = ComputeManagementClient(cred, sub)
    sizes, rows = {}, []
    for vm in compute.virtual_machines.list_all():
        loc = vm.location
        if loc not in sizes:
            try:
                sizes[loc] = {z.name: (z.number_of_cores, round(z.memory_in_mb / 1024, 1))
                              for z in compute.virtual_machine_sizes.list(loc)}
            except Exception:
                sizes[loc] = {}
        size = vm.hardware_profile.vm_size if vm.hardware_profile else ""
        sp = vm.storage_profile
        disk = 0
        if sp:
            disk += (sp.os_disk.disk_size_gb or 0) if sp.os_disk else 0
            disk += sum(d.disk_size_gb or 0 for d in (sp.data_disks or []))
        vcpu, mem = sizes[loc].get(size, (None, None))
        rows.append(hardware_row(vm.name, vm.vm_id or vm.name, "Virtual machine", size, vcpu, mem, disk, loc,
                                 (vm.provisioning_state or "").lower(), None))
    return rows


@auth.requires("run_scan")
def fetch_azure_facts() -> dict:
    cred, sub = azure_credential()
    facts = {"subscription_id": sub, "errors": {}}
    err = facts["errors"]
    inv = {"counts": {}, "storage_accounts": [], "nsgs": [], "defender_plans": [], "vms": [],
          "keyvaults_without_logging": []}
    facts["inventory"] = inv

    try:
        facts["security_defaults"] = azure_security_defaults(cred)
    except Exception as exc:
        facts["security_defaults"] = None
        err["AZ-IAM-04"] = _clean(exc) + " (needs the Policy.Read.All Graph application permission.)"
    try:
        g = azure_guest_admins(cred)
        facts["guest_admins"], facts["guest_total"] = g["guests"], g["total"]
    except Exception as exc:
        facts["guest_admins"], facts["guest_total"] = None, 0
        err["AZ-IAM-02"] = _clean(exc) + " (needs User.Read.All and Directory.Read.All Graph application permissions.)"
    try:
        s = azure_app_secrets(cred)
        facts["app_secrets"], facts["app_secrets_checked"] = s["stale"], s["checked"]
    except Exception as exc:
        facts["app_secrets"], facts["app_secrets_checked"] = None, 0
        err["AZ-IAM-03"] = _clean(exc) + " (needs the Application.Read.All Graph application permission.)"
    err["AZ-IAM-01"] = ("Needs Entra ID Premium P2 (Identity Protection) licensing and Graph reporting "
                        "permissions this connector does not request; always reported as unknown.")

    try:
        sas = azure_storage_accounts(cred, sub)
        facts["storage_accounts"] = sas
        inv["storage_accounts"] = sas
        inv["counts"]["Storage accounts"] = len(sas)
    except Exception as exc:
        facts["storage_accounts"] = None
        for cid in ("AZ-STO-01", "AZ-STO-02", "AZ-STO-03", "AZ-STO-04"):
            err[cid] = _clean(exc)

    try:
        nsgs = azure_open_nsg_rules(cred, sub)
        facts["open_nsg_rules"] = nsgs
        facts["nsg_total"] = azure_nsg_count(cred, sub)
        inv["nsgs"] = nsgs
        inv["counts"]["Network Security Groups"] = facts["nsg_total"]
    except Exception as exc:
        facts["open_nsg_rules"], facts["nsg_total"] = None, 0
        err["AZ-NET-01"] = err["AZ-NET-02"] = _clean(exc)
    try:
        facts["nsg_flow_logs"] = azure_nsg_flow_logs(cred, sub)
    except Exception as exc:
        facts["nsg_flow_logs"] = None
        err["AZ-NET-03"] = _clean(exc)

    try:
        facts["activity_log_exported"] = azure_activity_log_exported(cred, sub)
    except Exception as exc:
        facts["activity_log_exported"] = None
        err["AZ-LOG-01"] = _clean(exc)
    try:
        kv = azure_keyvault_logging(cred, sub)
        facts["keyvaults_without_logging"], facts["keyvault_total"] = kv["bad"], kv["total"]
        inv["keyvaults_without_logging"] = kv["bad"]
        inv["counts"]["Key vaults"] = kv["total"]
    except Exception as exc:
        facts["keyvaults_without_logging"], facts["keyvault_total"] = None, 0
        err["AZ-LOG-02"] = _clean(exc)

    try:
        plans = azure_defender_plans(cred, sub)
        facts["defender_plans"] = plans
        inv["defender_plans"] = plans
        inv["counts"]["Defender plans"] = len(plans)
        services = [_service(f"Microsoft Defender for Cloud ({p['name']})",
                             "enabled" if p["status"] == "Standard" else "not enabled",
                             "30-day trial per resource type, then paid") for p in plans]
        if any(p["status"] == "Standard" for p in plans):
            try:
                native = azure_defender_findings(cred, sub)
                services.append(_service("Microsoft Defender for Cloud (assessments)", "enabled", "included",
                                         "Unhealthy security assessments across all enabled plans", native))
            except Exception as exc:
                services.append(_service("Microsoft Defender for Cloud (assessments)", "unknown", "included", _clean(exc)))
    except Exception as exc:
        facts["defender_plans"] = None
        err["AZ-SVC-01"] = _clean(exc)
        services = [_service("Microsoft Defender for Cloud", "unknown", "30-day trial per resource type, then paid", _clean(exc))]
    facts["services"] = services
    inv["services"] = services
    try:
        n_pol = azure_policy_assignment_count(cred, sub)
        facts["policy_assignment_count"] = n_pol
        inv["counts"]["Policy assignments"] = n_pol
    except Exception as exc:
        facts["policy_assignment_count"] = None
        err["AZ-SVC-02"] = _clean(exc)

    try:
        vms = azure_vms(cred, sub)
        facts["vms"] = vms
        inv["vms"] = vms
        inv["counts"]["Virtual machines"] = len(vms)
    except Exception as exc:
        facts["vms"] = None
        err["AZ-VM-01"] = err["AZ-VM-02"] = _clean(exc)

    try:
        inv["hardware"] = azure_hardware(cred, sub)
    except Exception as exc:
        inv["hardware"] = []
        inv["hardware_error"] = _clean(exc)

    inv["counts"]["Guest users"] = facts.get("guest_total", 0)
    inv["counts"]["App registrations"] = facts.get("app_secrets_checked", 0)
    return facts


TESTERS = {"AWS": aws_identity, "GCP": gcp_identity, "Azure": azure_identity}
FETCHERS = {"AWS": fetch_aws_facts, "GCP": fetch_gcp_facts, "Azure": fetch_azure_facts}

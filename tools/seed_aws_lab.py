#!/usr/bin/env python3
"""
Creates a small set of clearly named, zero-cost, deliberately imperfect resources in YOUR OWN AWS lab account
so GUARDIAN has something realistic to scan, and so CloudTrail records real security-relevant activity.

Run it inside AWS CloudShell (the terminal icon at the bottom left of the AWS console). CloudShell is already
signed in as you, so no keys are needed:

    python3 seed_aws_lab.py create      # make the lab resources
    python3 seed_aws_lab.py status      # list what exists
    python3 seed_aws_lab.py delete      # remove all of it

Everything is named guardian-lab-* and tagged guardian-lab=true; nothing else is ever touched. Resources used:
IAM users, a group and a role; two S3 buckets; one security group; an SNS topic; an SQS queue; one idle Lambda
function. None of these has an hourly charge. DynamoDB is skipped unless you add --with-dynamodb (one table at
the permanent free allowance of 1 read and 1 write unit).

What it plants on purpose (so GUARDIAN should report them):
  * a user with a console password and no MFA, a user with AdministratorAccess attached directly, a user with
    a wildcard inline policy;
  * one bucket that allows public reads of a single harmless text file, one plain bucket with no versioning,
    logging or HTTPS-only policy;
  * a security group open to the internet on SSH and RDP (attached to nothing, so nothing is exposed).
Delete everything when you finish (python3 seed_aws_lab.py delete).
"""

import argparse
import io
import json
import secrets
import string
import sys
import time
import zipfile

import boto3
from botocore.exceptions import ClientError

PREFIX = "guardian-lab"
TAG = [{"Key": "guardian-lab", "Value": "true"}]
USERS = [f"{PREFIX}-alice", f"{PREFIX}-bob", f"{PREFIX}-carol"]
GROUP = f"{PREFIX}-devs"
ROLE = f"{PREFIX}-fn-role"
SG_NAME = f"{PREFIX}-open-admin"
TOPIC = f"{PREFIX}-alerts"
QUEUE = f"{PREFIX}-queue"
FUNCTION = f"{PREFIX}-fn"
TABLE = f"{PREFIX}-table"

ok = lambda m: print(f"  ok      {m}")        # noqa: E731
skip = lambda m: print(f"  exists  {m}")       # noqa: E731
warn = lambda m: print(f"  NOTE    {m}")       # noqa: E731


def code(err: ClientError) -> str:
    return err.response["Error"]["Code"]


def random_password() -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(32)) + "Aa1!"


def account_id(session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


def create(session, region: str, with_dynamodb: bool) -> None:
    acct = account_id(session)
    iam, s3, ec2 = session.client("iam"), session.client("s3", region_name=region), session.client("ec2", region_name=region)
    print(f"Creating lab resources in account {acct}, region {region}")

    for name in USERS:
        try:
            iam.create_user(UserName=name, Tags=TAG)
            ok(f"IAM user {name}")
        except ClientError as e:
            if code(e) != "EntityAlreadyExists":
                raise
            skip(f"IAM user {name}")
    try:   # console password nobody knows; reset required, so it can never be used as-is
        iam.create_login_profile(UserName=USERS[0], Password=random_password(), PasswordResetRequired=True)
        ok(f"{USERS[0]}: console password set (random, discarded), no MFA")
    except ClientError as e:
        if code(e) != "EntityAlreadyExists":
            warn(f"console password not set: {code(e)}")
    try:
        iam.attach_user_policy(UserName=USERS[1], PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
        ok(f"{USERS[1]}: AdministratorAccess attached directly")
    except ClientError as e:
        warn(f"admin policy not attached: {code(e)}")
    try:
        iam.put_user_policy(UserName=USERS[2], PolicyName=f"{PREFIX}-wildcard", PolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:List*", "Resource": "*"}]}))
        ok(f"{USERS[2]}: inline policy")
    except ClientError as e:
        warn(f"inline policy not written: {code(e)}")
    try:
        iam.create_group(GroupName=GROUP)
        ok(f"IAM group {GROUP}")
    except ClientError as e:
        if code(e) != "EntityAlreadyExists":
            raise
        skip(f"IAM group {GROUP}")

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    role_arn = None
    try:
        role_arn = iam.create_role(RoleName=ROLE, AssumeRolePolicyDocument=trust, Tags=TAG)["Role"]["Arn"]
        ok(f"IAM role {ROLE}")
    except ClientError as e:
        if code(e) != "EntityAlreadyExists":
            raise
        role_arn = iam.get_role(RoleName=ROLE)["Role"]["Arn"]
        skip(f"IAM role {ROLE}")

    def make_bucket(name):
        try:
            if region == "us-east-1":
                s3.create_bucket(Bucket=name)
            else:
                s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": region})
            s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": TAG})
            ok(f"S3 bucket {name}")
        except ClientError as e:
            if code(e) not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                raise
            skip(f"S3 bucket {name}")

    plain, openb = f"{PREFIX}-plain-{acct}", f"{PREFIX}-open-{acct}"
    make_bucket(plain)
    make_bucket(openb)
    try:
        s3.put_public_access_block(Bucket=openb, PublicAccessBlockConfiguration={
            "BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False, "RestrictPublicBuckets": False})
        s3.put_object(Bucket=openb, Key="public/hello.txt", Body=b"GUARDIAN lab file. Nothing sensitive here.\n")
        s3.put_bucket_policy(Bucket=openb, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{openb}/public/*"}]}))
        ok(f"{openb}: public read of one harmless file")
    except ClientError as e:
        warn(f"public bucket skipped ({code(e)}): account-level Block Public Access is probably on, which is a good thing")

    try:
        sg = ec2.create_security_group(GroupName=SG_NAME, Description="GUARDIAN lab: open admin ports, attached to nothing",
                                       TagSpecifications=[{"ResourceType": "security-group", "Tags": TAG}])["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "lab"}]}
            for p in (22, 3389)])
        ok(f"security group {SG_NAME} ({sg}): SSH and RDP open to the internet, attached to nothing")
    except ClientError as e:
        if code(e) == "InvalidGroup.Duplicate":
            skip(f"security group {SG_NAME}")
        else:
            warn(f"security group not created: {code(e)}")

    try:
        session.client("sns", region_name=region).create_topic(Name=TOPIC, Tags=TAG)
        ok(f"SNS topic {TOPIC}")
        session.client("sqs", region_name=region).create_queue(QueueName=QUEUE, tags={"guardian-lab": "true"})
        ok(f"SQS queue {QUEUE}")
    except ClientError as e:
        warn(f"SNS/SQS skipped: {code(e)}")

    try:
        lam = session.client("lambda", region_name=region)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("lambda_function.py", "def lambda_handler(event, context):\n    return 'guardian lab'\n")
        for attempt in range(8):                      # a new role takes a few seconds to become usable
            try:
                lam.create_function(FunctionName=FUNCTION, Runtime="python3.12", Role=role_arn,
                                    Handler="lambda_function.lambda_handler", Code={"ZipFile": buf.getvalue()},
                                    Tags={"guardian-lab": "true"})
                ok(f"Lambda function {FUNCTION} (never invoked)")
                break
            except ClientError as e:
                if code(e) == "ResourceConflictException":
                    skip(f"Lambda function {FUNCTION}")
                    break
                if code(e) == "InvalidParameterValueException" and attempt < 7:
                    time.sleep(4)
                    continue
                raise
    except ClientError as e:
        warn(f"Lambda skipped: {code(e)}")

    if with_dynamodb:
        try:
            session.client("dynamodb", region_name=region).create_table(
                TableName=TABLE, AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1}, Tags=TAG)
            ok(f"DynamoDB table {TABLE} (1 read / 1 write unit)")
        except ClientError as e:
            if code(e) == "ResourceInUseException":
                skip(f"DynamoDB table {TABLE}")
            else:
                warn(f"DynamoDB skipped: {code(e)}")
    print("\nDone. Now scan AWS in GUARDIAN. Creating these also wrote real events to CloudTrail "
          "(CreateUser, AttachUserPolicy, PutBucketPolicy, ...): wait 5 to 15 minutes, then hunt.")
    print("When you are finished, remove everything with:  python3 seed_aws_lab.py delete")


def delete(session, region: str) -> None:
    acct = account_id(session)
    iam, s3, ec2 = session.client("iam"), session.client("s3", region_name=region), session.client("ec2", region_name=region)
    print(f"Deleting lab resources (names starting {PREFIX}-) in account {acct}, region {region}")

    def attempt(label, fn, benign=("NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException", "InvalidGroup.NotFound",
                                   "AWS.SimpleQueueService.NonExistentQueue", "NotFound", "NoSuchEntityException")):
        try:
            fn()
            ok(f"removed {label}")
        except ClientError as e:
            if code(e) not in benign:
                warn(f"{label}: {code(e)}")

    lam = session.client("lambda", region_name=region)
    attempt(f"Lambda {FUNCTION}", lambda: lam.delete_function(FunctionName=FUNCTION))
    sns = session.client("sns", region_name=region)
    for t in sns.list_topics().get("Topics", []):
        if t["TopicArn"].endswith(f":{TOPIC}"):
            attempt(f"SNS {TOPIC}", lambda arn=t["TopicArn"]: sns.delete_topic(TopicArn=arn))
    sqs = session.client("sqs", region_name=region)
    for url in sqs.list_queues(QueueNamePrefix=PREFIX).get("QueueUrls", []) or []:
        attempt(f"SQS {url.rsplit('/', 1)[-1]}", lambda u=url: sqs.delete_queue(QueueUrl=u))
    attempt(f"DynamoDB {TABLE}", lambda: session.client("dynamodb", region_name=region).delete_table(TableName=TABLE))
    for g in ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": [SG_NAME]}])["SecurityGroups"]:
        attempt(f"security group {g['GroupId']}", lambda gid=g["GroupId"]: ec2.delete_security_group(GroupId=gid))
    for name in (f"{PREFIX}-plain-{acct}", f"{PREFIX}-open-{acct}"):
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
        except ClientError:
            pass
        attempt(f"bucket {name}", lambda n=name: s3.delete_bucket(Bucket=n))
    for pol in iam.list_attached_role_policies(RoleName=ROLE).get("AttachedPolicies", []) if _exists(iam.get_role, RoleName=ROLE) else []:
        iam.detach_role_policy(RoleName=ROLE, PolicyArn=pol["PolicyArn"])
    attempt(f"IAM role {ROLE}", lambda: iam.delete_role(RoleName=ROLE))
    for name in USERS:
        if not _exists(iam.get_user, UserName=name):
            continue
        attempt(f"{name} login profile", lambda n=name: iam.delete_login_profile(UserName=n))
        for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=name, AccessKeyId=k["AccessKeyId"])
        for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
            iam.detach_user_policy(UserName=name, PolicyArn=p["PolicyArn"])
        for p in iam.list_user_policies(UserName=name)["PolicyNames"]:
            iam.delete_user_policy(UserName=name, PolicyName=p)
        for g in iam.list_groups_for_user(UserName=name)["Groups"]:
            iam.remove_user_from_group(GroupName=g["GroupName"], UserName=name)
        attempt(f"IAM user {name}", lambda n=name: iam.delete_user(UserName=n))
    attempt(f"IAM group {GROUP}", lambda: iam.delete_group(GroupName=GROUP))
    print("Done.")


def _exists(fn, **kw) -> bool:
    try:
        fn(**kw)
        return True
    except ClientError:
        return False


def status(session, region: str) -> None:
    acct = account_id(session)
    iam, s3, ec2 = session.client("iam"), session.client("s3", region_name=region), session.client("ec2", region_name=region)
    users = [u["UserName"] for u in iam.list_users()["Users"] if u["UserName"].startswith(PREFIX)]
    buckets = [b["Name"] for b in s3.list_buckets()["Buckets"] if b["Name"].startswith(PREFIX)]
    sgs = [g["GroupId"] for g in ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": [SG_NAME]}])["SecurityGroups"]]
    print(f"Account {acct}, region {region}\n  IAM users: {users}\n  S3 buckets: {buckets}\n  security groups: {sgs}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Create or remove GUARDIAN lab resources in your own AWS account.")
    ap.add_argument("action", choices=["create", "status", "delete"])
    ap.add_argument("--region", default=None, help="defaults to your session's region")
    ap.add_argument("--with-dynamodb", action="store_true", help="also create one DynamoDB table (free allowance)")
    a = ap.parse_args()
    sess = boto3.Session()
    reg = a.region or sess.region_name or "us-east-1"
    try:
        {"create": lambda: create(sess, reg, a.with_dynamodb), "delete": lambda: delete(sess, reg),
         "status": lambda: status(sess, reg)}[a.action]()
    except ClientError as exc:
        print(f"\nAWS refused the request: {code(exc)}. Your signed-in user may lack the permission.", file=sys.stderr)
        sys.exit(1)

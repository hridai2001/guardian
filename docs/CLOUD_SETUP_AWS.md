# AWS setup

Goal: give GUARDIAN **read-only** access to an AWS account, create the log trail it needs, and prove the
scan is live. Everything here fits the AWS Free Tier. Time: about 20 minutes.

Words used: **IAM** is AWS's user and permission service. A **policy** is a list of allowed actions. An
**access key** is a pair of values (key ID and secret) that act as a user's password for programs.

## Part A. Create the read-only permission policy

1. Sign in at <https://console.aws.amazon.com> with your own account.
2. In the search bar at the top, type **IAM** and click **IAM**.
3. In the left menu click **Policies**, then **Create policy**.
4. Choose the **JSON** editor. It opens with a small template that contains `"Statement1"`, `"Action": []` and
   `"Resource": []`. Click once inside the editor, press `Ctrl+A` to select all of it, then press `Delete`.
5. Paste the entire contents of `tools/aws_guardian_policy.json`. (To copy it: open a terminal in the
   `guardian` folder, type `cat tools/aws_guardian_policy.json`, select the printed text with the mouse,
   right-click, Copy.) The box should now show no red error marks and "Errors: 0" at the bottom.
6. Click **Next**. Name it `GuardianReadOnly`. Click **Create policy**.

If you already created `GuardianReadOnly` with an older version of the file, open it in IAM > Policies >
GuardianReadOnly > Edit, replace the JSON in the same way, and save. The new version adds read access for the wider scan.
Version 13 adds five read-only actions: `cloudtrail:GetEventSelectors` (S3 data-event check) and `kms:ListKeys`,
`kms:ListAliases`, `kms:DescribeKey`, `kms:GetKeyRotationStatus` (KMS key rotation check). Without them those two
checks are reported "could not evaluate"; everything else still works. If the scanner user also has the AWS-managed
**SecurityAudit** policy (as for ScoutSuite), these are already covered.
Version 14 adds five more: `iam:ListVirtualMFADevices` (root hardware MFA), `iam:GetPolicyVersion` (policies that
allow `*:*`), `iam:GetGroup` (empty groups), `ec2:DescribeNetworkAcls` (network ACLs open on admin ports) and
`ec2:DescribeNetworkInterfaces` (unused security groups). SecurityAudit covers these too.

## Part B. Give the policy to a scanner user

1. In IAM click **Users**. Open your scanner user (for example `guardian-lab-scanner`). If you have none:
   **Create user**, name it, do not tick console access, then continue.
2. **Add permissions** > **Attach policies directly** > search `GuardianReadOnly` > tick it > **Next** > **Add permissions**.
3. Open the **Security credentials** tab > **Create access key** > choose **Command Line Interface (CLI)** > tick the
   confirmation > **Create access key**. Copy both the **Access key ID** and the **Secret access key** now
   (the secret is shown only once), or click **Download .csv file** and keep it private.

Never use the root account's keys, and never share the secret.

## Part C. Create the CloudTrail trail

Without a trail, GUARDIAN correctly reports "no multi-region CloudTrail trail is logging" as a failure.

1. Search for **CloudTrail** and open it. Click **Trails** > **Create trail**.
2. Name: `guardian-trail`. Storage location: **Create new S3 bucket** (keep the suggested name).
3. Leave other options as they are (management events are on by default). Click **Next**, then **Create trail**.
4. Open the trail and confirm **Multi-region trail** says **Yes** and logging is on.

## Part D. Connect GUARDIAN

1. Start GUARDIAN (`./run.sh`). Open the **Connect** tab, then the AWS card.
2. Click **Enter credentials for this session**. Paste the access key ID and secret. Region: `us-east-1` (or the region you use).
   Click **Use these credentials**.
3. Click **Test**. You should see `Connected: account_id=...`. Then click **Scan AWS**.

Optional: to avoid retyping, put the three values in `.streamlit/secrets.toml` under `[aws]`
(`nano .streamlit/secrets.toml`; save with Ctrl+O, Enter, exit with Ctrl+X).

## Part E. Prove the scan is live (do this once)

1. After the first scan, note the AWS results.
2. In AWS open **EC2** > **Security Groups** > **Create security group**. Name `guardian-test-open`, description
   `temporary test`. Under **Inbound rules** > **Add rule**: Type **SSH**, Source **Anywhere-IPv4**. Click **Create**.
3. Click **Scan AWS** in GUARDIAN. A new **AWS-NET-01** failure for that group must appear.
4. Delete the test security group in AWS, scan again, and the failure disappears.

## Part F. Create activity for threat hunting

GUARDIAN hunts through CloudTrail history, which needs enough activity to learn what is normal.

1. Open a terminal in the `guardian` folder and run:

   ```bash
   source venv/bin/activate
   export AWS_ACCESS_KEY_ID='PASTE_KEY_ID'
   export AWS_SECRET_ACCESS_KEY='PASTE_SECRET'
   export AWS_DEFAULT_REGION='us-east-1'
   python tools/generate_lab_activity.py baseline --minutes 120
   ```

   Leave it running for two hours (harmless read-only calls every five minutes), or press Ctrl+C earlier for less data.
2. Open a second terminal, repeat the first three lines, then run `python tools/generate_lab_activity.py burst`.
3. Do some real work in the AWS console as well (open S3, EC2, IAM pages).
4. Wait 5 to 15 minutes (CloudTrail delivery delay), then on **Threat Hunting** click **Hunt AWS (CloudTrail)**.
   The script's calls carry the tag `guardian-lab-activity/19`, so the hunt analyses them (they are not mistaken for
   GUARDIAN's own scan calls, even with the same keys) and the run note counts them.
5. Close the terminals afterwards so the exported keys disappear.

## Part G. Give the lab something to scan (free, removable)

A brand-new account has almost nothing to find. `tools/seed_aws_lab.py` creates a few clearly named,
zero-cost, deliberately imperfect resources (all named `guardian-lab-...`):

1. In the AWS console click the **CloudShell** icon (terminal symbol, bottom left). Wait for the prompt.
2. Click **Actions** > **Upload file** and choose `tools/seed_aws_lab.py` from your computer.
3. Type `python3 seed_aws_lab.py create` and press Enter. Read the lines it prints.
4. Back in GUARDIAN: **Connect** > **Scan AWS**. The new problems appear: a user without MFA, a user with full
   administrator access, a bucket that is publicly readable, a security group open to the internet.
5. Creating these resources also wrote real events to CloudTrail, which GUARDIAN reads in threat hunting.
6. When you finish: in CloudShell type `python3 seed_aws_lab.py delete`. It removes everything it made, and is safe to run twice.

Nothing here has an hourly charge. Your account's Free Tier terms depend on when it was opened, so glance at
Billing > Free Tier once. The script never creates servers, databases or encryption keys unless you add `--with-dynamodb`.

## Clean-up

Run `python3 seed_aws_lab.py delete` in CloudShell, delete any other test resources you created, and deactivate the access key (IAM > Users > Security credentials > Actions >
Deactivate) when you finish.

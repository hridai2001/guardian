# Google Cloud (GCP) setup

Goal: let GUARDIAN read a GCP project without creating a service-account key file. GUARDIAN uses
**Application Default Credentials**: you sign in once on your own computer and the libraries pick that up.
Time: about 20 minutes.

Words used: a **project** is a container for your resources. An **API** must be switched on per project before
it can be used. A **terminal** is the text window where you type commands (Linux: `Ctrl+Alt+T`).

## Part A. Install the Google Cloud command-line tool

Follow <https://cloud.google.com/sdk/docs/install> for your system. Check it worked:

```bash
gcloud --version
```

## Part B. Sign in and choose the project

```bash
gcloud auth login
gcloud config set project YOUR_PROJECT_ID
gcloud auth application-default login
gcloud auth application-default set-quota-project YOUR_PROJECT_ID
```

Each `login` opens a browser: sign in with the Google account that owns the project and click **Allow**.
Your **Project ID** is shown on the console home page (<https://console.cloud.google.com>) in the project
card, for example `project-1234567890` (it is not the same as the project name).

## Part C. Switch on the APIs

These do not need billing:

```bash
gcloud services enable cloudresourcemanager.googleapis.com logging.googleapis.com storage.googleapis.com
```

**Compute Engine** (used for the firewall check) requires a billing account linked to the project. If
`gcloud services enable compute.googleapis.com` answers "Billing account ... is not open":

1. Open <https://console.cloud.google.com/billing>.
2. If you have a billing account, open **My projects**, find your project, click the three dots > **Change billing**, and pick the account.
3. If you have none, click **Create account** / **Start free trial**. A card is requested for identity checks; the free trial credit is used first and nothing is charged unless you later upgrade.
4. Run `gcloud services enable compute.googleapis.com` again and wait a minute.

If you prefer not to add billing, skip this: the firewall check is shown as "could not evaluate" and all
other checks still work.

## Part C2. Make sure the extra APIs GUARDIAN reads are on

These are normally on already and need no billing:

```bash
gcloud services enable iam.googleapis.com serviceusage.googleapis.com cloudresourcemanager.googleapis.com logging.googleapis.com monitoring.googleapis.com
```

`monitoring.googleapis.com` is used from version 13 for the eight CIS log-metric and alert checks (`GCP-MON-01` to
`GCP-MON-08`): GUARDIAN reads the project's log-based metrics and alert policies. A project Owner can read both; any
other signed-in user needs the **Logs Viewer** and **Monitoring Viewer** roles. These checks are free to pass: create
the log-based metric with the CIS filter shown in the finding, then **Create alert from metric**.

## Part D. Turn on Data Access audit logs

1. In the console open the menu (three lines, top left) > **IAM & Admin** > **Audit Logs**.
2. Open the **Default Audit Config** tab (or "Default configuration").
3. Tick **Admin Read**, **Data Read** and **Data Write**, then **Save**.

Without this, the check "Data Access audit logs are not enabled" correctly fails.

## Part E. Connect GUARDIAN

1. Install Google support if you have not: `./install.sh --gcp`. Start GUARDIAN with `./run.sh`.
2. **Connect** tab > GCP card > **Enter credentials for this session** > paste your Project ID > **Use these credentials**.
3. Click **Test**, then **Scan GCP**.

## Part F. Prove the scan is live (no billing needed)

1. Scan GCP and note the results (for example `GCP-IAM-02`, "Service account holds a primitive Owner or Editor role").
2. Run the lab script, which creates two service accounts and gives one the broad Editor role:

   ```bash
   ./tools/seed_gcp_lab.sh create
   ```

3. Scan GCP again. `GCP-IAM-02` must change from pass to fail and name the new service account.
4. Remove the lab resources and scan once more; it changes back:

   ```bash
   ./tools/seed_gcp_lab.sh delete
   ```

Key creation may be blocked by a Google organisation policy ("key not created" in the script output). That is the
safer setting, and it simply means the "user-managed keys" check keeps passing.

Optional, only if your project has an active billing account: a public bucket also proves the scan. Copy these
lines exactly; the first one invents a unique name for you, so there is nothing to edit:

```bash
B=guardian-test-$RANDOM$RANDOM
gcloud storage buckets create gs://$B --location=us-central1
gcloud storage buckets add-iam-policy-binding gs://$B --member=allUsers --role=roles/storage.objectViewer
# scan, then remove it:
gcloud storage rm --recursive gs://$B
```

If the first command answers "billing account ... is disabled", skip this block; it only means Cloud Storage cannot be
used without billing.

## Part F2. Give the project more to scan, with no billing

Without billing you cannot create buckets or servers, but service accounts and IAM are free.
`tools/seed_gcp_lab.sh` creates two service accounts (one with a key and the broad Editor role) so IAM findings
appear, and creates a publicly readable bucket only if your project has billing. Run it from the `guardian` folder:

```bash
./tools/seed_gcp_lab.sh create
```

Scan GCP again. When you finish, run `./tools/seed_gcp_lab.sh delete`. Add `--dry-run` as a second word to print the
commands without running them.

## Part G. Activity for threat hunting

Admin Activity logs are always on. Normal use of the console and `gcloud` (listing buckets, viewing the
project) creates events. After 15 or more minutes of varied activity, use **Hunt GCP (Audit Logs)**.

## Clean-up

Delete test buckets, and run `gcloud auth application-default revoke` when you finish.

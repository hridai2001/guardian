# Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `./install.sh: Permission denied` | Run `chmod +x install.sh run.sh`, then again. |
| "Not enough free disk space" | Check with `df -h .`. On Debian/Ubuntu/Kali: `sudo apt clean && sudo apt autoremove -y`. Virtual machine disks can be enlarged in the VM settings. |
| "Python 3.11 or newer is required" | Install a newer Python (`sudo apt install python3`), then rerun the installer. |
| `streamlit: command not found` | Use `./run.sh`, which calls the program inside the project's own environment. |
| Test says "AWS rejected the credentials" | The key ID or secret was copied wrongly, or the key is deactivated. Create a new key in IAM > Users > Security credentials. |
| AWS check shows "could not evaluate" with AccessDenied | The user lacks a permission. Attach `GuardianReadOnly` (see AWS setup, Part A and B). |
| "No Application Default Credentials found" | Run `gcloud auth application-default login`. |
| GCP check says an API "has not been used ... or it is disabled" | Run the `gcloud services enable ...` command shown under **Details**. Compute Engine also needs billing linked. |
| "Billing account ... is not open" | Link the project to a billing account (GCP setup, Part C) or skip the firewall check. |
| Hunt says "Only N activity windows" | Generate more activity, widen the look-back, and wait 5 to 15 minutes for CloudTrail. |
| Hunt on GCP or AWS says too few activity windows | Run the activity generator for an hour or two, or use the **Simulation lab** on the Threat Hunting tab, which creates days of labelled activity instantly. |
| The AWS scan takes about 30 seconds | Expected: it checks every AWS region in parallel. |
| Many AWS checks say "could not evaluate" after the update | Update the `GuardianReadOnly` policy with the newer `tools/aws_guardian_policy.json` (AWS setup, Part A). |
| GCP service-account checks say a library is not installed | Run `./install.sh --gcp` again to install the newer Google libraries. |
| A user I just created is not in the scan | Fixed in this version: users are read live. (AWS's own credential report is refreshed only every 4 hours; older versions used it.) Update the `GuardianReadOnly` policy so the live lookup is allowed. |
| GuardDuty or Security Hub shows "could not evaluate" | Open **Details**: the evidence now states the reason. `AccessDenied` means the policy is missing; update it (AWS setup, Part A). |
| GCP hunt says only a few activity windows | The high-confidence rules still ran and any rule alerts are shown. For the statistical models, run `tools/generate_lab_activity.py baseline --cloud gcp --project ID` for an hour or two, or use the Simulation lab. |
| The scanner user shows as a "burst of discovery calls" | The checkbox "Set aside GUARDIAN's own read-only scan calls" (Threat Hunting) is on by default for AWS and removes this. If it is off, turn it on. |
| Feed status says "network error" | Check the internet connection. NVD limits requests; wait a minute and retry. |
| OTX or AbuseIPDB "rejected the API key" | Re-copy the key from your account page. |
| SecureBERT shows "not installed" | Run `./install.sh --securebert` (needs about 5 GB free), restart GUARDIAN. |
| SecureBERT "Could not load" | The first use downloads about 500 MB from huggingface.co: check internet and disk space. |
| The page looks unstyled or text is hard to read | Use the **Light mode / Dark mode** button; refresh the browser (Ctrl+F5). |
| Start over completely | **Connect** > Reset scan and hunt data, Reset expert feedback; or delete `modules/guardian.db`. |

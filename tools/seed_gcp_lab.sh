#!/usr/bin/env bash
# Creates a few clearly named lab resources in YOUR OWN Google Cloud project so GUARDIAN has something to scan.
# Needs only the gcloud tool and no billing account: it uses service accounts and IAM, which are free.
#
#   ./seed_gcp_lab.sh create     make the lab resources
#   ./seed_gcp_lab.sh status     list them
#   ./seed_gcp_lab.sh delete     remove all of them
#   Add --dry-run as a second word to print the commands without running them.
#
# Planted on purpose: two service accounts, one with a user-managed key (key material is discarded
# immediately) and the primitive Editor role; and, only if the project has billing, a bucket that is publicly readable.
set -uo pipefail

ACTION="${1:-}"; DRY="${2:-}"
PROJECT="${GCP_PROJECT_ID:-$(gcloud config get-value project 2>/dev/null)}"
if [[ -z "$PROJECT" || ! "$PROJECT" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
  echo "No valid project. Run: gcloud config set project YOUR_PROJECT_ID   (or export GCP_PROJECT_ID=...)"; exit 1
fi
CI="guardian-lab-ci"; APP="guardian-lab-app"
CI_EMAIL="${CI}@${PROJECT}.iam.gserviceaccount.com"
BUCKET="${PROJECT}-guardian-lab"

run() { if [[ "$DRY" == "--dry-run" ]]; then echo "DRY: $*"; else "$@"; fi; }
say() { echo "  $*"; }

case "$ACTION" in
  create)
    echo "Creating lab resources in project $PROJECT"
    run gcloud iam service-accounts create "$CI"  --display-name="GUARDIAN lab CI"  --project="$PROJECT" --quiet 2>/dev/null && say "ok service account $CI" || say "exists or skipped: $CI"
    run gcloud iam service-accounts create "$APP" --display-name="GUARDIAN lab app" --project="$PROJECT" --quiet 2>/dev/null && say "ok service account $APP" || say "exists or skipped: $APP"
    TMPKEY="$(mktemp)"
    if run gcloud iam service-accounts keys create "$TMPKEY" --iam-account="$CI_EMAIL" --project="$PROJECT" --quiet 2>/dev/null; then
      say "ok user-managed key created for $CI (key file discarded now)"
    else say "key not created: key creation is blocked by an organisation policy or the account limit (that is the safer setting; no key finding will appear)"; fi
    shred -u "$TMPKEY" 2>/dev/null || rm -f "$TMPKEY"
    run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${CI_EMAIL}" --role="roles/editor" --condition=None --quiet >/dev/null 2>&1 \
      && say "ok $CI granted the primitive Editor role" || say "Editor binding skipped"
    if run gcloud storage buckets create "gs://${BUCKET}" --project="$PROJECT" --location=us-central1 --quiet 2>/dev/null; then
      say "ok bucket $BUCKET"
      echo "GUARDIAN lab file. Nothing sensitive here." | run gcloud storage cp - "gs://${BUCKET}/hello.txt" --quiet 2>/dev/null
      run gcloud storage buckets add-iam-policy-binding "gs://${BUCKET}" --member=allUsers --role=roles/storage.objectViewer --quiet >/dev/null 2>&1 \
        && say "ok bucket is publicly readable (one harmless file)" || say "public binding skipped"
    else
      say "bucket skipped: Cloud Storage needs billing on the project (that is fine; everything else still works)"
    fi
    echo "Done. Scan GCP in GUARDIAN. These changes are also real Admin Activity log events for threat hunting."
    echo "Remove everything later with: ./tools/seed_gcp_lab.sh delete"
    ;;
  status)
    echo "Project $PROJECT"
    gcloud iam service-accounts list --project="$PROJECT" --filter="email~guardian-lab" --format="value(email)"
    gcloud storage buckets list --project="$PROJECT" --filter="name~guardian-lab" --format="value(name)" 2>/dev/null
    ;;
  delete)
    echo "Deleting lab resources in project $PROJECT"
    run gcloud projects remove-iam-policy-binding "$PROJECT" --member="serviceAccount:${CI_EMAIL}" --role="roles/editor" --condition=None --quiet >/dev/null 2>&1 && say "removed Editor binding"
    run gcloud storage rm --recursive "gs://${BUCKET}" --quiet >/dev/null 2>&1 && say "removed bucket $BUCKET"
    for SA in "$CI" "$APP"; do
      run gcloud iam service-accounts delete "${SA}@${PROJECT}.iam.gserviceaccount.com" --project="$PROJECT" --quiet >/dev/null 2>&1 && say "removed service account $SA"
    done
    echo "Done."
    ;;
  *) echo "Usage: $0 create|status|delete [--dry-run]"; exit 1 ;;
esac

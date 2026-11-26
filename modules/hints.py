"""
GUARDIAN -- turns raw cloud error text into a plain-English next step.
Returns an empty string when the error is not recognised.
"""

import re


def explain(text: str, project: str = "") -> str:
    t = text or ""
    low = t.lower()
    api = re.search(r"([a-z0-9\-]+\.googleapis\.com)", t)
    api_name = api.group(1) if api else ""
    if "billing" in low and ("not open" in low or "must be enabled" in low or "billing_disabled" in low):
        return ("Google requires a billing account to be linked to this project before this service can be "
                "switched on. In the Google Cloud console open Billing, link the project to your billing "
                "account (the free-trial credit covers normal lab use), then try again. Until then this check "
                "stays 'could not evaluate' and every other check still works.")
    if api_name and ("has not been used" in low or "is disabled" in low or "service_disabled" in low
                     or "accessnotconfigured" in low):
        extra = " (Compute Engine also needs billing linked to the project.)" if "compute" in api_name else ""
        proj = f" --project {project}" if project else ""
        return (f"The {api_name} service is switched off for this project. In a terminal run: "
                f"gcloud services enable {api_name}{proj}  then wait one minute and scan again.{extra}")
    if "application default credentials" in low:
        return "Google login is missing. In a terminal run: gcloud auth application-default login"
    if "quota project" in low:
        return "In a terminal run: gcloud auth application-default set-quota-project YOUR_PROJECT_ID"
    if any(k in low for k in ("invalidclienttokenid", "signaturedoesnotmatch", "unrecognizedclientexception",
                              "security token included in the request is invalid")):
        return ("AWS did not accept the access key. Re-copy the key ID and the secret exactly, and check in "
                "IAM > Users > Security credentials that the key is still Active.")
    if "subscriptionrequiredexception" in low:
        return ("This AWS account has never turned this service on, so there is nothing yet for GUARDIAN to read "
                "-- the access key itself is fine. If you want this check to pass instead of staying "
                "'could not evaluate', open the AWS Console, go to GuardDuty (or Security Hub) in this region, "
                "and click 'Enable'. Both have a free trial and cost nothing to turn on for a lab account; if "
                "you'd rather not enable them, this result is expected and safe to leave as-is.")
    if any(k in low for k in ("accessdenied", "unauthorizedoperation", "not authorized", "access denied")):
        return ("This AWS user is missing a permission. In IAM, attach the GuardianReadOnly policy "
                "(contents of tools/aws_guardian_policy.json) to the user.")
    if "403" in t and "permission" in low:
        return "This Google account lacks permission on the project. Use an account with the Owner or Viewer role."
    return ""

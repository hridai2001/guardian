# Microsoft Azure setup

Goal: let GUARDIAN read an Azure subscription and, for a handful of identity checks, your Entra ID (Azure AD)
tenant, using a **service principal** (an application identity, not your own sign-in). Time: about 20 minutes.

Words used: a **subscription** is Azure's billing/resource container, identified by a GUID. A **tenant** is
your organisation's Entra ID directory, also a GUID. A **service principal** is an application identity you
create once; GUARDIAN signs in as it. The Azure CLI command is `az`; a **terminal** is the text window where
you type commands (Linux: `Ctrl+Alt+T`).

## Part A. Install the Azure command-line tool

Follow <https://learn.microsoft.com/cli/azure/install-azure-cli> for your system, then sign in:

```bash
az login
az account show --query '{subscription:id, tenant:tenantId}' -o table
```

Note the subscription ID and tenant ID; both are needed below.

## Part B. Create the service principal

```bash
az ad sp create-for-rbac --name "guardian-reader" --role Reader \
  --scopes /subscriptions/YOUR_SUBSCRIPTION_ID
```

The output is JSON with `appId` (this is the **client ID**), `password` (the **client secret** — shown only
once, so copy it now), and `tenant` (the **tenant ID**). The Reader role lets GUARDIAN list and read
resources (storage accounts, network security groups, Key Vaults, VMs, Defender plans, Policy assignments)
but never change anything.

## Part C. Grant the Microsoft Graph permissions for the identity checks

Four checks (`AZ-IAM-02` guest users in privileged roles, `AZ-IAM-03` app secret age, `AZ-IAM-04` security
defaults, and the guest-review lookup they depend on) read Entra ID through Microsoft Graph, which the Reader
role on the subscription does not cover — Entra ID is a separate directory, not a subscription resource. This
needs an Entra ID administrator (Global Administrator or Privileged Role Administrator):

1. Azure Portal > **Microsoft Entra ID** > **App registrations** > find `guardian-reader` > **API permissions**.
2. **Add a permission** > **Microsoft Graph** > **Application permissions**, and add:
   `User.Read.All`, `Directory.Read.All`, `Application.Read.All`, `Policy.Read.All`.
3. Click **Grant admin consent for \<your tenant\>** and confirm.

If you skip this part, GUARDIAN still runs: those four checks are reported as "could not evaluate" with the
missing-permission error shown, exactly like a disabled AWS or GCP API. `AZ-IAM-01` (MFA enforced for every
privileged role) is always reported as "could not evaluate" regardless, because verifying it needs Entra ID
Premium P2 (Identity Protection) licensing and reporting permissions this version does not request.

## Part D. Turn on the logging checks (optional but recommended)

- **Activity Log export** (`AZ-LOG-01`): Portal > **Monitor** > **Activity log** > **Export Activity Logs** >
  **Add diagnostic setting**, send it to a Log Analytics workspace.
- **Key Vault logging** (`AZ-LOG-02`): for each Key Vault, **Diagnostic settings** > **Add diagnostic setting**
  > tick **AuditEvent** > send it to a Log Analytics workspace.

Without these, the two checks correctly fail rather than being skipped.

## Part E. Connect GUARDIAN

1. Install Azure support if you have not: `./install.sh --azure`. Start GUARDIAN with `./run.sh`.
2. **Connect** tab > Azure card > **Enter credentials for this session** > paste the tenant ID, client ID,
   client secret and subscription ID from Parts A/B > **Use these credentials**.
3. Click **Test**, then **Scan Azure**.

## Part F. Prove the scan is live

1. Scan Azure and note the results.
2. Create a storage account with public blob access, which Part B's Reader role can already see:

   ```bash
   RG=guardian-lab-rg
   SA=guardianlab$RANDOM
   az group create -n $RG -l eastus
   az storage account create -n $SA -g $RG -l eastus --sku Standard_LRS \
     --allow-blob-public-access true --min-tls-version TLS1_0 --https-only false
   ```

3. Scan Azure again. `AZ-STO-01`, `AZ-STO-02` and `AZ-STO-03` must name `$SA` and change from pass to fail.
4. Remove the lab resource group and scan once more; it changes back:

   ```bash
   az group delete -n $RG --yes --no-wait
   ```

## Clean-up

Delete any lab resource groups, and remove the service principal when you finish:

```bash
az ad sp delete --id YOUR_CLIENT_ID
```

## Version 18 notes

- Install with `./install.sh --azure`. Since `azure-mgmt-resource` 24, `SubscriptionClient` and `PolicyClient` live in the separate
  packages `azure-mgmt-resource-subscriptions` and `azure-mgmt-resource-policy`, which `requirements-azure.txt` now pins.
- The Reader role is enough for the Activity Log (Threat Hunting) and for Network Watcher flow logs (AZ-NET-03).
- `AZ-SVC-01` and ScoutSuite's Defender rules need the `Microsoft.Security` resource provider registered on the subscription.
  Registering it is free and turns on no paid plan.
- The Activity Log records writes and actions, not reads, and no user agent. A read-only scan or lab script leaves nothing in it to hunt.

"""
GUARDIAN -- MITRE ATT&CK (cloud) reference used by the threat map.
Only the techniques GUARDIAN can raise are listed. Each maps to one primary tactic.
"""

TACTICS = ["Initial Access", "Execution", "Persistence", "Defense Evasion", "Credential Access",
           "Discovery", "Collection", "Exfiltration"]

TECHNIQUES = {
    "T1078": ("Initial Access", "Valid Accounts"),
    "T1078.004": ("Initial Access", "Valid Accounts: Cloud Accounts"),
    "T1651": ("Execution", "Cloud Administration Command"),
    "T1098": ("Persistence", "Account Manipulation"),
    "T1098.001": ("Persistence", "Additional Cloud Credentials"),
    "T1562.008": ("Defense Evasion", "Disable or Modify Cloud Logs"),
    "T1562": ("Defense Evasion", "Impair Defenses"),
    "T1562.007": ("Defense Evasion", "Disable or Modify Cloud Firewall"),
    "T1535": ("Defense Evasion", "Unused/Unsupported Cloud Regions"),
    "T1110": ("Credential Access", "Brute Force"),
    "T1552": ("Credential Access", "Unsecured Credentials"),
    "T1580": ("Discovery", "Cloud Infrastructure Discovery"),
    "T1619": ("Discovery", "Cloud Storage Object Discovery"),
    "T1526": ("Discovery", "Cloud Service Discovery"),
    "T1530": ("Collection", "Data from Cloud Storage"),
    "T1537": ("Exfiltration", "Transfer Data to Cloud Account"),
}


# Techniques inferred for threat advisories (threat_intel.TECHNIQUE_RULES). They are named here so the
# Threat Intelligence tab can label them; they are NOT added to TECHNIQUES, which lists only what the hunt raises.
ADVISORY_TECHNIQUES = {
    "T1068": ("Privilege Escalation", "Exploitation for Privilege Escalation"),
    "T1189": ("Initial Access", "Drive-by Compromise"),
    "T1190": ("Initial Access", "Exploit Public-Facing Application"),
    "T1195.002": ("Initial Access", "Compromise Software Supply Chain"),
    "T1203": ("Execution", "Exploitation for Client Execution"),
    "T1486": ("Impact", "Data Encrypted for Impact"),
    "T1496": ("Impact", "Resource Hijacking"),
    "T1499": ("Impact", "Endpoint Denial of Service"),
    "T1552.001": ("Credential Access", "Credentials In Files"),
    "T1552.005": ("Credential Access", "Cloud Instance Metadata API"),
    "T1542.003": ("Persistence", "Pre-OS Boot: Bootkit"),
    "T1557": ("Credential Access", "Adversary-in-the-Middle"),
    "T1574": ("Persistence", "Hijack Execution Flow"),
    "T1583.001": ("Resource Development", "Acquire Infrastructure: Domains"),
    "T1105": ("Command and Control", "Ingress Tool Transfer"),
    "T1566": ("Initial Access", "Phishing"),
}


def describe(technique: str):
    """Returns (tactic, name); unknown techniques are reported honestly as 'Other'."""
    return TECHNIQUES.get(technique) or ADVISORY_TECHNIQUES.get(technique) or ("Other", technique)

# Free threat-feed API keys

CISA KEV and NVD need no key. Two optional free services need a key. Both are free.

## AlienVault OTX (adds community threat reports with MITRE technique IDs)

1. Go to <https://otx.alienvault.com> and click **Sign Up**. Enter an email, username and password.
2. Open the confirmation email and click the link. Sign in.
3. Click your username (top right) > **Settings**.
4. Find **OTX Key** and copy it.
5. In GUARDIAN open **Connect**, scroll to "Free threat intelligence keys", paste it into **AlienVault OTX API key**, click **Use OTX key**.

## AbuseIPDB (checks whether an attacker's IP address has been reported)

1. Go to <https://www.abuseipdb.com> and click **Sign Up**; register and confirm the email.
2. Sign in, open your account menu > **API** (or **Account** > **API**).
3. Click **Create Key**, name it `guardian`, and copy the key.
4. In GUARDIAN paste it into **AbuseIPDB API key** and click **Use AbuseIPDB key**.

The free plan allows 1,000 checks per day. GUARDIAN only sends public IP addresses, never private ones.

## Keeping the keys between sessions (optional)

Keys typed into the interface are forgotten when you close GUARDIAN. To keep them, open the file with
`nano .streamlit/secrets.toml`, paste each key between the quotes under `[otx]` and `[abuseipdb]`, save with
Ctrl+O then Enter, and exit with Ctrl+X.

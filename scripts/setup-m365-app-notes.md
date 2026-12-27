# Microsoft 365 App-Only Certificate Setup Checklist

## Scripted setup (recommended)

Grants no Entra permissions. `Application Mail.ReadWrite` and `Application Mail.Send` are assigned in Exchange Online, scoped to the one mailbox, so the app cannot reach any other mailbox in the tenant.

1. On the computer that runs the server, add the account. It stays disabled until step 3:
   ```bash
   docker compose exec meyay-email-mcp meyay-email-mcp account add work --provider graph_app_cert --email you@example.com
   ```
   Then create the certificate, on the host and not in the container, in the deployment directory (without Docker, the script finds the server's folder itself), as the owner of `certs/` (no `sudo`). This needs Node.js and OpenSSL:
   ```bash
   node scripts/m365-account.mjs cert work > work.crt.pem
   ```
   The private key stays there. Copy only this public certificate to the admin workstation.
2. On a workstation with PowerShell, the Microsoft.Graph.Authentication and ExchangeOnlineManagement modules, and Azure CLI, signed in as an admin of that tenant:
   ```bash
   az login --tenant TENANT_ID --allow-no-subscriptions
   pwsh scripts/provision-m365-app.ps1 -Alias work -Mailbox you@example.com -TenantId TENANT_ID -CertPath work.crt.pem
   ```
   With the npm package, the script is in the folder that `npm root -g` prints, under `meyay-email-mcp/scripts/`.
3. Back on that computer, with the tenant ID and the `clientId` printed by step 2:
   ```bash
   docker compose exec meyay-email-mcp meyay-email-mcp m365-account enable work TENANT_ID CLIENT_ID
   docker compose exec meyay-email-mcp meyay-email-mcp account test work
   ```
   Without Docker: `meyay-email-mcp m365-account enable …`. A running server uses the account at once.

Notes:

- If step 2 stops with "you first need to run the command: Enable-OrganizationCustomization", an Exchange administrator must run that command once. It applies to the whole tenant and cannot be undone. Then re-run step 2.
- New Exchange permissions can take from minutes to a couple of hours to take effect. Until then Graph returns 403 `ErrorAccessDenied` even for the allowed mailbox.

Do not also follow the manual steps below for the same app: the Graph permissions they grant are tenant-wide and would bypass the Exchange scope.

## Manual setup (alternative)

Use this checklist for each Office 365 mailbox tenant (the examples use the alias `work`):

1. **Generate an RSA keypair and self-signed X.509 certificate** (example):
   ```bash
   mkdir -p certs && chmod 700 certs
   openssl req -x509 -newkey rsa:2048 -nodes \
     -keyout certs/work.key.pem \
     -out certs/work.crt.pem \
     -days 730 \
     -subj "/CN=meyay-email-mcp-work"
   chmod 600 certs/work.key.pem
   openssl x509 -in certs/work.crt.pem -noout -fingerprint -sha1
   ```
   Strip colons from the SHA-1 fingerprint to get the `--cert-thumbprint` for `account update` (see `docs/SETUP_GUIDE.md`, section 4).

2. **Upload `*.crt.pem` to the Entra ID App Registration** (`Certificates & secrets` → `Certificates`).
   - Do **not** upload or commit `*.key.pem`.

3. **Grant Microsoft Graph Application permissions + admin consent**:
   - `Mail.ReadWrite`
   - `Mail.Send`
   - Verify service principal `appRoleAssignments` exist (do not rely solely on the portal badge).

4. **Restrict access strictly to the target mailbox** (Exchange Online PowerShell):
   - Create a mail-enabled security group containing **only** the target mailbox (e.g., `you@example.com`).
   - Apply an Exchange Application Access Policy:
     ```powershell
     New-ApplicationAccessPolicy `
       -AppId "<app-client-id>" `
       -PolicyScopeGroupId "<single-mailbox-security-group>" `
       -AccessRight RestrictAccess `
       -Description "Restrict meyay-email-mcp to one mailbox only"
     Test-ApplicationAccessPolicy -AppId "<app-client-id>" -Identity "you@example.com"
     ```
   - Optional defense-in-depth: also configure Exchange Application RBAC (`Application Mail.ReadWrite`, `Application Mail.Send`) scoped to the mailbox custom attribute.

5. **Copy only the private key PEM files to the server's `./certs/`** with `chmod 600` and readable by the container user.
   - If exporting from a macOS `.pfx`, convert safely on the host:
     ```bash
     openssl pkcs12 -in source.pfx -nocerts -nodes -out certs/account.key.pem
     chmod 600 certs/account.key.pem
     ```
   - Remember to rotate certificates before expiry and monitor `/health`.

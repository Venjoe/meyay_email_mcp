# Microsoft 365 App-Only Certificate Setup Checklist

The Web console does the parts on the server too: add the account, and **登录** shows the certificate, saves the IDs, and switches to the certificate only if it opens the mailbox. The parts in the tenant need an administrator either way.

## Scripted setup (recommended)

Grants no Entra permissions. `Application Mail.ReadWrite` and `Application Mail.Send` are assigned in Exchange Online, scoped to the one mailbox, so the app cannot reach any other mailbox in the tenant.

1. On the computer that runs the server, add the account. It stays disabled until step 3:
   ```bash
   docker compose exec meyay-email-mcp meyay-email-mcp account add work --provider graph_app_cert --email you@example.com
   ```
   Then create the certificate:
   ```bash
   docker compose exec -T meyay-email-mcp meyay-email-mcp m365-account cert work > work.crt.pem
   ```
   The private key stays in the encrypted credential store of the server. This file is only the public certificate: copy it to the admin workstation. It is valid for 730 days; `docker compose exec -T -e CERT_DAYS=365 …` changes that.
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
   Without Docker, leave out `docker compose exec` and what belongs to it: `meyay-email-mcp m365-account enable …`. A running server uses the account at once.

Notes:

- If step 2 stops with "you first need to run the command: Enable-OrganizationCustomization", an Exchange administrator must run that command once. It applies to the whole tenant and cannot be undone. Then re-run step 2.
- New Exchange permissions can take from minutes to a couple of hours to take effect. Until then Graph returns 403 `ErrorAccessDenied` even for the allowed mailbox.

## Renewing the certificate

Do this before the certificate expires. The account goes on with the old one until `enable`:

1. `docker compose exec -T meyay-email-mcp meyay-email-mcp m365-account cert work --renew > work.crt.pem`
2. In Entra, upload the new certificate to the same app registration, under `Certificates & secrets` → `Certificates`. Do not run `provision-m365-app.ps1` for this: it replaces the old certificate, which the server still uses.
3. `docker compose exec meyay-email-mcp meyay-email-mcp m365-account enable work TENANT_ID CLIENT_ID`, then `account test work`. Afterwards, remove the old certificate from the app registration.

Do not also follow the manual steps below for the same app: the Graph permissions they grant are tenant-wide and would bypass the Exchange scope.

## Manual setup (alternative)

Use this checklist for each Office 365 mailbox tenant (the examples use the alias `work`):

1. **Add the account and create its certificate**, as in step 1 of the scripted setup.

2. **Upload `work.crt.pem` to the Entra ID App Registration** (`Certificates & secrets` → `Certificates`).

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

5. **Enable the account**, as in step 3 of the scripted setup. Remember to renew the certificate before it expires, and monitor `/health`.

## Using your own certificate

Instead of `m365-account cert`, send an unencrypted private key and its certificate, both as PEM text, to `import`. It prints the public certificate to register:

```bash
cat work.key.pem work.crt.pem | docker compose exec -T meyay-email-mcp meyay-email-mcp m365-account import work
```

From a `.pfx` file, without writing the key to disk:

```bash
openssl pkcs12 -in source.pfx -nodes | docker compose exec -T meyay-email-mcp meyay-email-mcp m365-account import work
```

If OpenSSL reports an unsupported algorithm (RC2-40), add `-legacy`. The key must be an RSA key.

Then register it and run `enable` as above, and delete the key file.

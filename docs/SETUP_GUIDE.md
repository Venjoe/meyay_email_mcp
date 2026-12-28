# Detailed Setup & Operations Guide

This guide walks through deploying `meyay-email-mcp` with Docker on a Linux server (x64 or ARM64). To run it with Node.js alone, also on Windows and macOS, see the [README](../README.md#without-docker-windows-macos-linux). This guide uses these example mailboxes; replace the aliases and addresses with your own and leave out the types you do not need:

| Alias | Email | Provider Mode |
| --- | --- | --- |
| `work` | `you@example.com` | `graph_app_cert` (Office 365 App-Only Certificate) |
| `hotmail` | `you@hotmail.com` | `graph_delegated_oauth` (Personal MSA Graph OAuth2) |
| `gmail` | `you@gmail.com` | `gmail_oauth` (Gmail API OAuth2) |
| `yahoo` | `you@yahoo.com` | `imap_password` (IMAP/SMTP app password) |

---

## 1. Prerequisites

- A 64-bit Linux host, for example Debian, Ubuntu or Raspberry Pi OS
- Docker Engine + Docker Compose plugin
- Optional but strongly recommended: **Tailscale** installed on the server and your agent/bot hosts
- OpenSSL (for certificate inspection/conversion)
- Node.js 22+ only if running helper scripts directly on the host (Docker uses `node:24-bookworm-slim` internally)

Verify:
```bash
docker --version
docker compose version
tailscale status
```

---

## 2. Clone Repository & Prepare Directories

```bash
mkdir -p ~/services && cd ~/services
git clone https://github.com/Venjoe/meyay_email_mcp.git
cd meyay_email_mcp

mkdir -p data
chmod 700 data

cp .env.example .env
chmod 600 .env

# The container runs as this user, so it can access the private files above
sed -i "s/^APP_UID=.*/APP_UID=$(id -u)/; s/^APP_GID=.*/APP_GID=$(id -g)/" .env
```

> Run these commands as your normal (non-root) user. If `data/` or `config/` were created by root (for example by an earlier `docker compose up`), fix ownership once with `sudo chown -R "$(id -u):$(id -g)" data config`.
>
> Do **not** copy `config/clients.example.json`: API keys are created in the Web console or CLI (section 6).

---

## 3. Generate the Master Encryption Key

`meyay-email-mcp` encrypts Hotmail's rotating OAuth2 refresh token using **AES-256-GCM** inside `./data/credentials.enc`.

```bash
node scripts/generate-master-key.mjs
# or, without Node.js on this computer:
docker run --rm node:24-bookworm-slim node -p "crypto.randomBytes(32).toString('base64')"
```

Paste the base64 output into `.env`:
```env
CREDENTIALS_MASTER_KEY=<your-32-byte-base64-key>
```

> Store a backup copy of `CREDENTIALS_MASTER_KEY` in your password manager. Losing it requires re-authorizing Hotmail and Gmail, entering IMAP app passwords again, and new certificates for Microsoft 365.

---

Then start the server, which the commands in the next sections need. Section 7 covers its network address:

```bash
docker compose up -d --build
```

### Mailboxes

Mailboxes are added, changed and removed while the server runs; no restart is needed. The Web console has a tab for this (**邮箱账户**), which also signs in to every type of mailbox, and the CLI does the same with `account sign-in`, or for Microsoft 365 certificates with `m365-account` (section 4). A sign-in is stored only after it opened the right mailbox. If a provider later refuses it, the console shows a warning and `/health` reports the account as not ready until somebody signs in again. When the IMAP or SMTP server of an account, its trusted certificate or its OAuth app changes, the stored sign-in is deleted and has to be made again. In the container the CLI is `docker compose exec meyay-email-mcp meyay-email-mcp`, without Docker `meyay-email-mcp`:

```bash
docker compose exec meyay-email-mcp meyay-email-mcp account list
docker compose exec meyay-email-mcp meyay-email-mcp account sign-in hotmail
docker compose exec meyay-email-mcp meyay-email-mcp account test work
docker compose exec meyay-email-mcp meyay-email-mcp account disable work
docker compose exec meyay-email-mcp meyay-email-mcp account remove work --yes
```

`help` lists the settings of each type. `account remove` also deletes the stored sign-in, the rules and unsent draft records of the account, and its entry in API keys, so a new account of the same name does not inherit access. Keys for all accounts (`*`) stay as they are, and so do the audit logs and the mailbox itself. Audit logs and the daily send count belong to the name, so choose a new name for a different mailbox: keys with `audit:read` would otherwise see the entries of the old one. A key without any account left can no longer open a mailbox.

**Updating from a version with `config/accounts.json`:** back up `data/` and `config/`. The first start imports the file into the database, once. Later changes to it have no effect (`accounts_file_ignored` in the log). When all accounts work you can delete it, provided that the folder also holds `.env` or `data/email-mcp.db`: without Docker, the server recognizes its folder by one of these files.

**Updating from a version with private keys in `certs/`:** back up `data/`, `certs/` and `.env`. Private keys of Microsoft 365 accounts are now kept in the encrypted credential store, so `.env` needs a `CREDENTIALS_MASTER_KEY` (section 3). Without Docker, stop all running servers first, also those that MCP clients start; the next start moves the keys. The container no longer sees `certs/`, so move them once, while the old version is stopped because it cannot read the changed accounts:

```bash
docker compose build
docker compose down
docker compose run --rm -v "$PWD/certs:/app/certs:ro" meyay-email-mcp meyay-email-mcp account list
docker compose up -d
```

The third command reports `private_key_moved` for each account, or `private_key_not_moved` with the reason; without Docker, the server log shows the same. `account test` alone does not prove the move, because a key that was not moved still works from its file. Delete a key file only after `private_key_moved` was reported for its account and `account test` works.

---

## 4. Configure Microsoft 365 Mailboxes (e.g. `work`)

Follow [`scripts/setup-m365-app-notes.md`](../scripts/setup-m365-app-notes.md) for each tenant.

Summary for each tenant, after `docker compose exec meyay-email-mcp meyay-email-mcp account add work --provider graph_app_cert --email you@example.com`:
1. Ensure an Entra ID App Registration exists with Graph **Application permissions**:
   - `Mail.ReadWrite`
   - `Mail.Send`
   - Admin consent granted **and** `appRoleAssignments` verified on the service principal.
2. Restrict mailbox access with Exchange Online **Application Access Policy** (`RestrictAccess`) so the app can ONLY access that single mailbox.
3. Create the certificate, upload its public part to the app registration, then save the IDs and enable the account. In the console, **登录** next to the account does this, and switches to the certificate only if it opens the mailbox. With the CLI:
   ```bash
   docker compose exec -T meyay-email-mcp meyay-email-mcp m365-account cert work > work.crt.pem
   docker compose exec meyay-email-mcp meyay-email-mcp m365-account enable work TENANT_ID CLIENT_ID
   ```
   The private key stays in the encrypted credential store (`data/credentials.enc`) and is never shown.

---

## 5. Configure Hotmail/Outlook.com (e.g. `you@hotmail.com`) with Graph Delegated OAuth2

Personal Microsoft accounts (MSA) do not support App-Only authentication, so Hotmail uses **Delegated OAuth2** against tenant `consumers` with `offline_access`.

### 5.1 Create a Personal-Account Entra App Registration
1. Open the Microsoft Entra / Azure Portal → **App registrations** → **New registration**.
2. Name: `meyay-email-mcp-hotmail`.
3. Supported account types: **Personal Microsoft accounts only** (or Accounts in any organizational directory and personal Microsoft accounts).
4. Under **Authentication**:
   - Enable **Allow public client flows** = **Yes** (required for Device Code flow).
5. Under **API permissions**:
   - Add Microsoft Graph **Delegated** permissions:
     - `Mail.ReadWrite`
     - `Mail.Send`
     - `User.Read`
     - `offline_access`
6. Add the account with the **Application (client) ID**:
   ```bash
   docker compose exec meyay-email-mcp meyay-email-mcp account add hotmail --provider graph_delegated_oauth --email you@hotmail.com --client-id CLIENT_ID
   ```

### 5.2 Sign In

In the console, choose **登录** next to the account. It shows a code and a link to Microsoft's page, which you can open on any device. Or use the CLI:

```bash
docker compose exec meyay-email-mcp meyay-email-mcp account sign-in hotmail
```

Enter the code, sign in as `you@hotmail.com`, and approve the permissions. If you sign in with a different account, nothing is saved. The refresh token is stored encrypted in `data/credentials.enc`.

### 5.3 Gmail (optional)

Follow [`scripts/setup-gmail-notes.md`](../scripts/setup-gmail-notes.md) to create the Google client, add the account and sign in.

### 5.4 Yahoo and other IMAP mailboxes (optional)

Follow [`scripts/setup-imap-notes.md`](../scripts/setup-imap-notes.md) to create an app password, add the account and store the password encrypted. It also covers OAuth, your own mail server and Proton Bridge.

---

## 6. Manage Per-Agent API Keys & Permissions (Web UI + CLI)

**Never share one token across all agents/bots.** The recommended way to create, edit, rotate, enable/disable, and delete API keys is the built-in SQLite-backed **Admin System** (changes take effect immediately without restarting):

- **Web Console**: open `http://<BIND_IP>:<PORT>/admin` (there is no default password; create one first with `docker compose exec meyay-email-mcp node dist/cli/admin.js password set`).
- **Local CLI (no password required)**:
  ```bash
  # On host:
  npm run admin -- key add triage-bot --preset triage-bot --accounts work,hotmail
  # Or inside Docker:
  docker compose exec meyay-email-mcp node dist/cli/admin.js key add triage-bot --preset triage-bot --accounts work,hotmail
  ```

See **[`docs/ADMIN_GUIDE.md`](ADMIN_GUIDE.md)** for full Web UI & CLI instructions (including password resets, expiry, IP allowlists, rate limits, and Bind IP/Port changes).

*(Legacy option: you can still seed initial keys once from `config/clients.json` using `node scripts/generate-token.mjs <clientId>` before the first API key is created. This import happens once; later edits to `clients.json` have no effect.)*

### Recommended Least-Privilege Roles

| Client ID | Accounts | Scopes | Can Send? | Can Trash? |
| --- | --- | --- | --- | --- |
| `triage-bot` | the ones it needs | `mail:read`, `mail:analyze`, `mail:move`, `mail:update`, `policy:read`, `audit:read` | No | No |
| `assistant-agent` | the ones it needs | `mail:read`, `mail:analyze`, `mail:move`, `mail:trash`, `mail:update`, `draft:write`, `policy:read`, `audit:read`, `audit:undo` | No (draft only) | Soft delete |
| `approved-sender` | the ones it needs | `mail:read`, `draft:write`, `draft:send`, `audit:read` | Yes (`send_draft` + SHA-256 only) | No |
| `policy-admin` | `*` | `mail:read`, `mail:analyze`, `mail:move`, `mail:trash`, `mail:move:override_whitelist`, `mail:update`, `policy:read`, `policy:write`, `audit:read`, `audit:undo` | No | Soft delete |
| `security-auditor` | `*` | `mail:read`, `mail:analyze`, `policy:read`, `audit:read` | No | No |

---

## 7. Bind Safely & Start Docker Compose

Edit `.env`:
```env
# Recommended: bind ONLY to localhost or the server's Tailscale IP (e.g. 100.x.y.z)
BIND_IP=100.x.y.z
PORT=3840
```

Start the server:
```bash
docker compose up -d --build
docker compose logs -f meyay-email-mcp
```

Verify health:
```bash
curl -s http://100.x.y.z:3840/health | jq .   # the BIND_IP and PORT from .env
```

All enabled accounts should report `"ok": true`.

> **Security:** Never expose port `3840` directly to the public internet via router port forwarding. Keep it inside **Tailscale** or behind a private TLS reverse proxy (e.g. Caddy on your LAN/tailnet).

The Web console and `/health` answer to IP addresses, `localhost` and names without a dot. To open them under another name, for example that of a reverse proxy or a full Tailscale name, set `ALLOWED_HOSTS=mail.example.com` in `.env` and run `docker compose up -d` (`restart` would keep the old settings), or restart the server if you run it without Docker; otherwise you get `UNKNOWN_HOST`.

### If you need a public address

For Claude on the web, desktop or phone, follow **[Connect Claude (claude.ai)](CLAUDE_CONNECTOR.md)**: you sign in instead of copying keys. The steps below are for other clients that can send the headers of a Cloudflare service token.

Some clients, such as web-based agents, cannot join your private network. Do not forward the port for them. Use a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/), which needs no open port, together with Cloudflare Access, which turns strangers away before they reach the server:

1. Leave `BIND_IP=127.0.0.1` and run `cloudflared` on the same computer.
2. Publish only `/mcp`. The Web console and `/health`, which lists your account names, stay private:
   ```yaml
   ingress:
     - hostname: mail-mcp.example.com
       path: ^/mcp$
       service: http://127.0.0.1:3840
     - service: http_status:404
   ```
3. Create an Access application for the host name **before** the tunnel runs, with a policy of the type *Service Auth* and a service token for each client. The client then sends the headers `CF-Access-Client-Id` and `CF-Access-Client-Secret` in addition to its API key.
4. Give these API keys an expiry date, few accounts and few scopes. Leave out `draft:send` if you can.

Behind a tunnel or reverse proxy the server sees the address of the proxy, not of the client. The IP allowlist of an API key therefore cannot tell clients apart there. Cloudflare decrypts the traffic, so it could read the mail that passes through.

---

## 8. Connect AI Agents & Bots

Over the network, clients use the `/mcp` endpoint of a running server. A client on the same computer can also start the server itself; see [stdio](#clients-that-start-the-server-themselves-stdio).

### Endpoint
```text
POST http://<server-tailscale-ip>:3840/mcp
Authorization: Bearer <client-specific-token>
Content-Type: application/json
Accept: application/json, text/event-stream
```

### Example OpenCode / MCP Client Config

```json
{
  "mcp": {
    "email": {
      "type": "remote",
      "url": "http://100.x.y.z:3840/mcp",
      "headers": {
        "Authorization": "Bearer {env:EMAIL_MCP_ASSISTANT_TOKEN}"
      }
    }
  }
}
```

### Smoke-test `tools/list` via `curl`

```bash
curl -s -X POST "http://127.0.0.1:3840/mcp" \
  -H "Authorization: Bearer $EMAIL_MCP_TRIAGE_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

You should only see the tools allowed for `triage-bot` (no `create_draft`, no `send_draft`, no `delete_message`).

### Clients that start the server themselves (stdio)

This needs an installation without Docker (npm package or source folder). `key snippet <clientId> --stdio` prints the entry for clients that use the `mcpServers` format, such as Claude Desktop. It looks like this, with the paths of your computer:

```json
{
  "mcpServers": {
    "email": {
      "command": "/usr/local/bin/node",
      "args": ["/usr/local/lib/node_modules/meyay-email-mcp/scripts/meyay-email-mcp.mjs", "stdio", "desktop"],
      "env": { "EMAIL_MCP_HOME": "/home/me/.local/share/meyay-email-mcp" }
    }
  }
}
```

Print it again after moving the installation or changing the Node.js version, because the paths are complete. In the source folder the command is `npm run -s admin -- key snippet desktop --stdio`. For Claude Code, pass the same parts: `claude mcp add email --env "EMAIL_MCP_HOME=<folder>" -- "<command>" "<path to meyay-email-mcp.mjs>" stdio desktop`.

- `desktop` is the name of an API key, not its token. The key sets accounts, scopes, expiry and rate limit as it does for `/mcp`. A disabled, expired or narrowed key takes effect with the next call; new scopes need a restart of the client. The rate limit counts for each running client separately. With an IP allowlist, the key must allow `127.0.0.1`.
- The key limits which tools the client offers. It is no barrier against programs that run as your user, including agents that can execute commands: these can read the settings folder and use the admin CLI. To keep mail away from such an agent, run the server on another computer or as another user and connect over `/mcp`.
- The working directory is ignored: without `EMAIL_MCP_HOME`, the server uses your user's folder for application data.
- Several clients and a server started with `start` can use the same folder at the same time. Daily limits and the protection against sending twice count for all of them together.
- Attachments over 7 MiB are refused, because many clients drop the connection at larger messages.
- Log messages go to stderr, which Claude Desktop writes to its MCP log files.

---

## 9. Daily Operations: Common Workflows

### A. List messages with filters
- Unread messages in `hotmail` Inbox:
  `list_messages(account="hotmail", folder="inbox", unreadOnly=true, limit=20)`
- Messages from a sender since a date:
  `list_messages(account="work", folder="inbox", from="invoice", since="2026-12-01T00:00:00Z")`
- Full-text search (`query` cannot be combined with OData filters in Graph):
  `list_messages(account="work", folder="inbox", query="kubernetes")`

### B. Move Inbox ↔ Junk & soft-delete to Trash
- Move spam to Junk:
  `move_message(account="hotmail", messageId="...", destinationFolder="junk")`
  - Graph assigns a **new `newMessageId`** when moving; store/use `newMessageId` for any subsequent action!
- Rescue false positive from Junk back to Inbox:
  `move_message(account="hotmail", messageId="...", destinationFolder="inbox")`
- Soft-delete to Trash (never permanently deletes):
  `delete_message(account="work", messageId="...")`
- Undo an accidental move/trash:
  `undo_move(auditId=42)`

### C. Allowlist & Blocklist management (`policy-admin` token)
- Protect a verified partner domain globally:
  `add_whitelist_rule(accountScope="global", matchField="domain", pattern="partner.com", reason="Key partner")`
- Block a spam subdomain for Hotmail only:
  `add_blacklist_rule(accountScope="hotmail", matchField="subdomain", pattern="bulkspam.example", reason="Repeated spam")`

### D. Strict Draft-then-Send workflow
1. Assistant creates draft (`draft:write` token):
   `create_draft(account="work", to=["recipient@example.com"], subject="...", body="...")`
   Server automatically adds `cc: you@example.com` (`autoCcSelf: true`) and returns `draftId` + `contentSha256`.
2. Show the **complete draft** (From, To, Cc, Bcc, Subject, Body, Attachments, `draftId`, `contentSha256`) to the human user.
3. Only after **explicit user approval**, the sender agent (`draft:send` token) calls:
   `send_draft(account="work", draftId="...", expectedSha256="...")`
4. If the draft was edited in Outlook or by another agent after review, the SHA-256 check fails (`DRAFT_HASH_MISMATCH`) and blocks sending.

---

## 10. Backups, Secret Rotation & Troubleshooting

### What to back up
- `./data/email-mcp.db` (SQLite accounts, API keys, allowlist/blocklist + audit logs) — use `sqlite3 data/email-mcp.db ".backup /backup/email-mcp.db"`
- `./data/credentials.enc` (encrypted Hotmail refresh token, Gmail refresh token and OAuth client, IMAP app passwords and OAuth tokens, private keys of Microsoft 365 accounts)
- `.env` (contains `CREDENTIALS_MASTER_KEY`)

### Rotating a compromised client token
Rotate it live; the old token stops working immediately and no restart is needed:
```bash
docker compose exec meyay-email-mcp node dist/cli/admin.js key rotate <clientId>
```
Or click **Rotate (轮换)** in the Web console. Editing `config/clients.json` does **not** revoke or replace existing keys.

### Common errors
- **`401 UNAUTHORIZED`**: Missing `Authorization: Bearer ...` header or unknown/rotated token. Check with `key list`.
- **`403 FORBIDDEN_SCOPE` / `FORBIDDEN_ACCOUNT`**: Client lacks permission for the requested tool or account alias.
- **`403 ALLOWLIST_PROTECTED`**: A bot tried moving a verified allowlisted sender to `junk`/`trash`. Only override if intentional and authorized.
- **`409 DRAFT_HASH_MISMATCH`**: Draft changed after review. Call `get_draft`, show the updated draft to the user, and obtain fresh confirmation.
- **`OAUTH_REFRESH_FAILED` (Hotmail)**: Refresh token was revoked/expired. Sign in again, in the console with **重新登录** or with `account sign-in`.
- **`OAUTH_REFRESH_FAILED` (Gmail)**: See the troubleshooting section of `scripts/setup-gmail-notes.md`.
- **`MAIL_AUTH_FAILED`, `SEND_RESULT_UNKNOWN` and other IMAP/SMTP errors**: See the troubleshooting section of `scripts/setup-imap-notes.md`.
- **`GRAPH_API_ERROR (403)` on Office 365**: Confirm Entra `appRoleAssignments` AND Exchange Application Access Policy both allow that mailbox.
- **`Missing private key at /app/certs/...` in `/health`**: The key of an earlier version was not moved yet; see the end of section 3.
- **`EACCES` or `permission denied` in Docker**: Make sure `APP_UID`/`APP_GID` in `.env` match the owner of `config/` and `data/`.

# meyay-email-mcp

[中文说明](README.zh-CN.md)

A self-hosted **TypeScript Model Context Protocol (MCP) server** you run on your own machine or server (x64 or ARM64). It provides **secure, unified access** to your Microsoft 365, Hotmail/Outlook.com, Gmail and IMAP (e.g. Yahoo) mailboxes for AI agents and bots.

Status: early versions (0.x); settings may still change between them. The Web console is in Chinese, the CLI and most guides are in English.

> **Keep it private.** By default the server listens on `127.0.0.1` only. It speaks plain HTTP and can read and send your mail, so never open its port to the internet. From other computers, use a private network such as Tailscale. If you need a public address, put a Cloudflare Tunnel with access control in front of it: [how to](docs/SETUP_GUIDE.md#if-you-need-a-public-address).

---

## Key Features

- **Microsoft mailboxes** through the Microsoft Graph API:
  - Microsoft 365 work mailboxes (`graph_app_cert`): app-only certificate (MSAL Node)
  - Personal Hotmail/Outlook.com accounts (`graph_delegated_oauth`): delegated OAuth2 (AES-256-GCM encrypted rotating refresh token + mutex)
- **Optional Gmail mailboxes** through the Gmail API (`gmail_oauth`), with the same tools and safety rules. See [`scripts/setup-gmail-notes.md`](scripts/setup-gmail-notes.md).
- **Optional IMAP/SMTP mailboxes** such as Yahoo (`imap_password`), with an app password or OAuth (`imap_oauth`), kept in the encrypted store. Proton Bridge and your own server work by trusting their certificate. See [`scripts/setup-imap-notes.md`](scripts/setup-imap-notes.md).
- **Two ways to connect**: **Streamable HTTP `/mcp`** (stateless, safe for concurrent multi-agent use over LAN/Tailscale), or **stdio**, where a client on the same computer such as Claude Desktop starts the server itself.
- **Per-client Bearer Token RBAC + Web/CLI Admin Console**:
  - Live SQLite-backed API key management (**instant hot-reload**, no restart needed).
  - Tokens stored only as **SHA-256 hashes**, plus optional **expiration**, **enable/disable toggle**, **one-click rotate**, **IP allowlist** (`100.64.*`), **per-key rate limits**, and **usage stats**.
  - **Web Console (`/admin`)**: username/password login (**no default password**; created through the local CLI), CSRF protection, brute-force lockout, adding and signing in to mailboxes, role presets, audit log viewer, and **Bind IP / Port** configuration.
  - **Local CLI (`npm run admin -- ...`)**: passwordless management for SSH, automation, and emergency password resets.
- **Strict draft-then-send separation**:
  - **No direct send tool (`send_message`) exists anywhere in the server.**
  - Creating drafts (`draft:write`) and sending approved drafts (`draft:send`) are separated by both tool and token scope.
  - `send_draft` requires `expectedSha256` matching the exact reviewed draft content and attachment list (prevents tampering between approval and send).
  - Supports **auto-CC sender** (`autoCcSelf: true`) and **per-account daily send limits**.
- **Soft delete only**:
  - `delete_message` moves messages to **Deleted Items (`trash`)**. Permanent hard deletion is intentionally excluded.
- **Full folder movement & reversible audit log**:
  - Move messages across `inbox`, `junk`, `trash`, `drafts`, `sent`, `archive`, or custom folder IDs (`inbox -> junk`, `junk -> inbox`, etc.).
  - Every write operation is logged in **SQLite (`node:sqlite`)** with no message body logging, plus **`undo_move(auditId)`** to revert mis-filed moves.
- **Allowlist & Blocklist (SQLite)**:
  - Global or per-account rules matching `email`, `domain`, or `subdomain`; blocklist rules can also match `reply_to_domain` and `subject_keyword`.
  - Global rules can only be managed by tokens with access to all accounts (`*`).
  - **Server-enforced allowlist protection**: moving a verified allowlisted sender to `junk`/`trash` is blocked unless the client holds `mail:move:override_whitelist`.
  - **Anti-spoofing exception**: if a sender matches the allowlist **but SPF/DKIM/DMARC fails**, protection is revoked and the message is escalated as `spoofing_critical`.
- **Deterministic Spam, Phishing & Spoofing Analyzer (`analyze_message_security`)**:
  - Zero LLM cost, zero prompt-injection exposure, never fetches external URLs or executes attachments.
  - Evaluates SPF/DKIM/DMARC (the receiving server's `Authentication-Results`; IMAP accounts need `trustedAuthservId` for it to count as proof), Microsoft headers (`SCL`, `PCL`, `BCL`, `CAT`), `From` vs `Reply-To`/`Return-Path` mismatches, brand display-name impersonation, Punycode (`xn--`), HTML anchor-text vs `href` mismatches, bare IP links, URL shorteners, embedded password forms, and risky/double-extension attachments.

---

## What has been tried with real mail servers

Everything is covered by automated tests against stand-in servers. Beyond that:

| Mailbox | State |
| --- | --- |
| Gmail (`gmail_oauth`), personal Outlook.com (`graph_delegated_oauth`) | Read, move, draft and send tried with real accounts |
| Yahoo (`imap_password`) | Read, move, draft and send tried with a real account, before the first release |
| Microsoft 365 work mailboxes (`graph_app_cert`) | Reading tried with real accounts, before the first release |
| Stalwart 1.3 (`imap_password`, `imap_oauth`) | Read, move, draft and send tried on an own server |
| Forward Email, 163, QQ, iCloud, Fastmail, AOL, Proton Bridge | Settings are prepared, not tried yet |

Reports about other servers are welcome as issues. Leave out addresses, passwords and mail content.

---

## Quick Start

```bash
git clone https://github.com/Venjoe/meyay_email_mcp.git
cd meyay_email_mcp

# 1. Install and test locally
npm install
npm test

# 2. Prepare configuration & secrets (never committed to git)
cp .env.example .env
mkdir -p data
chmod 700 data
chmod 600 .env
# The container must run as the owner of this folder
sed -i "s/^APP_UID=.*/APP_UID=$(id -u)/; s/^APP_GID=.*/APP_GID=$(id -g)/" .env

# 3. Generate AES-256-GCM master key for encrypted OAuth tokens
docker run --rm node:24-bookworm-slim node -p "crypto.randomBytes(32).toString('base64')"
# Paste it into CREDENTIALS_MASTER_KEY in .env

# 4. Build and run with Docker Compose
docker compose up -d --build
curl http://127.0.0.1:3840/health

# 5. Create the Web Admin password, then open http://127.0.0.1:3840/admin
docker compose exec meyay-email-mcp node dist/cli/admin.js password set

# 6. Add your mailboxes there and sign in to them, under 邮箱账户. The CLI does the same:
docker compose exec meyay-email-mcp meyay-email-mcp account add hotmail --provider graph_delegated_oauth --email you@hotmail.com --client-id "..."
docker compose exec meyay-email-mcp meyay-email-mcp account sign-in hotmail

# 7. Create API keys in the console, or with the CLI, which needs no password:
docker compose exec meyay-email-mcp node dist/cli/admin.js key add triage-bot --preset triage-bot --accounts work,hotmail
docker compose exec meyay-email-mcp node dist/cli/admin.js key list
```

### Without Docker (Windows, macOS, Linux)

Needs Node.js 22.13 or newer, and Git.

> **Not on npm yet.** Until this note is gone, do not install `meyay-email-mcp` from the npm registry: a package of that name there is not from this project. Build it from the source as shown here.

```bash
git clone https://github.com/Venjoe/meyay_email_mcp.git
cd meyay_email_mcp
npm ci
npm pack
npm install -g ./meyay-email-mcp-0.1.0.tgz
meyay-email-mcp init
```

These commands work in PowerShell too; if it says that running scripts is disabled, type `npm.cmd` and `meyay-email-mcp.cmd` instead.

`init` creates the server's folder with a new master key in `.env`, and prints where it is:

| System | Folder |
| --- | --- |
| Windows | `%LOCALAPPDATA%\meyay-email-mcp` |
| macOS | `~/Library/Application Support/meyay-email-mcp` |
| Linux | `~/.local/share/meyay-email-mcp` (or under `$XDG_DATA_HOME`) |

Then create the Web Admin password and start the server. Add your mailboxes at <http://127.0.0.1:3840/admin> under **邮箱账户**, or with the CLI as here; `meyay-email-mcp help` lists the settings of each type:

```bash
meyay-email-mcp account add yahoo --provider imap_password --email you@yahoo.com --imap-host imap.mail.yahoo.com --smtp-host smtp.mail.yahoo.com
meyay-email-mcp account sign-in yahoo
meyay-email-mcp account test yahoo
meyay-email-mcp password set
meyay-email-mcp start
```

`meyay-email-mcp help` lists all commands. Where the guides use `docker compose exec`, leave it out with what belongs to it. To restart the server, stop `meyay-email-mcp start` and run it again.

#### Let a client on this computer start the server (stdio)

Claude Desktop, Claude Code and similar programs can run the server themselves, so `meyay-email-mcp start` and a Web Admin password are not needed. Create a key that says what the client may do, and print the configuration for it:

```bash
meyay-email-mcp key add desktop --preset assistant-agent --accounts yahoo
meyay-email-mcp key snippet desktop --stdio
```

Add the printed `email` entry under `mcpServers` in the client's configuration, for Claude Desktop in `claude_desktop_config.json` (**Settings → Developer → Edit Config**), and restart the client. More in [`docs/SETUP_GUIDE.md`](docs/SETUP_GUIDE.md#8-connect-ai-agents--bots).

To run from the source folder instead, use `npm ci` and `npm run build` once, then `npm run admin -- <command>` for the CLI, `npm start` for the server, and `node scripts/m365-account.mjs` for certificates.

The server and the CLI find this folder from anywhere. In the source folder, they use that folder instead if it already holds a deployment (`data/email-mcp.db`, `config/accounts.json` of an earlier version, or a `.env` of this server). To choose a folder yourself, set `EMAIL_MCP_HOME` in the environment; a deployment in any other current folder is ignored. Relative paths in the settings start at the folder in use, and variables that are already set win over `.env`.

The folder holds the keys to your mailboxes. The server warns at startup (`files_readable_by_others`) if other users of the computer can read it, which on Windows is common outside your user folder, for example on a second drive. Rights given to single accounts through access lists are not detected.

Mailboxes are added, changed and removed with the `account` commands while the server runs. A `config/accounts.json` of an earlier version is imported at the first start and not read again.

For full step-by-step instructions (including Entra ID app certificates, Exchange Application Access Policy, Tailscale networking, backups, and troubleshooting), see **[`docs/SETUP_GUIDE.md`](docs/SETUP_GUIDE.md)**. For the Web UI & CLI API Key Manager, see **[`docs/ADMIN_GUIDE.md`](docs/ADMIN_GUIDE.md)**.

---

## MCP Tools & Required Scopes

| Tool | Required Scope | Purpose |
| --- | --- | --- |
| `list_accounts` | *(any valid token)* | List visible mailboxes, health status, and granted scopes |
| `list_folders` | `mail:read` | List mailbox folders with well-known aliases (`inbox`, `junk`, `trash`, `drafts`, `sent`, `archive`) |
| `list_messages` | `mail:read` | Filter messages (folder, from, to, subject, query, unreadOnly, hasAttachments, since, before, limit, cursor) |
| `get_message` | `mail:read` | Read one message with bounded size and untrusted-content notice |
| `get_attachment` | `mail:read` | Download one attachment as base64 (size-capped) |
| `get_draft` | `mail:read` | Fetch current draft and its canonical `contentSha256` |
| `analyze_message_security` | `mail:analyze` | Deterministic spam, phishing, spoofing, header & policy analysis |
| `batch_analyze_security` | `mail:analyze` | Batch security analysis (capped by `MAX_BATCH_SIZE`) |
| `move_message` | `mail:move` | Move between folders (`inbox -> junk`, `junk -> inbox`, etc.); enforces allowlist protection. Trash destinations also need `mail:trash` |
| `batch_move_messages` | `mail:move` | Batch move with per-message allowlist protection and audit logging |
| `delete_message` | `mail:trash` | **Soft delete only** — moves message to Deleted Items (`trash`) |
| `update_message` | `mail:update` | Update `isRead`, `flagStatus`, and `categories` |
| `create_draft` | `draft:write` | Create draft (auto-CC self when enabled); returns `draftId` + `contentSha256` |
| `create_reply_draft` | `draft:write` | Create reply / reply-all draft |
| `create_forward_draft` | `draft:write` | Create forward draft |
| `update_draft` | `draft:write` | Edit an existing draft and get updated `contentSha256` (and, on IMAP, a new `draftId`) |
| `delete_draft` | `draft:write` | Delete an unsent draft (refuses non-drafts) |
| `send_draft` | `draft:send` | Send an approved draft **only** if `expectedSha256` matches and limits pass |
| `list_policy_rules` | `policy:read` | List SQLite allowlist/blocklist rules |
| `add_whitelist_rule` | `policy:write` | Add allowlist protection rule |
| `add_blacklist_rule` | `policy:write` | Add blocklist rule |
| `remove_policy_rule` | `policy:write` | Delete a policy rule by ID |
| `list_audit_logs` | `audit:read` | Inspect recent write actions and blocked operations |
| `undo_move` | `audit:undo` | Reverse a recorded move/trash using its `auditId` |

---

## Documentation, Skill & Agent Prompts

- **[`docs/SETUP_GUIDE.md`](docs/SETUP_GUIDE.md)** — Detailed deployment, authentication, security hardening, and operations guide.
- **[`docs/ADMIN_GUIDE.md`](docs/ADMIN_GUIDE.md)** — Detailed Web UI (`/admin`) & passwordless CLI guide for API keys, permissions, password changes, Bind IP/Port, and audit logs.
- **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** — Architecture decisions, Graph unification, encryption, SHA-256 draft verification, and threat model.
- **[`skills/meyay-email-mcp/SKILL.md`](skills/meyay-email-mcp/SKILL.md)** — Drop-in Agent Skill (`SKILL.md`) for OpenCode, Claude Code, Codex, and other skill-compatible agents.
- **[`prompts/agent-system-prompts.md`](prompts/agent-system-prompts.md)** — Ready-to-copy system prompts for specialized bots (Triage Bot, Daily Assistant, Approved Draft Sender, Security Auditor, Policy Admin).
- **[`scripts/setup-gmail-notes.md`](scripts/setup-gmail-notes.md)** — Gmail: Google Cloud client, sign-in, and differences from Outlook.
- **[`scripts/setup-imap-notes.md`](scripts/setup-imap-notes.md)** — Yahoo and other IMAP mailboxes: app password, account entry, and differences from Outlook.
- **[`scripts/setup-m365-app-notes.md`](scripts/setup-m365-app-notes.md)** — Office 365 Entra certificate & Exchange Application Access Policy checklist.

---

## Development

```bash
npm run typecheck   # TypeScript strict check
npm run build       # Compile src/ -> dist/
npm test            # Compile + run node:test suite
npm run check       # Both; run it before every merge
```

How to publish a version: [`RELEASING.md`](RELEASING.md).

The GitHub workflow runs the same checks on Linux, macOS and Windows. It is started by hand (**Actions → CI → Run workflow**), before a release or after platform-specific changes.

## Security Notice

Never commit `.env`, `config/accounts.json`, `config/clients.json`, `certs/`, `data/`, `.pfx`, `.pem`, `.key`, or raw Bearer tokens. All real secrets are excluded in `.gitignore` and `.dockerignore`.

Keep the server on `127.0.0.1` or a private network; see [If you need a public address](docs/SETUP_GUIDE.md#if-you-need-a-public-address). To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## License

[MIT](LICENSE)

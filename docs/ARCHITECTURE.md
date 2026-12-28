# Architecture Overview

## 1. System Topology

```text
AI Agents / Bots (Tailscale / Private LAN)
  ├── triage-bot       (Bearer token: read + analyze + move + update)
  ├── assistant-agent  (Bearer token: read + analyze + move + trash + draft:write)
  ├── approved-sender  (Bearer token: read + draft:write + draft:send)
  ├── policy-admin     (Bearer token: policy:read/write + override_whitelist)
  └── security-auditor (Bearer token: read-only + analyze + audit:read)
            │
            ▼ HTTPS / Tailscale (Streamable HTTP POST /mcp), or stdio
┌──────────────────────────────────────────────────────────┐
│  meyay-email-mcp (Node.js 24, TypeScript, Docker)        │
│                                                          │
│  1. Express HTTP Layer (/health, /mcp stateless)         │
│  2. RbacAuthenticator (SHA-256 token compare, scopes)    │
│  3. Scoped McpServer (registers ONLY permitted tools)    │
│  4. MailService (policy guard, audit log, draft hash)    │
│  5. Security Analyzer (deterministic header/HTML/att)    │
│  6. SQLite (node:sqlite): policy_rules, audit_logs,      │
│     draft_records                                        │
│  7. EncryptedCredentialStore (AES-256-GCM + mutex)       │
│  8. MailProvider: GraphMailProvider / GmailProvider /    │
│     ImapProvider                                         │
└──────────────────────────────────────────────────────────┘
            │
            ▼ Microsoft Graph API v1.0 / Gmail API v1 / IMAP + SMTP
  ├── Office 365 (App-Only Certificate, /users/{email})
  │     └── one app registration per tenant
  ├── Hotmail MSA (Delegated OAuth2, /me)
  ├── Gmail (OAuth2 desktop client, /users/me)
  └── IMAP + SMTP over TLS (app password or OAuth token, e.g. Yahoo)
```

---

## 2. Key Design Decisions

### Mail Providers (`MailProvider`)
All Microsoft mailboxes share a single `GraphMailProvider` implementation behind the `MailProvider` interface:
- Normalized well-known folder aliases (`inbox`, `junk`, `trash`, `drafts`, `sent`, `archive`) map cleanly to Graph folder IDs (`inbox`, `junkemail`, `deleteditems`, `drafts`, `sentitems`, `archive`).
- App-Only tenants target `/users/{email}/...`; Hotmail personal MSA targets `/me/...`.
- Graph `$search` and `$filter`/`$orderby` are kept mutually exclusive to satisfy Graph API rules.
- `GmailProvider` implements the same interface over the Gmail API, so tools, scopes, policies and audit logs work unchanged. Labels stand in for folders; the audit log's `fromFolder` records the exact labels before a move so that undo is exact.
- Gmail drafts are built as MIME by `src/providers/mime.ts`, which validates every address and strips line breaks from header values. A draft's hash includes Gmail's message ID, which changes with every edit.
- The Graph and Gmail providers share `MailApiClient`: at most 4 concurrent requests per mailbox, retries for reads only, and failure logs without mail content.
- `ImapProvider` covers Yahoo and other servers. Without `MOVE` it copies, then removes the original by its UID. Without `UIDPLUS` it never runs `EXPUNGE`, which would also remove what other mail programs have marked: the original stays, marked as deleted. New IDs are then found by `Message-ID`. Messages marked as deleted count as gone.
- `src/providers/mail-tls.ts` decides between TLS and STARTTLS, which is always required, and adds the certificate of the account to the trusted ones. A stored sign-in is bound to hosts, ports, that certificate and the OAuth app (`signInServers`). `ImapSession` keeps one connection per mailbox, runs operations one at a time, closes it after a minute without use, and repeats only reads after a lost connection.
- IMAP message IDs hold folder, UIDVALIDITY and UID, so an outdated ID is reported as not found instead of reaching another message. Stored messages never change in IMAP, so the draft ID itself is part of the draft hash.
- SMTP sending rebuilds the message from the reviewed snapshot. Gmail drafts with alternative versions of the body, which the snapshot does not show, are rebuilt the same way.
- A send without a clear answer (a connection lost after the hand-over, or an HTTP 5xx) gives `SEND_RESULT_UNKNOWN` with every provider: it is audited as an error, counts towards the daily limit, is never repeated, and the same content is refused (`SEND_BLOCKED`) for 7 days unless the draft's content changes. The block is stored in SQLite before the sending starts, so it also holds if the process is ended meanwhile, and for other servers that use the database. `MailService` recognizes it by a fingerprint without IDs and revisions, so moving the draft or saving it unchanged does not lift the block. Attachments count by name only, because their reported type and size change when a draft is saved; replacing a file under the same name does not lift the block either. An edit made in another program in the moment between the hash check and the sending can go out unreviewed with Gmail and Graph, because they send the draft as it is stored at that time. If the result of that send is unknown too, the draft is read again and its content blocked as well, but only if that read succeeds.
- Graph drafts can name another sender (`from`). The snapshot shows it, and it is part of the draft hash when it differs from the account's address. The same goes for `Reply-To` addresses, with every provider. Gmail and IMAP drafts with an address that cannot be shown and kept (e.g. `"a b"@example.com`) are refused with `UNSUPPORTED_ADDRESS`.
- `src/providers/compose.ts` holds the reply, forward and draft rules that Gmail and IMAP share.
- With stdio, every client runs a server process of its own, so several can share one settings folder. Edits, deletes and sends of drafts therefore hold a file lock per account (`email-mcp.db.<alias>.lock`) besides the lock within the process. Without it, two processes could exceed the daily limit or change a draft between check and sending.
- A stdio client names its API key instead of proving it with a token: it runs as the user who owns the key database, so a token would add nothing. Every request reads the key again, as with HTTP.
- Other mailboxes can be added with another `MailProvider` implementation.

### Encrypted Rotating OAuth2 Refresh Tokens
Personal Microsoft accounts do not support App-Only auth. On a headless server without a system keychain:
- Refresh tokens live in `./data/credentials.enc`, encrypted with **AES-256-GCM** using a 32-byte `CREDENTIALS_MASTER_KEY`.
- Writes are **atomic** (write temp file → `rename` → `chmod 0600`).
- Every refresh executes inside an in-process **mutex**, preventing concurrent bot requests from racing and invalidating a rotating refresh token.

### Signing in to mailboxes
`SignIns` serves the Web console and the CLI. A sign-in is stored only after it opened the mailbox of the account, and only if the account did not change and the person is still logged in at that moment.
- App passwords pass through the console once, are tried on both servers, and are never returned, logged or audited. They are kept with the servers they were entered for.
- Microsoft uses the device code flow, with the server asking for the result. Google does not offer it for Gmail, so the browser returns to a loopback address: to the console if both run on one computer, else the person pastes the address. PKCE and the random `state` make the address useless without the server.
- `/admin/oauth/callback` is the only console address without a login, because the `SameSite=Strict` cookie does not come along from Google. It accepts only the `state` of a waiting sign-in.
- A sign-in that the provider refuses is marked (`refusedAt`) in the credential store, so all processes and the console know, and the mark goes away with the next success.
- Sign-ins are limited to 10 per minute, and the console page allows only its own script (Content Security Policy).

### Accounts
Accounts are in SQLite, without any secret. Every request reads them again, so changes by the CLI count at once in all servers that share the database; a connection is replaced when its account's revision changes. Operations that already run finish on the old connection. Drafts are stricter: changing or removing an account takes the account's draft lock, so it waits for a draft that is being saved or sent, and whatever waited behind it is refused (`ACCOUNT_CHANGED`).

### Defense-in-Depth Against Prompt Injection & Misuse
1. **No `send_message` tool**: Direct sending is impossible at the API surface.
2. **Draft-then-send separation**: `draft:write` and `draft:send` are distinct scopes.
3. **SHA-256 draft integrity**: `computeDraftSha256` hashes canonicalized `account`, `to`, `cc`, `bcc`, `subject`, `bodyType`, `body`, and the attachment list (ID, name, type, size, modification time). `send_draft` refetches the live Graph draft and aborts (`409 DRAFT_HASH_MISMATCH`) if anything changed after human review. Edits, deletes, and sends made through this server, or others with the same database, are serialized per account.
   - *Known limit:* Graph has no conditional send, so an edit made outside this server (e.g. in Outlook) in the instant between that check and the send call cannot be detected.
4. **No permanent delete**: `delete_message` only moves messages to `deleteditems`.
5. **Explicit `account` required**: No default account exists, preventing cross-account mix-ups (e.g., sending a corporate draft from a personal mailbox).
6. **Allowlist hard protection + anti-spoofing override**:
   - Moving an allowlisted sender to `junk`/`trash` is rejected (`403 ALLOWLIST_PROTECTED`), including via raw folder IDs, subfolders, and `undo_move`.
   - Protection requires positive authentication of the From domain (`dmarc=pass`/`bestguesspass` or `compauth=pass` in the receiving server's header). Missing or inconclusive results grant no trust. Only the topmost `Authentication-Results` header counts. For IMAP it must also carry the name configured as `trustedAuthservId`; without that setting, IMAP mail is never treated as verified.
   - Allowlist rules match only `email`, `domain`, and `subdomain`; Reply-To and Subject are sender-controlled.
   - If SPF, DKIM, or DMARC fails, the server treats it as potential spoofing and **removes** allowlist protection while escalating security risk to `critical` (`spoofing_critical`).
7. **Deterministic security analysis**: `analyze_message_security` runs purely on headers, HTML structure, attachment names, and SQLite policy rules. It never fetches links, never executes scripts, and never opens attachments.
8. **Untrusted content labeling**: Every `get_message` and `analyze_message_security` response carries `untrustedContentNotice`.
9. **Audit log without message bodies**: SQLite records metadata (`clientId`, `account`, `action`, `oldMessageId`, `newMessageId`, `fromFolder`, `toFolder`, `status`) so mis-filed moves can be reverted via `undo_move` without persisting sensitive email content.

---

## 3. Code Layout

- `src/config.ts` — Zod validation for env, account settings, and `clients.json`.
- `src/auth/rbac.ts` — Timing-safe SHA-256 Bearer auth and scope/account assertions.
- `src/auth/crypto-store.ts` — AES-256-GCM encrypted store with atomic writes and mutex.
- `src/auth/file-lock.ts` — lock (`credentials.enc.lock`) that keeps the server and the CLI from overwriting each other's changes.
- `src/auth/oauth-sign-in.ts` — The sign-in with Microsoft (device code) and Google (authorization code with PKCE).
- `src/auth/stored-tokens.ts` — Gmail OAuth2 token refresh, bound to the configured mailbox.
- `src/auth/certificate.ts` — Creates and reads the certificates of app-only accounts; the private keys are kept in the encrypted store.
- `src/auth/graph-auth.ts` — MSAL App-Only certificate provider + MSA delegated OAuth2 provider.
- `src/db/` — `node:sqlite` schema initialization, `AccountStore`, `PolicyStore`, `AuditStore`, `DraftStore`.
- `src/providers/` — `MailProvider` interface, `GraphMailProvider`, `GmailProvider`, `ImapProvider` with `ImapSession`, and the shared `MailApiClient`, `compose.ts` and `mime.ts`.
- `src/security/` — `analyzer.ts` (spam/phishing/spoofing engine) and `draft-hash.ts`.
- `src/services/account-registry.ts` — The accounts in the database with their open connections, compared at every use.
- `src/services/account-admin.ts` — Adding, changing and removing accounts.
- `src/services/sign-in.ts` — Checking and storing sign-ins, for the console and the CLI.
- `src/services/mail-service.ts` — Business rules, policy enforcement, audit logging, undo, daily send caps.
- `src/mcp/server.ts` — Per-principal MCP tool registration.
- `src/setup.ts` — What both ways to connect share: settings, database, providers, `MailService`.
- `src/index.ts`, `src/stdio.ts` — The HTTP server, and the server for one client over stdin and stdout.
- `src/http/app.ts` — Express server (`/health`, stateless Streamable HTTP `/mcp`).

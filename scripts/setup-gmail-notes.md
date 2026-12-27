# Gmail setup (Google Cloud personal mode)

The server reaches Gmail through the Gmail API. You need a Google OAuth client of your own and one sign-in in a browser. The only permission requested is `gmail.modify`: read, draft, send, label and trash, but no permanent deletion.

## 1. Create the OAuth client

1. Sign in to Google Cloud **as the Gmail account you want to connect**, then open <https://console.cloud.google.com/auth/overview/personal>.
2. Create the project and the OAuth client there. Choose **Desktop app** if you are asked for an application type.
3. Download the client's JSON file (`client_secret_….json`). Keep it private and do not commit it.
4. Make sure the **Gmail API** is enabled for the project: <https://console.cloud.google.com/apis/library/gmail.googleapis.com>.

Personal mode only lets the account that created the project sign in, which is what this server needs. It requires no app verification, and its sign-ins do not expire after 7 days. Details: <https://support.google.com/cloud/answer/15549945>.

- Personal mode is chosen when the project is created. An existing External or Internal project cannot be switched to it, so create a new one.
- An External project in "Testing" status also works, but Google ends its authorization after 7 days.
- If you get a web client instead of a desktop client, register `http://127.0.0.1:8765/` as its redirect URI and download the JSON file again.

## 2. Add the account

```bash
docker compose exec meyay-email-mcp meyay-email-mcp account add gmail --provider gmail_oauth --email you@gmail.com
```

With the npm package: `meyay-email-mcp account add …`. If you choose another alias, use it for `--credential-key` in step 3 too.

## 3. Sign in

Google does not offer device codes for Gmail, so sign in on a computer with a browser and Node.js. The credentials go straight through SSH into the server's encrypted store:

```bash
node scripts/gmail-oauth.mjs login --client ~/Downloads/client_secret_XXXX.json --email you@gmail.com \
  | ssh <server> 'cd <deployment> && docker compose exec -T meyay-email-mcp node scripts/gmail-oauth.mjs store --credential-key gmail --email you@gmail.com'
```

With the npm package on a single computer with a browser, use its command instead:

```bash
meyay-email-mcp gmail-oauth login --client client_secret_XXXX.json --email you@gmail.com | meyay-email-mcp gmail-oauth store --credential-key gmail --email you@gmail.com
```

If the server is another computer, install the package on both and put the second command behind SSH: `… | ssh <server> 'meyay-email-mcp gmail-oauth store --credential-key gmail --email you@gmail.com'`.

Nothing is saved if you sign in with a different account or do not grant the Gmail permission. Check the result; no restart is needed:

```bash
docker compose exec meyay-email-mcp meyay-email-mcp account test gmail
```

Finally, delete the downloaded JSON file or move it to your password manager.

## How Gmail differs from Outlook

| Topic | Behaviour |
| --- | --- |
| Folders | Gmail labels. `inbox`, `junk`, `trash`, `drafts`, `sent` and `archive` work as usual; label names such as `Work/Bills` work too. |
| Archive | Not a folder: archived mail is mail outside the inbox, sent and drafts. `list_folders` does not list it. |
| Moving | Changes where the message lives and keeps your other labels. The message ID stays the same, and `undo_move` restores the exact labels. |
| Categories | Your labels. `update_message` replaces the message's labels with the given list and creates missing ones. |
| Flags | Stars. `complete` is not supported. |
| `query` | Gmail search syntax, for example `newer_than:7d larger:5M`. It can be combined with the other filters. |
| Replies | Plain text with the original quoted. Forwards keep HTML, images and attachments. |
| Drafts | Every edit, including one in Gmail itself, changes `contentSha256`, so the draft has to be reviewed again before sending. |

## Troubleshooting

- **`OAUTH_REFRESH_FAILED`**: the authorization was revoked or expired, for example after a password change. Repeat step 3.
- **`CREDENTIAL_ACCOUNT_MISMATCH`**: the stored sign-in belongs to a different address than the one of the account (`account list`).
- **`client_user_mismatch` in the browser**: you are signed in with a different Google account than the one that created the project.
- **`GMAIL_API_ERROR`**: see `docker compose logs meyay-email-mcp | grep gmail_request_failed`. A message about the API being disabled means step 1.4 is missing.

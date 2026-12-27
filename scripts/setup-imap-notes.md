# IMAP/SMTP setup (Yahoo Mail and others)

An `imap_password` account reads mail over IMAP and sends it over SMTP, always encrypted with TLS. It signs in with an **app password**, not with your normal password. The IMAP server must support `MOVE` and `UIDPLUS`; Yahoo does. The drafts, sent and trash folders are found by the server's special-use flags or, without these, by their usual names.

An app password gives full access to the mailbox, including permanent deletion. This server never deletes permanently, but keep the password as safe as your normal one.

## 1. Create an app password

For Yahoo, open <https://login.yahoo.com/account/security>, choose the option to create an app password, and name it `meyay-email-mcp`. Use a separate one for this server, so that you can revoke it on its own.

## 2. Add the account

In the Web console, **+ 添加账户** does steps 2 and 3 at once. It knows the servers of Yahoo, AOL, iCloud, Fastmail, Forward Email, QQ and 163. The last two may lack `MOVE` or `UIDPLUS`; 163 does not announce `MOVE`. With the CLI:

```bash
docker compose exec meyay-email-mcp meyay-email-mcp account add yahoo --provider imap_password \
  --email you@yahoo.com --imap-host imap.mail.yahoo.com --smtp-host smtp.mail.yahoo.com
```

With the npm package: `meyay-email-mcp account add …`. `account update yahoo` takes the same settings later.

| Setting | Meaning |
| --- | --- |
| `--email` | Address of the mailbox, also used as the user name |
| `--imap-host`, `--imap-port` | IMAP server; TLS from the start (default port 993) |
| `--smtp-host`, `--smtp-port` | SMTP server; 465 (default) uses TLS from the start, any other port requires STARTTLS |
| `--credential-key` | Optional. Name of the entry in the encrypted credential store, by default the alias |
| `--trusted-authserv-id` | Optional. Name of the receiving mail server, needed for allowlist protection; see below |

### Trusting the server's sender checks

The allowlist only protects senders whose domain the receiving server has verified. It reports this in an `Authentication-Results` header, but a sender can put a forged one into the message. Without `--trusted-authserv-id` the server therefore trusts none of them: allowlisted mail is reported as `matched_allowlist_unverified` and can be moved to junk or trash.

To turn the protection on, open the source of a few received messages from different senders. The **topmost** `Authentication-Results` header starts with the name of the server that added it, e.g. `Authentication-Results: mx1.mail.example.com; dkim=pass ...`. Set `--trusted-authserv-id` to that name, or to a parent domain such as `mail.example.com` if the first part varies. Only do this if your provider adds the header to every message and removes incoming ones that carry its own name.

## 3. Store the app password

In a terminal on the server, in the deployment folder:

```bash
docker compose exec meyay-email-mcp meyay-email-mcp account sign-in yahoo
```

With the npm package: `meyay-email-mcp account sign-in yahoo`, from any folder.

Paste the password when asked. It is not shown. The command signs in to both servers and saves the password, encrypted, only if that works.

## 4. Test the account

```bash
docker compose exec meyay-email-mcp meyay-email-mcp account test yahoo
```

A running server uses the account at once.

API keys with an explicit account list also need the new alias. See `docs/ADMIN_GUIDE.md`.

## How IMAP differs from Outlook

| Topic | Behaviour |
| --- | --- |
| IDs | An ID contains the folder and the message's number in it. Moving a message gives it a new ID; `undo_move` works. |
| Drafts | `update_draft` saves a new version with a **new `draftId`** and moves the old one to the trash. |
| Flags | Only `flagged` and `notFlagged`. `complete` and `categories` are refused. |
| `query` | Words in headers and body. It can be combined with the other filters. |
| `hasAttachments`, `since`, `before`, `to` | Checked after loading. A call looks at up to 500 messages and stops after about 10 seconds, so a page can be short or empty while `nextCursor` is set. |
| Replies | Plain text with the original quoted. Forwards keep HTML, images and attachments. |
| Sending | Sends exactly the reviewed fields and files, always under the account's own address. A copy is added to the sent folder if the mail server does not store one, and the draft moves to the trash. |

## Troubleshooting

- **`INVALID_MESSAGE_ID`**: the ID belongs to another account, or comes from a server version before IDs named their mailbox. List the messages again.
- **`MISSING_PASSWORD`**: no app password is stored for this address. Repeat step 3.
- **`MAIL_AUTH_FAILED`**: the server refused the password, for example because it was revoked. Create a new one and repeat step 3. After a refusal the server waits a minute before trying the same password again.
- **`SEND_RESULT_UNKNOWN`**: the mail server did not confirm the sending, so the message may be out. The server never repeats it and refuses the same content (`SEND_BLOCKED`) for 7 days, also after a restart. Check the sent folder and ask the recipient if needed; to send it anyway, change the draft's text, recipients or attachment names and approve the new version.
- **`ALREADY_SENT`**: the draft was sent before, but could not be moved out of the drafts folder.
- **`DRAFT_REPLACED`**: this is an old version of an edited draft that could not be moved to the trash. Send the new version and delete this one.
- **`SMTP_ERROR`**: the message was refused and not sent. The status code is in the message.
- **`rejectedRecipients` in the result**: the message went out, but not to these addresses.
- **`IMAP_ERROR`**: see `docker compose logs meyay-email-mcp | grep -E 'imap_request_failed|smtp_send_failed'`.

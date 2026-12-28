# IMAP/SMTP setup (Yahoo Mail and others)

An `imap_password` account reads mail over IMAP and sends it over SMTP, always encrypted with TLS. It signs in with an **app password**, not with your normal password. For servers that want OAuth instead, see [Signing in with OAuth](#signing-in-with-oauth). The drafts, sent and trash folders are found by the server's special-use flags or, without these, by their usual names.

An app password gives full access to the mailbox, including permanent deletion. This server never deletes permanently, but keep the password as safe as your normal one.

## 1. Create an app password

For Yahoo, open <https://login.yahoo.com/account/security>, choose the option to create an app password, and name it `meyay-email-mcp`. Use a separate one for this server, so that you can revoke it on its own.

## 2. Add the account

In the Web console, **+ 添加账户** does steps 2 and 3 at once. It knows the servers of Yahoo, AOL, iCloud, Fastmail, Forward Email, Proton Bridge, QQ and 163. With the CLI:

```bash
docker compose exec meyay-email-mcp meyay-email-mcp account add yahoo --provider imap_password \
  --email you@yahoo.com --imap-host imap.mail.yahoo.com --smtp-host smtp.mail.yahoo.com
```

With the npm package: `meyay-email-mcp account add …`. `account update yahoo` takes the same settings later.

| Setting | Meaning |
| --- | --- |
| `--email` | Address of the mailbox, also used as the user name |
| `--imap-host`, `--imap-port` | IMAP server (default port 993) |
| `--smtp-host`, `--smtp-port` | SMTP server (default port 465) |
| `--imap-security`, `--smtp-security` | Optional. `tls` encrypts from the start, `starttls` before the sign-in. By default IMAP uses STARTTLS on port 143 and SMTP on every port but 465. A server that offers neither is refused; there is no unencrypted sign-in |
| `--tls-certificate` | Optional. PEM file with a certificate to trust as well; see below |
| `--credential-key` | Optional. Name of the entry in the encrypted credential store, by default the alias |
| `--trusted-authserv-id` | Optional. Name of the receiving mail server, needed for allowlist protection; see below |

### Your own mail server and Proton Bridge

Servers with a certificate that no public authority has signed are refused, and there is no switch to turn the check off. Give the certificate instead, either the server's own or the one of the authority that signed it. If it is the server's own, the host name does not have to match. Both servers of the account may use it, and the public authorities still count.

Paste it in the Web console under **额外信任的证书**, or give the file to the CLI with `--tls-certificate cert.pem` (in a container, a file in a folder that it sees, such as `data/`). Take the file from the server itself, not from a connection to it. Never give a private key; it is refused. Changing the certificate deletes the stored sign-in, like changing the server. A renewed certificate has to be entered again.

For Proton Bridge, export the TLS certificates in its advanced settings and use `cert.pem`. The usual ports are 1143 for IMAP, which needs `--imap-security starttls`, and 1025 for SMTP. The password is the one that Bridge shows. Bridge only accepts connections from its own computer, so run this server there without Docker. The default Docker setup cannot reach it, since `127.0.0.1` in the container is the container itself.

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

## Signing in with OAuth

An `imap_oauth` account signs in to IMAP and SMTP with access tokens (`XOAUTH2`, for IMAP also `OAUTHBEARER`). It has the settings above and these. Get them from the documentation of your provider, where you also register an app:

| Setting | Meaning |
| --- | --- |
| `--client-id` | ID of your app |
| `--scopes` | Permissions, separated by spaces. Those for IMAP and SMTP, and whatever gives a refresh token, often `offline_access` |
| `--token-url` | Token endpoint |
| `--device-url` | Device authorization endpoint. If given, you sign in with a code on any device |
| `--authorize-url` | Otherwise the authorization endpoint, with any extra parameters that the provider needs |

All addresses must be `https://`. With `--authorize-url`, register `http://127.0.0.1:8765/` as redirect address for the CLI. For the Web console it is `http://127.0.0.1:3840/admin/oauth/callback`, with the host and port at which you open the console if that is on the same computer.

For example, an own Stalwart server. Its OAuth client has to allow the device code and refresh token grants and the scope `mail`:

```bash
meyay-email-mcp account add own --provider imap_oauth --email you@example.com \
  --imap-host mail.example.com --smtp-host mail.example.com --client-id meyay-email-mcp --scopes "openid email offline_access urn:ietf:params:oauth:scope:mail" \
  --token-url https://mail.example.com/auth/token --device-url https://mail.example.com/auth/device
meyay-email-mcp account sign-in own
```

The command asks for the client secret, if your app has one. The sign-in is saved, encrypted, only if both mail servers accept the token for the address of the account. Some servers, Stalwart among them, look only at the token and not at the address. With those, the sign-in service has to tell who signed in: add the scopes `openid` and `email`, otherwise the sign-in is refused with `WRONG_MAILBOX`. The address counts unless the service marks it as unverified, so use a service in which people cannot enter just any address. `--tls-certificate` does not cover the addresses above; for a private authority set `NODE_EXTRA_CA_CERTS`.

For Gmail and Outlook.com use the account types `gmail_oauth` and `graph_delegated_oauth`, which need no IMAP.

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
| Moving | Servers without `MOVE`, such as 163, get a copy, and the original is removed after the copy is confirmed. Servers that also lack `UIDPLUS` can only remove all messages marked as deleted at once, including those of other mail programs, so there the original is only marked as deleted. This server and most mail programs hide it, but it uses space until a mail program empties ("expunges" or "compacts") the folder. |
| Unknown IDs | Without `UIDPLUS` the new ID is found by the `Message-ID` header. If a message has none, `newMessageId` is empty and `undo_move` is not possible. |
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
- **`MAIL_AUTH_FAILED` with OAuth**: the server refused the token, also a new one. Check the scopes, that IMAP and SMTP are switched on, and that you signed in with the address of the account.
- **`MISSING_REFRESH_TOKEN`, `OAUTH_REFRESH_FAILED`**: sign in again (step 3).
- **`UNSUPPORTED_MAIL_SERVER`**: the server accepts no passwords, or no OAuth tokens. Use the other account type.
- **`DRAFT_SAVED_UNREAD`**: the draft is in the drafts folder, but the server did not let it be read back. Look for it there before you save it again.
- **`MOVE_INCOMPLETE`**: the message was copied, but the original could not be removed. Delete one of the two in your mail program.
- **`UNTRUSTED_CERTIFICATE`**: the server's certificate is not trusted; see step 2.
- **`SEND_RESULT_UNKNOWN`**: the mail server did not confirm the sending, so the message may be out. The server never repeats it and refuses the same content (`SEND_BLOCKED`) for 7 days, also after a restart. Check the sent folder and ask the recipient if needed; to send it anyway, change the draft's text, recipients or attachment names and approve the new version.
- **`ALREADY_SENT`**: the draft was sent before, but could not be moved out of the drafts folder.
- **`DRAFT_REPLACED`**: this is an old version of an edited draft that could not be moved to the trash. Send the new version and delete this one.
- **`SMTP_ERROR`**: the message was refused and not sent. The status code is in the message.
- **`rejectedRecipients` in the result**: the message went out, but not to these addresses.
- **`IMAP_ERROR`**: see `docker compose logs meyay-email-mcp | grep -E 'imap_request_failed|smtp_send_failed'`.

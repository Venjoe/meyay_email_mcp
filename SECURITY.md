# Security Policy

## Supported versions

There is no release yet. Only the latest commit on `main` receives fixes.

## Reporting a vulnerability

Please do not open a public issue. Use **Security → Report a vulnerability** on this repository's GitHub page (private vulnerability reporting) and include the affected version or commit, the steps to reproduce, and the impact.

Never include real credentials, tokens, private keys or mail content in a report.

## Deployment

This server can read, move and send mail. Keep it bound to `127.0.0.1` or a private network, and never expose its port directly to the public internet. The Web console receives the admin password and app passwords of mailboxes, so open it from another computer only over Tailscale or HTTPS. Its login can make the server connect to any mail server. A client that starts the server itself over stdio runs as your user: its API key limits the tools it offers, not what other programs of that user can read. See [`docs/SETUP_GUIDE.md`](docs/SETUP_GUIDE.md).

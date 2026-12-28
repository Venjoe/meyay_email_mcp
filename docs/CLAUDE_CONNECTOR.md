# Connect Claude (claude.ai) to your server

Claude on the web, on the desktop and on the phone reaches custom connectors from Anthropic's servers, so it cannot join your private network. This guide gives it a protected public address. In Claude you enter only a URL and sign in; there is no key to copy.

You need a domain on Cloudflare, a Cloudflare Zero Trust account, and Docker Compose on the Linux computer that runs the server. A client on the same computer or private network does not need any of this; see [Connect AI Agents & Bots](SETUP_GUIDE.md#8-connect-ai-agents--bots).

## How it works

```text
Claude ──> Cloudflare Access ──> cloudflared ──> Caddy ──> meyay-email-mcp
           you sign in here,     checks that     lets only Anthropic's
           by email address      Access signed   addresses in and adds
                                 the request     the API key
```

- **Cloudflare Access** handles the sign-in (its *Managed OAuth*). Only the email addresses you list can sign in, and only claude.ai can receive the authorization.
- **cloudflared** opens the connection from inside, so you open no port. It publishes `/mcp` only.
- **Caddy** adds the API key of this server. The key never leaves your computer. Caddy and `cloudflared` talk over a Unix socket that only root and user ID 65532, which the two containers run as, can open. Do not use that ID for anything else. A local port would let every program on the computer read your mail without a key.

Before you start, know that:

- whoever can sign in with the listed email address can reach your mail, so protect that account with two-factor authentication;
- Cloudflare decrypts the traffic, so it could read the mail that passes through.

The examples use `mail-mcp.example.com`. Replace it with your own name.

## 1. Create an API key

Give the key only the accounts and scopes that Claude needs, and an expiry date. The preset `assistant-agent` can read, move, update and trash mail, write drafts, read policies and the audit log, and undo moves. It cannot send. Run this in the folder of the mail server, with your own account names after `--accounts`:

```bash
docker compose exec meyay-email-mcp meyay-email-mcp key add claude-cloud \
  --preset assistant-agent --accounts work,hotmail --expires-at 2027-06-30T00:00:00Z
```

The key is shown once. You need it in step 4.

## 2. Create the Access application

Do this **before** the address exists, so that it is never open to strangers. In the [Cloudflare dashboard](https://dash.cloudflare.com/), go to **Zero Trust → Access controls → Applications** and add a self-hosted application:

| Setting | Value |
| --- | --- |
| Domain | `mail-mcp.example.com`, without a path |
| Policy | Action **Allow**, include **Emails**: your own address |
| Login methods | One-time PIN, or an identity provider you have set up |
| **Advanced settings → Managed OAuth** | On |
| Allowed redirect URIs | `https://claude.ai/api/mcp/auth_callback` |
| Allow localhost clients, allow loopback clients | Off |
| Grant session duration | How long until you must sign in again, for example 30 days |
| Access token lifetime | 15 minutes |

Note the **Application Audience (AUD) tag** and your team name, the first part of `<team>.cloudflareaccess.com`.

## 3. Create the tunnel

Create a Cloudflare Tunnel and copy its token, but do not add an address to it yet.

## 4. Start cloudflared and Caddy

Make a folder next to the mail server, not inside it:

```bash
mkdir -m 700 mail-tunnel && cd mail-tunnel
sudo install -d -o 65532 -g 65532 -m 700 sock
touch tunnel.env mail-key.env && chmod 600 tunnel.env mail-key.env
```

Put the secrets into the two files with an editor:

```text
# tunnel.env
TUNNEL_TOKEN=<token of the tunnel>

# mail-key.env
MAIL_API_KEY=<API key from step 1>
MAIL_SERVER=127.0.0.1:3840
```

`MAIL_SERVER` is the address and port at which this computer reaches the mail server: usually its `BIND_IP` and `PORT`, or `127.0.0.1` if `BIND_IP` is `0.0.0.0`.

`compose.yml`:

```yaml
services:
  cloudflared:
    # Pin a version: https://github.com/cloudflare/cloudflared/releases
    image: cloudflare/cloudflared:2026.12.2
    restart: unless-stopped
    network_mode: host
    command: tunnel --no-autoupdate --metrics 127.0.0.1:20241 run
    env_file: tunnel.env
    volumes:
      - ./sock:/sock
    read_only: true
    security_opt: ["no-new-privileges:true"]
    cap_drop: [ALL]

  caddy:
    image: caddy:2.10.2-alpine
    restart: unless-stopped
    network_mode: host
    user: "65532:65532"
    env_file: mail-key.env
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - ./sock:/sock
    read_only: true
    tmpfs: ["/data:uid=65532,gid=65532", "/config:uid=65532,gid=65532"]
    security_opt: ["no-new-privileges:true"]
    cap_drop: [ALL]
    # The caddy program does not start without it
    cap_add: [NET_BIND_SERVICE]
```

`Caddyfile`:

```caddyfile
{
	admin off
	auto_https off
	persist_config off
}
http:// {
	bind unix//sock/mcp.sock|0600
	# Anthropic's outbound addresses: 160.79.104.0/21 and 153.61.208.0/20.
	# Cloudflare sets Cf-Connecting-Ip, so an outside client cannot forge it.
	# This is an extra check: Anthropic's customers share these addresses.
	@claude {
		path /mcp
		header_regexp Cf-Connecting-Ip ^(160\.79\.(10[4-9]|11[01])|153\.61\.(20[89]|21[0-9]|22[0-3]))\.[0-9]{1,3}$
	}
	handle @claude {
		reverse_proxy {env.MAIL_SERVER} {
			header_up Authorization "Bearer {env.MAIL_API_KEY}"
			header_up -Cookie
			header_up -Cf-Access-Jwt-Assertion
			flush_interval -1
		}
	}
	handle {
		respond 403
	}
}
```

Compare the addresses with [Anthropic's current list](https://platform.claude.com/docs/en/api/ip-addresses) before you use them. Then start both:

```bash
docker compose up -d
```

## 5. Publish the address

Add this route to the tunnel. In the dashboard the service type is **UNIX**, and the check is called **Protect with Access**. The same as a configuration:

```yaml
ingress:
  - hostname: mail-mcp.example.com
    path: ^/mcp$
    service: unix:/sock/mcp.sock
    originRequest:
      access:
        required: true
        teamName: <team>
        audTag: [<AUD tag of the application>]
  - service: http_status:404
```

`access.required` makes `cloudflared` refuse requests that Access did not sign, even if the application is deleted by mistake. If the dashboard does not create the DNS record, add a proxied `CNAME` from `mail-mcp` to `<tunnel-id>.cfargotunnel.com`. For the domain, also turn on **Always Use HTTPS** and set the minimum TLS version to 1.2; both apply to the whole domain.

Check from your own computer that strangers are turned away. The answer must be `401`, with a `www-authenticate` header:

```bash
curl -si -X POST https://mail-mcp.example.com/mcp | head -20
```

## 6. Add the connector in Claude

1. Open [claude.ai/customize/connectors](https://claude.ai/customize/connectors) and choose **Add → Add custom connector**.
2. Enter `https://mail-mcp.example.com/mcp`.
3. As sign-in method choose **OAuth**, and **Automatic registration (DCR)** if you are asked for a client. Leave the rest empty.
4. Choose **Connect**, sign in with the address from step 2 and approve.

[`prompts/agent-system-prompts.md`](../prompts/agent-system-prompts.md) has instructions you can paste into a Claude project.

## Maintenance

- **Disconnect at once:** `docker compose down` in the `mail-tunnel` folder. The private network keeps working.
- **Renew the API key:** in the folder of the mail server, set a new expiry date with `key update claude-cloud --expires-at <date>`, and get a new key with `key rotate claude-cloud`. The old key stops working at once. Put the new one into `mail-key.env` and run `docker compose up -d --force-recreate caddy` in the `mail-tunnel` folder. Nothing changes in Claude.
- **See whether requests arrive:** `curl -s 127.0.0.1:20241/metrics | grep cloudflared_tunnel_response_by_code`

| Symptom | Cause |
| --- | --- |
| Claude cannot register, or `invalid_redirect_uri` | The redirect URI in step 2 is missing or misspelled |
| You cannot sign in | Your address is not in the policy |
| `403` after signing in | The AUD tag or team name in step 5 is wrong, Anthropic's addresses have changed, or the API key is disabled |
| `401` with `Invalid Bearer token` or an expired key | The API key in `mail-key.env` is wrong or expired |
| `502` | The mail server or Caddy is not running, `MAIL_SERVER` is wrong, or `sock` does not belong to user 65532 |

## Why not an API key in the connector?

Claude can also send fixed headers, but only a few names, and not the `CF-Access-Client-Id` and `CF-Access-Client-Secret` of a Cloudflare service token. Access can read a service token from `Authorization` instead, but it then removes that header before the request reaches your server, even if a transform rule has put a different value there. You would have to copy two long-lived secrets into Claude to get the same protection.

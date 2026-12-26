#!/usr/bin/env bash
# Run on the Docker host, in the directory that holds config/ and certs/.
#
#   scripts/m365-account.sh cert   <alias>
#       Create certs/<alias>.key.pem and certs/<alias>.crt.pem if missing, then
#       print the PUBLIC certificate. The private key never leaves this host.
#   scripts/m365-account.sh enable <alias> <tenantId> <clientId>
#       Back up config/accounts.json, fill in the IDs and thumbprint, enable it.
set -euo pipefail
umask 077

usage() { sed -n '2,9p' "$0" >&2; exit 2; }
[ $# -ge 2 ] || usage
command=$1 alias=$2
[[ $alias =~ ^[a-z0-9_-]+$ ]] || { echo "Invalid alias: $alias" >&2; exit 2; }
key=certs/$alias.key.pem crt=certs/$alias.crt.pem
[ -f config/accounts.json ] && [ -d certs ] || { echo "Run this from the deployment directory." >&2; exit 1; }
# Files created by another user (for example through sudo) are unreadable in the container.
[ -O certs ] || { echo "Run this as the owner of certs/, without sudo." >&2; exit 1; }

case $command in
  cert)
    if [ ! -e "$key" ] && [ ! -e "$crt" ]; then
      # Its output is mostly progress dots, so show it only on failure. Neither file existed before,
      # so removing both leaves nothing half-made for the next run.
      if ! output=$(openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days "${CERT_DAYS:-730}" \
        -subj "/CN=email-mcp-server-$alias" -keyout "$key" -out "$crt" 2>&1); then
        rm -f "$key" "$crt"
        printf 'Creating the certificate failed:\n%s\n' "$output" >&2
        exit 1
      fi
    fi
    # Refuse a mismatched pair rather than registering a certificate that cannot sign in.
    [ "$(openssl pkey -in "$key" -pubout)" = "$(openssl x509 -in "$crt" -noout -pubkey)" ] ||
      { echo "$key and $crt do not match." >&2; exit 1; }
    openssl x509 -in "$crt"
    ;;
  enable)
    [ $# -eq 4 ] || usage
    [ -r "$key" ] || { echo "Missing $key; run 'cert $alias' first." >&2; exit 1; }
    thumbprint=$(openssl x509 -in "$crt" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
    # mktemp adds a random part: two runs within a second must not share a backup
    backup=$(mktemp "config/accounts.json.bak-$(date +%Y%m%d-%H%M%S)-XXXXXX")
    cp -p config/accounts.json "$backup"
    python3 -I - "$alias" "$3" "$4" "$thumbprint" <<'PY'
import json, os, sys, uuid
alias, tenant, client, thumbprint = sys.argv[1:]
path = 'config/accounts.json'
with open(path) as f:
    data = json.load(f)
account = next((a for a in data['accounts'] if a['alias'] == alias), None)
if account is None or account['provider'] != 'graph_app_cert':
    sys.exit(f'No graph_app_cert account named {alias} in {path}')
account.update(tenantId=str(uuid.UUID(tenant)), clientId=str(uuid.UUID(client)),
               certThumbprint=thumbprint, privateKeyPath=f'/app/certs/{alias}.key.pem', enabled=True)
tmp = path + '.tmp'
with open(tmp, 'w') as f:
    json.dump(data, f, indent=2)
    f.write('\n')
os.replace(tmp, path)
print(f'{alias} enabled, certificate {thumbprint}')
PY
    ;;
  *) usage ;;
esac

#!/usr/bin/env node
/**
 * Passwordless local CLI for managing Email MCP Server mailboxes, API keys, permissions,
 * Web Admin password, Bind IP & Port settings, and audit logs.
 */
import fs from 'node:fs';
import path from 'node:path';
import { text } from 'node:stream/consumers';
import { fileURLToPath } from 'node:url';
import { EncryptedCredentialStore } from '../auth/crypto-store.js';
import { ROLE_PRESETS } from '../auth/password.js';
import { accountFields, loadConfig } from '../config.js';
import { AccountStore } from '../db/account-store.js';
import { AdminStore } from '../db/admin-store.js';
import { AuditStore } from '../db/audit-store.js';
import { openDatabase } from '../db/database.js';
import { loadEnvFile } from '../env.js';
import { findExposedFiles, initHome, PATH_SETTINGS } from '../home.js';
import { AccountAdmin, importAccounts, movePrivateKeys, signInStep } from '../services/account-admin.js';
import { ALL_PERMISSION_SCOPES, type PermissionScope } from '../types.js';
import { readHidden, signIn } from './sign-in.js';

const ACCOUNT_PROVIDERS = ['imap_password', 'imap_oauth', 'gmail_oauth', 'graph_delegated_oauth', 'graph_app_cert'];

function getDbPath(): string {
  return process.env.SQLITE_DB_PATH?.trim() || './data/email-mcp.db';
}

function getEnvFilePath(): string | undefined {
  return process.env.ENV_FILE_PATH?.trim() || './.env';
}

function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string[]> } {
  const positional: string[] = [];
  const flags = new Map<string, string[]>();

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? '';
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        const k = arg.slice(2, eq);
        const v = arg.slice(eq + 1);
        flags.set(k, [...(flags.get(k) ?? []), v]);
      } else {
        const k = arg.slice(2);
        const next = args[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags.set(k, [...(flags.get(k) ?? []), next]);
          i += 1;
        } else {
          flags.set(k, [...(flags.get(k) ?? []), 'true']);
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function getFlag(flags: Map<string, string[]>, name: string): string | undefined {
  return flags.get(name)?.at(-1);
}

function getListFlag(flags: Map<string, string[]>, name: string): string[] | undefined {
  const vals = flags.get(name);
  if (!vals) return undefined;
  // PowerShell turns an unquoted a,b into "a b" when it runs npm or an installed command
  return vals.flatMap((v) => v.split(/[\s,]+/)).filter(Boolean);
}

/** Options such as --imap-host as account settings, in the types that these have. */
function accountOptions(flags: Map<string, string[]>, provider: string): Record<string, unknown> {
  const fields = accountFields(provider);
  if (!fields) throw new Error(`Unknown provider '${provider}'. Use ${ACCOUNT_PROVIDERS.join(', ')}.`);
  const settings: Record<string, unknown> = {};
  for (const name of flags.keys()) {
    const field = name.replace(/-([a-z])/g, (_, letter: string) => letter.toUpperCase());
    if (['provider', 'alias', 'privateKeyPath'].includes(field) || !fields.includes(field)) {
      throw new Error(`--${name} is not a setting of ${provider} accounts that can be given here.`);
    }
    const value = getFlag(flags, name)!;
    if (value === 'none') settings[field] = null;
    else if (field === 'tlsCertificate') settings[field] = fs.readFileSync(value, 'utf8');
    else if (field === 'scopes') settings[field] = getListFlag(flags, name);
    else if (['autoCcSelf', 'enabled'].includes(field) && ['true', 'false'].includes(value)) settings[field] = value === 'true';
    else if (['imapPort', 'smtpPort', 'dailySendLimit'].includes(field)) settings[field] = Number(value);
    else settings[field] = value;
  }
  return settings;
}

function printHelp(): void {
  console.log(`
Email MCP Server — Local Admin CLI (no password required)

Usage:
  meyay-email-mcp <command> [subcommand] [options]    npm package, Docker container
  npm run admin -- <command> [subcommand] [options]   source folder

Setup:
  init             Create the settings folder with a new master key; existing files are kept

Commands of meyay-email-mcp only (in the source folder: node scripts/meyay-email-mcp.mjs <command>):
  start            Run the server
  stdio <clientId> Serve the MCP client that runs this command, with the permissions of that API key
  m365-account cert|import|enable
                   The certificate of a Microsoft 365 account; see scripts/setup-m365-app-notes.md

The folder is the user's folder for application data, or the source folder if you work in it and it
holds a deployment. \`init\` prints it.

Environment variables:
  EMAIL_MCP_HOME   Use this folder instead
  SQLITE_DB_PATH   Path to SQLite database (default: ./data/email-mcp.db)
  ENV_FILE_PATH    Optional .env file to sync BIND_IP/PORT/HOST (default: ./.env)

Account Commands (running servers follow at once):
  account list [--json]
  account add <alias> --provider <type> --email <address> [settings]
              imap_password          IMAP and SMTP with an app password: --imap-host, --smtp-host,
                                     [--imap-port 993] [--smtp-port 465] [--trusted-authserv-id <host>]
                                     [--imap-security tls|starttls] [--smtp-security tls|starttls]
                                     [--tls-certificate <file.pem>]  Also trust this certificate of the servers
              imap_oauth             The same with OAuth: also --client-id, --scopes "a b", --token-url,
                                     and --device-url or --authorize-url
              gmail_oauth            Gmail
              graph_delegated_oauth  Personal Outlook.com and Hotmail: --client-id
              graph_app_cert         Microsoft 365 with a certificate; m365-account stores it and fills in the IDs
              For all: [--display-name "..."] [--auto-cc-self true|false] [--daily-send-limit 20]
  account update <alias> [settings]  Settings as above; none removes an optional one
  account enable|disable <alias>
  account sign-in <alias>            Enter the app password, or sign in with Microsoft or Google in any browser
              [--client <file>]      Gmail: the client_secret_….json from Google Cloud; otherwise it asks for its contents the first time
  account test <alias>               Open the mailbox with the stored sign-in
  account remove <alias> --yes       Also deletes its sign-in, rules and draft records, and its entry in API keys

API Key Commands:
  key list [--json]
  key get <clientId>
  key add <clientId> --accounts a,b|* [--preset <name>] [--scopes s1,s2]
                     [--desc "..."] [--expires-at <ISO>] [--allowed-ips ip1,ip2]
                     [--rate-limit <perMin>]
  key update <clientId> [--preset <name>] [--accounts a,b|*] [--scopes s1,s2]
                        [--add-scope s] [--remove-scope s]
                        [--desc "..."] [--expires-at <ISO|none>]
                        [--allowed-ips ip1,ip2|none] [--rate-limit <perMin|none>]
                        [--enable | --disable]
  key rotate <clientId>
  key enable <clientId>
  key disable <clientId>
  key delete <clientId>
  key snippet <clientId> [--stdio]   Configuration for an MCP client; with --stdio, one that starts the server itself

Admin Password Commands (Web Console):
  password status
  password set [--user admin] [--require-change]   Asks for the password, or reads it from a pipe

Network Commands (Bind IP & Port):
  network show
  network set [--bind-ip <ip>] [--port <1-65535>] [--listen-host <ip>] [--no-env-sync]

Other Commands:
  presets list
  scopes list
  audit list [--limit 50] [--account <alias>]
  help

Role Presets:
  ${Object.entries(ROLE_PRESETS)
    .map(([k, v]) => `${k.padEnd(18)} ${v.label}`)
    .join('\n  ')}
`);
}

/** Hidden in a terminal, or the first line of a pipe. Other users of the computer can see command lines. */
async function readPassword(label: string): Promise<string> {
  const entered = process.stdin.isTTY ? await readHidden(`${label}: `) : (await text(process.stdin)).split(/\r?\n/)[0]!;
  return entered.trim();
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === 'help' || argv[0] === '--help' || argv[0] === '-h') {
    printHelp();
    return;
  }
  if (argv[0] === 'init') {
    const { home, created } = initHome();
    console.log(`Folder: ${home}\nCreated: ${created.join(', ') || 'nothing, all files exist'}`);
    const exposed = findExposedFiles(home);
    if (exposed.length > 0) console.warn(`Warning: other users of this computer can read ${exposed.join(', ')}.`);
    if (created.length > 0) console.log('Next: add a mailbox with `account add`, then run this CLI with `password set`.');
    return;
  }
  // Not those from the .env file, which every start reads again
  const exportedPaths = PATH_SETTINGS.filter((name) => process.env[name]?.trim());
  const exportedKey = process.env.CREDENTIALS_MASTER_KEY !== undefined;
  loadEnvFile();

  const { positional, flags } = parseFlags(argv);
  const [group, sub, target] = positional;

  const db = openDatabase(getDbPath());
  const adminStore = new AdminStore(db);
  const auditStore = new AuditStore(db);

  try {
    if (group === 'presets' && sub === 'list') {
      console.log(JSON.stringify(ROLE_PRESETS, null, 2));
      return;
    }

    if (group === 'scopes' && sub === 'list') {
      console.log(JSON.stringify(ALL_PERMISSION_SCOPES, null, 2));
      return;
    }

    if (group === 'audit' && (sub === 'list' || !sub)) {
      const limit = Number.parseInt(getFlag(flags, 'limit') ?? '50', 10);
      const account = getFlag(flags, 'account');
      const logs = auditStore.list({ account, limit: Number.isFinite(limit) ? limit : 50 });
      console.log(JSON.stringify(logs, null, 2));
      return;
    }

    if (group === 'account') {
      const accountStore = new AccountStore(db);
      const config = loadConfig();
      // Before any change, which would otherwise count as the end of the file
      importAccounts(accountStore, config.accountsConfigPath);
      // Keys imported after a removal would still have access to the account
      adminStore.seedApiKeysOnce(config.clients);

      const credentials = config.credentialsMasterKey
        ? new EncryptedCredentialStore(config.credentialsFilePath, config.credentialsMasterKey)
        : null;
      await movePrivateKeys(accountStore, credentials);

      if (sub === 'list') {
        const accounts = accountStore.list();
        if (flags.has('json')) console.log(JSON.stringify(accounts, null, 2));
        else if (accounts.length === 0) console.log('No accounts found. Add one with: account add <alias> --provider <type> --email <address>');
        else for (const a of accounts) console.log(`${a.alias}  [${a.enabled ? 'ENABLED' : 'DISABLED'}]  ${a.email}  ${a.provider}`);
        return;
      }
      if (!target || !['add', 'update', 'enable', 'disable', 'sign-in', 'test', 'remove'].includes(sub ?? '')) {
        throw new Error('Usage: account list | add | update | enable | disable | sign-in | test | remove <alias>. Run with `help` for the settings.');
      }

      const admin = new AccountAdmin({
        accounts: accountStore,
        audit: auditStore,
        credentials,
        actor: 'cli:local',
        lockPath: config.sqliteDbPath,
      });

      if (sub === 'add') {
        const provider = getFlag(flags, 'provider') ?? '';
        const settings = new Map([...flags].filter(([name]) => name !== 'provider'));
        const account = admin.add({ ...accountOptions(settings, provider), alias: target, provider });
        console.log(JSON.stringify({ account, nextStep: signInStep(account) }, null, 2));
        return;
      }
      const current = accountStore.get(target);
      if (sub === 'sign-in') {
        const unknown = [...flags.keys()].find((name) => name !== 'client');
        if (unknown) throw new Error(`Unknown option --${unknown}.`);
        const [{ createConnection }, { SignIns }] = await Promise.all([
          import('../providers/create.js'),
          import('../services/sign-in.js'),
        ]);
        const connect = (account: typeof current) => createConnection(account, credentials, config);
        await signIn(new SignIns({ accounts: accountStore, audit: auditStore, credentials, accountAdmin: () => admin, connect }), accountStore.getStored(current.alias), getFlag(flags, 'client'));
        return;
      }
      if (sub === 'test') {
        // Slow to load, and few commands need it
        const { createConnection, testConnection } = await import('../providers/create.js');
        const result = await testConnection(createConnection(current, credentials, config));
        console.log(JSON.stringify({ alias: current.alias, ...result }, null, 2));
        if (!result.ok) process.exitCode = 1;
        return;
      }
      if (sub === 'remove') {
        if (!flags.has('yes')) {
          throw new Error(
            `This deletes '${current.alias}' (${current.email}) with its stored sign-in, rules and draft records. ` +
              'The mailbox itself does not change. Add --yes to do it.'
          );
        }
        const { account, unusedCredentialKey, ...removed } = await admin.remove(target);
        console.log(JSON.stringify({ removed: account.alias, ...removed }, null, 2));
        if (removed.credential === 'not_deleted') {
          console.error(`Warning: the stored sign-in '${unusedCredentialKey}' could not be deleted. Revoke it with your mail provider.`);
        }
        return;
      }
      const patch = sub === 'update' ? accountOptions(flags, current.provider) : { enabled: sub === 'enable' };
      if (Object.keys(patch).length === 0) throw new Error('Give at least one setting to change.');
      const { account, passwordDeleted } = await admin.update(target, patch);
      console.log(JSON.stringify(account, null, 2));
      if (passwordDeleted) console.error(`Note: the app password was for the previous server and was deleted. ${signInStep(account)}`);
      return;
    }

    if (group === 'password') {
      if (sub === 'status') {
        console.log(JSON.stringify(adminStore.listAdminUsers(), null, 2));
        return;
      }
      if (sub === 'set') {
        const username = getFlag(flags, 'user') ?? 'admin';
        if (flags.has('password')) {
          throw new Error('Other users of this computer can see command lines. Leave --password out and type the password when asked, or pipe it in.');
        }
        const newPassword = await readPassword(`New password for '${username}' (min 8 chars, not shown)`);
        const mustChange = flags.has('require-change');
        const updated = adminStore.setAdminPassword(username, newPassword, {
          mustChangePassword: mustChange,
          revokeSessions: true,
        });
        auditStore.record({
          clientId: 'cli:local',
          account: 'admin',
          action: 'admin_change_password',
          status: 'ok',
          details: { username: updated.username, mustChangePassword: updated.mustChangePassword },
        });
        console.log(
          JSON.stringify(
            {
              ok: true,
              username: updated.username,
              mustChangePassword: updated.mustChangePassword,
              passwordUpdatedAt: updated.passwordUpdatedAt,
              note: 'All existing Web admin sessions have been revoked.',
            },
            null,
            2
          )
        );
        return;
      }
      throw new Error(`Unknown password subcommand: '${sub ?? ''}'. Use 'status' or 'set'.`);
    }

    if (group === 'network') {
      const defaults = {
        bindIp: process.env.BIND_IP?.trim() || '127.0.0.1',
        port: Number.parseInt(process.env.PORT ?? '3840', 10) || 3840,
        listenHost: process.env.HOST?.trim() || undefined,
      };
      if (sub === 'show' || !sub) {
        console.log(JSON.stringify(adminStore.getNetworkSettings(defaults), null, 2));
        return;
      }
      if (sub === 'set') {
        const bindIp = getFlag(flags, 'bind-ip');
        const portRaw = getFlag(flags, 'port');
        const listenHost = getFlag(flags, 'listen-host');
        const port = portRaw !== undefined ? Number.parseInt(portRaw, 10) : undefined;
        const envPath = flags.has('no-env-sync') ? undefined : getEnvFilePath();

        if (bindIp === undefined && port === undefined && listenHost === undefined) {
          throw new Error('Specify at least one of --bind-ip, --port, or --listen-host.');
        }

        const result = adminStore.setNetworkSettings({ bindIp, port, listenHost }, 'cli:local', envPath, defaults);
        auditStore.record({
          clientId: 'cli:local',
          account: 'admin',
          action: 'admin_update_network',
          status: 'ok',
          details: {
            bindIp: result.settings.bindIp,
            port: result.settings.port,
            listenHost: result.settings.listenHost,
            envSync: result.envSync,
          },
        });
        console.log(
          JSON.stringify(
            {
              ...result,
              nextStep:
                'Restart the server (or run: docker compose up -d --force-recreate) for the new Bind IP / Port to take effect.',
            },
            null,
            2
          )
        );
        return;
      }
      throw new Error(`Unknown network subcommand: '${sub}'. Use 'show' or 'set'.`);
    }

    if (group === 'key') {
      if (sub === 'list') {
        const keys = adminStore.listApiKeys();
        if (flags.has('json')) {
          console.log(JSON.stringify(keys, null, 2));
          return;
        }
        if (keys.length === 0) {
          console.log('No API keys found. Create one by running this CLI with: key add <clientId> --accounts <alias> --preset triage-bot');
          return;
        }
        for (const k of keys) {
          const expired = k.expiresAt && Date.parse(k.expiresAt) <= Date.now();
          const status = !k.enabled ? 'DISABLED' : expired ? 'EXPIRED' : 'ENABLED';
          console.log(
            `${k.clientId}  [${status}]  prefix=${k.tokenPrefix}...  accounts=${k.accounts.join(',')}  scopes=${k.scopes.join(',')}  uses=${k.requestCount}` +
              (k.rateLimitPerMin ? `  limit=${k.rateLimitPerMin}/min` : '') +
              (k.allowedIps.length ? `  ips=${k.allowedIps.join(',')}` : '') +
              (k.expiresAt ? `  expires=${k.expiresAt}` : '')
          );
        }
        return;
      }

      if (sub === 'get') {
        if (!target) throw new Error('Usage: key get <clientId>');
        const key = adminStore.getApiKeyByClientId(target);
        if (!key) throw new Error(`API key '${target}' not found.`);
        console.log(JSON.stringify(key, null, 2));
        return;
      }

      if (sub === 'add') {
        if (!target) throw new Error('Usage: key add <clientId> [options]');
        const presetName = getFlag(flags, 'preset');
        const preset = presetName ? ROLE_PRESETS[presetName] : undefined;
        if (presetName && !preset) {
          throw new Error(`Unknown preset '${presetName}'. Run 'presets list' to see valid options.`);
        }
        const accounts = getListFlag(flags, 'accounts');
        if (!accounts?.length) {
          throw new Error("key add requires --accounts: comma-separated account aliases, or '*' for all.");
        }
        const scopes = getListFlag(flags, 'scopes') ?? preset?.scopes ?? ['mail:read'];
        const desc = getFlag(flags, 'desc') ?? preset?.description;
        const expiresAt = getFlag(flags, 'expires-at') ?? null;
        const allowedIps = getListFlag(flags, 'allowed-ips') ?? [];
        const rateRaw = getFlag(flags, 'rate-limit');
        const rateLimitPerMin = rateRaw ? Number.parseInt(rateRaw, 10) : null;

        const { record, rawToken } = adminStore.createApiKey({
          clientId: target,
          description: desc,
          accounts,
          scopes,
          expiresAt,
          allowedIps,
          rateLimitPerMin,
          createdBy: 'cli:local',
        });
        auditStore.record({
          clientId: 'cli:local',
          account: 'admin',
          action: 'admin_create_api_key',
          status: 'ok',
          details: { targetClientId: record.clientId, accounts: record.accounts, scopes: record.scopes },
        });
        console.log(
          JSON.stringify(
            {
              key: record,
              rawToken,
              warning: 'Save rawToken NOW. It is stored only as a SHA-256 hash and cannot be shown again.',
            },
            null,
            2
          )
        );
        return;
      }

      if (sub === 'update') {
        if (!target) throw new Error('Usage: key update <clientId> [options]');
        const existing = adminStore.getApiKeyByClientId(target);
        if (!existing) throw new Error(`API key '${target}' not found.`);

        const presetName = getFlag(flags, 'preset');
        let scopes: PermissionScope[] | undefined;
        if (presetName) {
          const preset = ROLE_PRESETS[presetName];
          if (!preset) throw new Error(`Unknown preset '${presetName}'.`);
          scopes = [...preset.scopes];
        }
        const explicitScopes = getListFlag(flags, 'scopes');
        if (explicitScopes) scopes = explicitScopes as PermissionScope[];

        const addScopes = getListFlag(flags, 'add-scope');
        const removeScopes = getListFlag(flags, 'remove-scope');
        if (addScopes || removeScopes) {
          const set = new Set<string>(scopes ?? existing.scopes);
          for (const s of addScopes ?? []) set.add(s);
          for (const s of removeScopes ?? []) set.delete(s);
          scopes = [...set] as PermissionScope[];
        }

        const expiresFlag = getFlag(flags, 'expires-at');
        const ipsFlag = getFlag(flags, 'allowed-ips');
        const rateFlag = getFlag(flags, 'rate-limit');
        const enabled = flags.has('enable') ? true : flags.has('disable') ? false : undefined;

        const updated = adminStore.updateApiKey(target, {
          description: getFlag(flags, 'desc'),
          accounts: getListFlag(flags, 'accounts'),
          scopes,
          enabled,
          expiresAt: expiresFlag === 'none' ? null : expiresFlag,
          allowedIps: ipsFlag === 'none' ? [] : getListFlag(flags, 'allowed-ips'),
          rateLimitPerMin:
            rateFlag === 'none' ? null : rateFlag !== undefined ? Number.parseInt(rateFlag, 10) : undefined,
        });
        auditStore.record({
          clientId: 'cli:local',
          account: 'admin',
          action: 'admin_update_api_key',
          status: 'ok',
          details: { targetClientId: target, enabled: updated.enabled, accounts: updated.accounts, scopes: updated.scopes },
        });
        console.log(JSON.stringify(updated, null, 2));
        return;
      }

      if (sub === 'rotate') {
        if (!target) throw new Error('Usage: key rotate <clientId>');
        const { record, rawToken } = adminStore.rotateApiKey(target);
        auditStore.record({
          clientId: 'cli:local',
          account: 'admin',
          action: 'admin_rotate_api_key',
          status: 'ok',
          details: { targetClientId: target, newPrefix: record.tokenPrefix },
        });
        console.log(
          JSON.stringify(
            {
              key: record,
              rawToken,
              warning: 'Old token is now INVALID. Save rawToken NOW.',
            },
            null,
            2
          )
        );
        return;
      }

      if (sub === 'enable' || sub === 'disable') {
        if (!target) throw new Error(`Usage: key ${sub} <clientId>`);
        const updated = adminStore.updateApiKey(target, { enabled: sub === 'enable' });
        auditStore.record({
          clientId: 'cli:local',
          account: 'admin',
          action: 'admin_update_api_key',
          status: 'ok',
          details: { targetClientId: target, enabled: updated.enabled },
        });
        console.log(JSON.stringify(updated, null, 2));
        return;
      }

      if (sub === 'delete') {
        if (!target) throw new Error('Usage: key delete <clientId>');
        const deleted = adminStore.deleteApiKey(target);
        if (!deleted) throw new Error(`API key '${target}' not found.`);
        auditStore.record({
          clientId: 'cli:local',
          account: 'admin',
          action: 'admin_delete_api_key',
          status: 'ok',
          details: { targetClientId: target },
        });
        console.log(JSON.stringify({ ok: true, deletedClientId: target }, null, 2));
        return;
      }

      if (sub === 'snippet') {
        if (!target) throw new Error('Usage: key snippet <clientId>');
        const key = adminStore.getApiKeyByClientId(target);
        if (!key) throw new Error(`API key '${target}' not found.`);
        if (flags.has('stdio')) {
          if (process.env.DOCKER_CONTAINER === 'true') throw new Error('stdio needs an installation without Docker.');
          // Full paths: programs with a window often know neither the PATH nor the variables of the shell
          const command = fileURLToPath(new URL('../../scripts/meyay-email-mcp.mjs', import.meta.url));
          const email = {
            command: process.execPath,
            args: [command, 'stdio', key.clientId],
            env: {
              EMAIL_MCP_HOME: process.cwd(),
              ...Object.fromEntries(exportedPaths.map((name) => [name, path.resolve(process.env[name]!.trim())])),
            },
          };
          console.log(JSON.stringify({ mcpServers: { email } }, null, 2));
          if (exportedKey) {
            console.error('Note: CREDENTIALS_MASTER_KEY comes from your environment. If the client does not have it, add it to .env or to "env" above.');
          }
          return;
        }
        const net = adminStore.getNetworkSettings({
          bindIp: process.env.BIND_IP?.trim() || '127.0.0.1',
          port: Number.parseInt(process.env.PORT ?? '3840', 10) || 3840,
          listenHost: process.env.HOST?.trim() || undefined,
        });
        console.log(
          JSON.stringify(
            {
              mcp: {
                email: {
                  type: 'remote',
                  url: `http://${net.bindIp}:${net.port}/mcp`,
                  headers: {
                    Authorization: `Bearer <YOUR_${target.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_TOKEN>`,
                  },
                },
              },
            },
            null,
            2
          )
        );
        return;
      }

      throw new Error(`Unknown key subcommand: '${sub ?? ''}'.`);
    }

    throw new Error(`Unknown command '${group}'. Run with 'help' for usage.`);
  } finally {
    db.close();
  }
}

main().catch((err) => {
  console.error('Error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});

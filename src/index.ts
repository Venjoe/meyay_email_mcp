import { EncryptedCredentialStore } from './auth/crypto-store.js';
import {
  GraphAppCertTokenProvider,
  GraphDelegatedOAuthTokenProvider,
  type AccessTokenProvider,
} from './auth/graph-auth.js';
import { GoogleOAuthTokenProvider } from './auth/google-auth.js';
import { RateLimiter } from './auth/rate-limiter.js';
import { RbacAuthenticator } from './auth/rbac.js';
import { loadConfig } from './config.js';
import { AdminStore } from './db/admin-store.js';
import { AuditStore } from './db/audit-store.js';
import { openDatabase } from './db/database.js';
import { DraftStore } from './db/draft-store.js';
import { PolicyStore } from './db/policy-store.js';
import { loadEnvFile } from './env.js';
import { findExposedFiles } from './home.js';
import { createHttpApp } from './http/app.js';
import { GmailProvider } from './providers/gmail-provider.js';
import { GraphMailProvider } from './providers/graph-provider.js';
import { ImapSession, checkImapReadiness } from './providers/imap-session.js';
import { ImapProvider } from './providers/imap-provider.js';
import type { MailProvider } from './providers/mail-provider.js';
import { MailService } from './services/mail-service.js';

function main() {
  loadEnvFile();
  const config = loadConfig();
  const db = openDatabase(config.sqliteDbPath);
  const secretFiles = [
    config.envFilePath,
    config.credentialsFilePath,
    config.sqliteDbPath,
    ...config.accounts.map((account) => ('privateKeyPath' in account ? account.privateKeyPath : undefined)),
  ].filter((file) => file !== undefined);
  // In the container only the server's own user exists
  const exposed = process.env.DOCKER_CONTAINER === 'true' ? [] : findExposedFiles(process.cwd(), secretFiles);
  if (exposed.length > 0) {
    console.warn(
      JSON.stringify({
        event: 'files_readable_by_others',
        folder: process.cwd(),
        files: exposed,
        detail: 'Other users of this computer can read the keys to your mailboxes. Allow only your own user.',
      })
    );
  }
  const policyStore = new PolicyStore(db);
  const auditStore = new AuditStore(db);
  const draftStore = new DraftStore(db);
  const adminStore = new AdminStore(db);

  // There is no built-in Web Admin password: it comes from the operator, via env or the local CLI
  const adminStatus = adminStore.ensureBootstrapAdmin(config.adminDefaultUser, config.adminDefaultPassword);
  if (adminStatus === 'created') {
    console.log(
      JSON.stringify({ event: 'bootstrap_admin_created', username: config.adminDefaultUser, mustChangePassword: true })
    );
  } else if (adminStatus === 'setup_required' && config.adminUiEnabled) {
    console.log(
      JSON.stringify({
        event: 'admin_setup_required',
        detail: 'Web console login is locked. Run the local CLI command `password set` to create the admin password.',
      })
    );
  }

  // Import clients.json into SQLite once, before any API key has existed
  const seededKeys = adminStore.seedApiKeysOnce(config.clients);
  if (seededKeys > 0) {
    console.log(JSON.stringify({ event: 'api_keys_seeded_from_config', count: seededKeys }));
  }

  const credentialStore = config.credentialsMasterKey
    ? new EncryptedCredentialStore(config.credentialsFilePath, config.credentialsMasterKey)
    : null;

  const providers = new Map<string, MailProvider>();
  const tokenProviders = new Map<string, Pick<AccessTokenProvider, 'checkReadiness'>>();

  for (const account of config.accounts) {
    if (!account.enabled) continue;
    const key = account.alias.toLowerCase();
    if (account.provider === 'gmail_oauth') {
      const tokenProvider = new GoogleOAuthTokenProvider(account, credentialStore);
      tokenProviders.set(key, tokenProvider);
      providers.set(
        key,
        new GmailProvider(account, tokenProvider, {
          gmailBaseUrl: config.gmailBaseUrl,
          defaultMaxChars: config.defaultMaxMessageChars,
        })
      );
      continue;
    }
    if (account.provider === 'imap_password') {
      tokenProviders.set(key, { checkReadiness: () => checkImapReadiness(account, credentialStore) });
      providers.set(
        key,
        new ImapProvider(account, new ImapSession(account, credentialStore), {
          defaultMaxChars: config.defaultMaxMessageChars,
        })
      );
      continue;
    }
    const tokenProvider: AccessTokenProvider =
      account.provider === 'graph_app_cert'
        ? new GraphAppCertTokenProvider(account)
        : new GraphDelegatedOAuthTokenProvider(account, credentialStore);

    tokenProviders.set(key, tokenProvider);
    providers.set(
      key,
      new GraphMailProvider(account, tokenProvider, {
        graphBaseUrl: config.graphBaseUrl,
        defaultMaxChars: config.defaultMaxMessageChars,
      })
    );
  }

  const mailService = new MailService({
    accounts: config.accounts,
    providers,
    policyStore,
    auditStore,
    draftStore,
    maxBatchSize: config.maxBatchSize,
    maxAttachmentBytes: config.maxAttachmentBytes,
    defaultDailySendLimit: config.defaultDailySendLimit,
  });

  const rateLimiter = new RateLimiter(60_000);
  const cleanupTimer = setInterval(() => {
    rateLimiter.cleanup();
    adminStore.cleanupExpiredSessions();
  }, 5 * 60_000);
  cleanupTimer.unref();

  const authenticator = new RbacAuthenticator(config.clients, {
    adminStore,
    rateLimiter,
  });

  const networkSettings = adminStore.getNetworkSettings({
    bindIp: config.bindIp,
    port: config.port,
    listenHost: config.host,
  });

  const app = createHttpApp({
    authenticator,
    mailService,
    allowedCorsOrigins: config.allowedCorsOrigins,
    readinessCheck: () => {
      const accounts = config.accounts
        .filter((a) => a.enabled)
        .map((a) => {
          const tp = tokenProviders.get(a.alias.toLowerCase());
          const status = tp ? tp.checkReadiness() : { ok: false, detail: 'Not initialized' };
          return {
            alias: a.alias,
            provider: a.provider,
            ok: status.ok,
            detail: status.detail,
          };
        });
      return {
        ok: accounts.length === 0 || accounts.every((a) => a.ok),
        accounts,
      };
    },
    admin: {
      enabled: config.adminUiEnabled,
      adminStore,
      auditStore,
      accounts: config.accounts,
      defaultBindIp: config.bindIp,
      defaultPort: config.port,
      defaultListenHost: config.host,
      envFilePath: config.envFilePath,
      sessionTtlHours: config.adminSessionTtlHours,
    },
  });

  // Inside Docker, HOST env controls container interface (usually 0.0.0.0);
  // outside Docker, persisted listenHost / port apply on restart.
  const effectiveHost = process.env.DOCKER_CONTAINER === 'true' ? config.host ?? '0.0.0.0' : networkSettings.listenHost;
  const effectivePort = process.env.DOCKER_CONTAINER === 'true' ? config.port : networkSettings.port;

  const server = app.listen(effectivePort, effectiveHost, (err?: Error) => {
    if (err) {
      console.error(JSON.stringify({ event: 'server_start_failed', detail: err.message }));
      process.exit(1);
    }
    console.log(
      JSON.stringify({
        event: 'server_started',
        folder: process.cwd(),
        listenHost: effectiveHost,
        listenPort: effectivePort,
        configuredBindIp: networkSettings.bindIp,
        configuredPort: networkSettings.port,
        adminUiEnabled: config.adminUiEnabled,
        adminUrl: config.adminUiEnabled ? `http://${networkSettings.bindIp}:${networkSettings.port}/admin` : null,
        accounts: config.accounts.filter((a) => a.enabled).map((a) => a.alias),
        apiKeyCount: adminStore.listApiKeys().length,
      })
    );
  });

  const shutdown = (signal: string) => {
    console.log(JSON.stringify({ event: 'server_stopping', signal }));
    clearInterval(cleanupTimer);
    server.close(() => {
      db.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  if (process.platform === 'win32') {
    // Ctrl+Break, and closing the console window
    process.on('SIGBREAK', () => shutdown('SIGBREAK'));
    process.on('SIGHUP', () => shutdown('SIGHUP'));
  }
}

try {
  main();
} catch (err) {
  console.error(JSON.stringify({ event: 'server_start_failed', detail: err instanceof Error ? err.message : String(err) }));
  process.exit(1);
}

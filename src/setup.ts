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
import { GmailProvider } from './providers/gmail-provider.js';
import { GraphMailProvider } from './providers/graph-provider.js';
import { ImapSession, checkImapReadiness } from './providers/imap-session.js';
import { ImapProvider } from './providers/imap-provider.js';
import type { MailProvider } from './providers/mail-provider.js';
import { MailService } from './services/mail-service.js';

/** Reads the settings and prepares everything that does not depend on how clients connect. */
export function setUp(limits: { maxAttachmentBytes?: number } = {}) {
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
    lockPath: config.sqliteDbPath === ':memory:' ? undefined : config.sqliteDbPath,
    maxBatchSize: config.maxBatchSize,
    maxAttachmentBytes: Math.min(config.maxAttachmentBytes, limits.maxAttachmentBytes ?? Infinity),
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

  return { config, db, adminStore, auditStore, tokenProviders, mailService, authenticator, cleanupTimer };
}

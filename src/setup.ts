import { EncryptedCredentialStore } from './auth/crypto-store.js';
import { RateLimiter } from './auth/rate-limiter.js';
import { RbacAuthenticator } from './auth/rbac.js';
import { loadConfig } from './config.js';
import { AccountStore } from './db/account-store.js';
import { AdminStore } from './db/admin-store.js';
import { AuditStore } from './db/audit-store.js';
import { openDatabase } from './db/database.js';
import { DraftStore } from './db/draft-store.js';
import { PolicyStore } from './db/policy-store.js';
import { loadEnvFile } from './env.js';
import { findExposedFiles } from './home.js';
import { createConnection } from './providers/create.js';
import { AccountAdmin, importAccounts, movePrivateKeys } from './services/account-admin.js';
import { AccountRegistry } from './services/account-registry.js';
import type { AccountConfig } from './types.js';
import { MailService } from './services/mail-service.js';
import { SignIns } from './services/sign-in.js';

/** Reads the settings and prepares everything that does not depend on how clients connect. */
export async function setUp(limits: { maxAttachmentBytes?: number } = {}) {
  loadEnvFile();
  const config = loadConfig();
  const db = openDatabase(config.sqliteDbPath);
  const accountStore = new AccountStore(db);
  importAccounts(accountStore, config.accountsConfigPath);
  if (accountStore.list().length === 0) {
    console.error(JSON.stringify({ event: 'no_accounts', detail: 'Add one with the CLI command `account add`.' }));
  }
  const credentialStore = config.credentialsMasterKey
    ? new EncryptedCredentialStore(config.credentialsFilePath, config.credentialsMasterKey)
    : null;
  await movePrivateKeys(accountStore, credentialStore);
  const secretFiles = [
    config.envFilePath,
    config.credentialsFilePath,
    config.sqliteDbPath,
    ...accountStore.list().map((account) => ('privateKeyPath' in account ? account.privateKeyPath : undefined)),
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

  const connect = (account: AccountConfig) => createConnection(account, credentialStore, config);
  const accounts = new AccountRegistry(accountStore, connect);

  const accountAdmin = (actor: string) =>
    new AccountAdmin({ accounts: accountStore, audit: auditStore, credentials: credentialStore, actor, lockPath: config.sqliteDbPath });

  const signIns = new SignIns({ accounts: accountStore, audit: auditStore, credentials: credentialStore, accountAdmin, connect });

  const mailService = new MailService({
    accounts,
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

  return { config, db, adminStore, auditStore, accounts, accountAdmin, signIns, mailService, authenticator, cleanupTimer };
}

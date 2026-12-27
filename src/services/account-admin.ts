import fs from 'node:fs';
import path from 'node:path';
import { createCertificate, readCertificatePair, thumbprint, type CertificatePair } from '../auth/certificate.js';
import type { EncryptedCredentialStore, StoredCredential } from '../auth/crypto-store.js';
import { withFileLock } from '../auth/file-lock.js';
import type { AccountStore, RemovedAccount } from '../db/account-store.js';
import type { AuditStore } from '../db/audit-store.js';
import { parseAccount } from '../config.js';
import { signInServers } from '../providers/imap-session.js';
import { AppError, type AccountConfig, type ImapAccountConfig } from '../types.js';

const HOTMAIL_SCOPES = ['offline_access', 'Mail.ReadWrite', 'Mail.Send', 'User.Read'].map((scope) =>
  scope.includes('.') ? `https://graph.microsoft.com/${scope}` : scope
);

/** Imports the accounts file once, and says so when later changes have no effect. Not on stdout, where the CLI prints JSON. */
export function importAccounts(store: AccountStore, file: string): void {
  const result = store.importOnce(file);
  if (result.status === 'imported') {
    console.error(JSON.stringify({ event: 'accounts_imported_from_config', count: result.count }));
  } else if (result.status === 'ignored_change') {
    const detail = 'This file is no longer read, and its changes have no effect. Use the CLI command `account`.';
    console.error(JSON.stringify({ event: 'accounts_file_ignored', file, detail }));
  }
}

/** Stands for IDs that are known only after the certificate was registered. */
const PENDING = 'PENDING';

/** How to store the sign-in of an account. */
export function signInStep(account: AccountConfig): string {
  const { alias } = account;
  switch (account.provider) {
    case 'imap_password':
      return `Enter its app password: account sign-in ${alias}`;
    case 'gmail_oauth':
      return `Sign in: account sign-in ${alias}. See scripts/setup-gmail-notes.md.`;
    case 'graph_delegated_oauth':
    case 'imap_oauth':
      return `Sign in: account sign-in ${alias}`;
    case 'graph_app_cert':
      return account.enabled
        ? `Create a new certificate: m365-account cert ${alias} --renew. Then register it, and run m365-account enable ${alias} ${account.tenantId} ${account.clientId}. See scripts/setup-m365-app-notes.md.`
        : `Create a certificate: m365-account cert ${alias}. Then have the app registered, and run m365-account enable ${alias} TENANT_ID CLIENT_ID. See scripts/setup-m365-app-notes.md.`;
  }
}

/** No alias has a colon, so only an account with a credential key of its own could have the same. */
function certificateKey(accounts: AccountStore, alias: string): string {
  let key = `cert:${alias.toLowerCase()}`;
  while (accounts.usesCredential(key, alias)) key += '-cert';
  return key;
}

/**
 * Earlier versions read private keys from files. This stores them encrypted, once. The files stay, because
 * deleting them is up to their owner. An account whose key cannot be moved keeps using its file.
 */
export async function movePrivateKeys(accounts: AccountStore, credentials: EncryptedCredentialStore | null): Promise<void> {
  for (const { config: account, version } of accounts.listStored()) {
    if (account.provider !== 'graph_app_cert' || account.credentialKey || !account.privateKeyPath) continue;
    const { alias } = account;
    const file = path.resolve(account.privateKeyPath);
    const isCurrent = () => accounts.listStored().some((stored) => stored.config.alias === alias && stored.version === version);
    try {
      const isPending = account.certThumbprint === PENDING;
      if (!fs.existsSync(file)) throw new Error('The file is missing. m365-account cert --renew creates a new certificate.');
      if (!credentials) throw new Error('CREDENTIALS_MASTER_KEY is not configured.');
      const privateKey = fs.readFileSync(file, 'utf8');
      const certificateFile = file.replace(/\.key\.pem$/, '.crt.pem');
      let pair: CertificatePair | undefined;
      if (certificateFile !== file && fs.existsSync(certificateFile)) {
        const inUse = account.certThumbprint.replace(/:/g, '').trim().toUpperCase();
        try {
          pair = readCertificatePair(`${privateKey}\n${fs.readFileSync(certificateFile, 'utf8')}`);
          if (!isPending && thumbprint(pair.certificate) !== inUse) pair = undefined;
        } catch (err) {
          // An account in use signs in with its key and the configured thumbprint, as before
          if (isPending) throw err;
        }
      }
      if (isPending && !pair) throw new Error(`${certificateFile} is missing.`);
      const updatedAt = new Date().toISOString();
      const credentialKey = certificateKey(accounts, alias);
      await credentials.set(credentialKey, isPending ? { next: pair, updatedAt } : { privateKey, ...pair, updatedAt }, () => {
        if (!isCurrent()) throw new Error('The account was changed meanwhile.');
      });
      if (isCurrent()) accounts.update(alias, { credentialKey, privateKeyPath: null });
      const detail = 'The private key is now in the encrypted credential store. Make a backup of data/ and .env, then delete the file.';
      console.error(JSON.stringify({ event: 'private_key_moved', account: alias, file, detail }));
    } catch (err) {
      // Another process was faster
      if (!isCurrent()) continue;
      const detail = err instanceof Error ? err.message : String(err);
      console.error(JSON.stringify({ event: 'private_key_not_moved', account: alias, file, detail }));
    }
  }
}

const isImap = (account: AccountConfig): account is ImapAccountConfig => ['imap_password', 'imap_oauth'].includes(account.provider);

/** Whether a stored sign-in would go to another server than the one that it was entered for. */
function changesServer(before: ImapAccountConfig, after: AccountConfig): boolean {
  return isImap(after) && signInServers(before) !== signInServers(after);
}

/** Adding, changing and removing accounts, for the CLI and the web console, with an entry in the audit log. */
export class AccountAdmin {
  private readonly accounts: AccountStore;
  private readonly audit: AuditStore;
  private readonly credentials: EncryptedCredentialStore | null;
  private readonly actor: string;
  private readonly lockPath: string;

  /** `lockPath` is the one of MailService. */
  constructor(options: {
    accounts: AccountStore;
    audit: AuditStore;
    credentials: EncryptedCredentialStore | null;
    actor: string;
    lockPath: string;
  }) {
    const { accounts, audit, credentials, actor, lockPath } = options;
    this.accounts = accounts;
    this.audit = audit;
    this.credentials = credentials;
    this.actor = actor;
    this.lockPath = lockPath;
  }

  /** Waits for a draft that is being saved or sent. Those waiting behind it are refused by MailService. */
  private whenIdle<T>(alias: string, task: () => T | Promise<T>, seenVersion?: string): Promise<T> {
    const { id, config: { alias: name } } = this.accounts.getStored(alias);
    const run = async () => {
      const now = this.accounts.getStored(alias);
      if (now.id !== id || (seenVersion !== undefined && now.version !== seenVersion)) {
        throw new AppError('ACCOUNT_CHANGED', `'${name}' was changed or replaced meanwhile. Nothing was done.`, 409);
      }
      return task();
    };
    return withFileLock(`${this.lockPath}.${name.toLowerCase()}`, run, {
      code: 'ACCOUNT_BUSY',
      message: `A server is changing or sending a draft of '${name}'. Nothing was done. Try again.`,
    });
  }

  private record(action: string, alias: string, details: Record<string, unknown>): void {
    this.audit.record({
      clientId: this.actor,
      account: 'admin',
      action,
      status: 'ok',
      details: { targetAccount: alias, ...details },
    });
  }

  /** The settings of a new account with their defaults, after checking its sign-in cannot be mixed up with another. */
  private complete(input: Record<string, unknown>): Record<string, unknown> {
    const alias = String(input.alias ?? '');
    const defaults: Record<string, unknown> = { displayName: input.email, credentialKey: alias.toLowerCase() };
    if (input.provider === 'graph_delegated_oauth') defaults.scopes = HOTMAIL_SCOPES;
    if (input.provider === 'graph_app_cert') {
      defaults.credentialKey = certificateKey(this.accounts, alias);
      // `m365-account enable` fills these in
      const pending = ['tenantId', 'clientId', 'certThumbprint'].filter((field) => !input[field]);
      for (const field of pending) defaults[field] = PENDING;
      if (pending.length > 0) input = { ...input, enabled: false };
    }
    // The sign-in of another account must not be used by accident, or with a server of someone's choice
    if (input.credentialKey === undefined && this.accounts.usesCredential(alias.toLowerCase())) {
      throw new AppError('CREDENTIAL_KEY_IN_USE', `Another account uses the credential key '${alias.toLowerCase()}'. Choose another name.`, 409);
    }
    // An app password is stored after its account, so this one was left behind by a removal
    if (input.provider === 'imap_password' && input.credentialKey === undefined) {
      if (!this.credentials) throw new AppError('MISSING_MASTER_KEY', 'CREDENTIALS_MASTER_KEY is required for IMAP accounts.', 400);
      if (this.credentials.has(alias.toLowerCase())) throw new AppError('CREDENTIAL_KEY_IN_USE', `A sign-in is still stored under '${alias.toLowerCase()}'. Choose another name.`, 409);
    }
    return { ...defaults, ...input };
  }

  /** The account as add() would save it. */
  draft(input: Record<string, unknown>): AccountConfig {
    return parseAccount(this.complete(input));
  }

  add(input: Record<string, unknown>): AccountConfig {
    const account = this.accounts.add(this.complete(input));
    this.record('admin_add_account', account.alias, { provider: account.provider, enabled: account.enabled });
    return account;
  }

  /**
   * `seenVersion` is the version that the change is based on, if a person has looked at one. A new mail server
   * needs a new sign-in: otherwise changing the address would be a way to get hold of it.
   */
  async update(
    alias: string,
    patch: Record<string, unknown>,
    seenVersion?: string
  ): Promise<{ account: AccountConfig; passwordDeleted: boolean }> {
    let passwordDeleted = false;
    const account = await this.whenIdle(
      alias,
      async () => {
        const before = this.accounts.get(alias);
        const after = this.accounts.preview(alias, patch);
        const missing = Object.entries(after).filter(([, value]) => value === PENDING);
        if (after.enabled && missing.length > 0) {
          const names = missing.map(([field]) => field).join(', ');
          throw new AppError('ACCOUNT_INCOMPLETE', `'${alias}' has no ${names} yet. \`m365-account enable\` fills them in.`, 400);
        }
        if (isImap(before) && changesServer(before, after)) {
          if (this.accounts.usesCredential(before.credentialKey, before.alias)) {
            throw new AppError('CREDENTIAL_SHARED', 'Another account uses the same sign-in, so the mail server cannot be changed.', 409);
          }
          if (!this.credentials) {
            throw new AppError('MISSING_MASTER_KEY', 'CREDENTIALS_MASTER_KEY is required to change the mail server.', 400);
          }
          const { deleted, result } = await this.credentials.deleteThen(before.credentialKey, () => this.accounts.update(alias, patch));
          passwordDeleted = deleted;
          return result;
        }
        return this.accounts.update(alias, patch);
      },
      seenVersion
    );
    this.record('admin_update_account', account.alias, { fields: Object.keys(patch), enabled: account.enabled, passwordDeleted });
    return { account, passwordDeleted };
  }

  /** `replace` gives up a private key file that is missing. */
  private certificateEntry(alias: string, replace = false): { credentials: EncryptedCredentialStore; key: string; assertSame: () => void } {
    const { id, config: found } = this.accounts.getStored(alias);
    let config = found;
    if (config.provider !== 'graph_app_cert') {
      throw new AppError('INVALID_ACCOUNT', `'${config.alias}' is not a graph_app_cert account.`, 400);
    }
    if (!this.credentials) throw new AppError('MISSING_MASTER_KEY', 'CREDENTIALS_MASTER_KEY is required.', 400);
    if (!config.credentialKey) {
      const file = config.privateKeyPath ?? '';
      if (!replace || fs.existsSync(path.resolve(file))) {
        throw new AppError('PRIVATE_KEY_NOT_MOVED', `The private key of '${config.alias}' was not moved from ${file}. See the message above.`, 409);
      }
      config = this.accounts.update(alias, { credentialKey: certificateKey(this.accounts, config.alias), privateKeyPath: null }) as typeof config;
    }
    const assertSame = () => {
      if (this.accounts.getStored(alias).id === id) return;
      throw new AppError('ACCOUNT_CHANGED', `'${config.alias}' was replaced by another account. Nothing was done.`, 409);
    };
    return { credentials: this.credentials, key: config.credentialKey!, assertSame };
  }

  /** Makes the certificate that the account has switched to the only one. */
  private settle(alias: string, entry: StoredCredential | null): StoredCredential | null {
    const account = this.accounts.get(alias);
    if (!entry?.next || !('certThumbprint' in account) || thumbprint(entry.next.certificate) !== account.certThumbprint) return entry;
    return { ...entry.next, updatedAt: new Date().toISOString() };
  }

  /**
   * The public certificate to register: the given or a new one, or the same as before if there already is one.
   * A new one waits for enableCertificate(), so that the account goes on working with the old one.
   */
  async prepareCertificate(alias: string, options: { days: number; renew?: boolean; pair?: CertificatePair }): Promise<string> {
    const { credentials, key, assertSame } = this.certificateEntry(alias, options.renew || options.pair !== undefined);
    return credentials.update(key, async (stored) => {
      assertSame();
      const current = this.settle(alias, stored);
      if (!options.pair) {
        if (current?.next) return { result: current.next.certificate };
        if (current?.certificate && !options.renew) return { result: current.certificate };
        if (current?.privateKey && !options.renew) {
          throw new AppError('CERTIFICATE_UNKNOWN', `Only the private key of '${alias}' is stored. Use --renew to create a new pair.`, 409);
        }
      }
      const next = options.pair ?? createCertificate(`meyay-email-mcp-${alias}`, options.days);
      return { next: { ...current, next, updatedAt: new Date().toISOString() }, result: next.certificate };
    });
  }

  /**
   * Switches to the certificate of prepareCertificate(), after it was registered for this app. The account is
   * saved first: whatever fails after that, both pairs are there and its thumbprint names the right one.
   * `check` can still refuse by throwing, after waiting for others.
   */
  async enableCertificate(
    alias: string,
    ids: { tenantId: string; clientId: string },
    expected: { thumbprint?: string; seenVersion?: string; check?: () => void } = {}
  ): Promise<AccountConfig> {
    const { credentials, key } = this.certificateEntry(alias);
    const switchOver = () =>
      credentials.update(key, async (current) => {
        expected.check?.();
        const certificate = current?.next?.certificate ?? current?.certificate;
        if (!certificate) throw new AppError('MISSING_CERT_KEY', `There is no certificate for '${alias}'; run 'cert ${alias}' first.`, 409);
        if (expected.thumbprint !== undefined && thumbprint(certificate) !== expected.thumbprint) {
          throw new AppError('CERTIFICATE_CHANGED', 'Another certificate was created meanwhile. Nothing was changed. Register the current one.', 409);
        }
        const result = this.accounts.update(alias, { ...ids, certThumbprint: thumbprint(certificate), enabled: true });
        return { next: this.settle(alias, current)!, result };
      });
    const account = await this.whenIdle(alias, switchOver, expected.seenVersion);
    this.record('admin_update_account', account.alias, { fields: [...Object.keys(ids), 'certThumbprint', 'enabled'], enabled: true });
    return account;
  }

  /** Access ends first. A sign-in that could not be deleted is reported, not hidden. */
  async remove(
    alias: string,
    seenVersion?: string
  ): Promise<RemovedAccount & { credential: 'deleted' | 'none' | 'shared' | 'not_deleted' }> {
    const removed = await this.whenIdle(alias, () => this.accounts.remove(alias), seenVersion);
    const hasKey = 'credentialKey' in removed.account;
    let credential: 'deleted' | 'none' | 'shared' | 'not_deleted' = hasKey ? 'shared' : 'none';
    if (removed.unusedCredentialKey) {
      try {
        const key = removed.unusedCredentialKey;
        const deleted = await this.credentials?.delete(key, () => !this.accounts.usesCredential(key));
        credential = deleted === undefined ? 'not_deleted' : deleted ? 'deleted' : 'none';
      } catch {
        credential = 'not_deleted';
      }
    }
    this.record('admin_remove_account', removed.account.alias, {
      provider: removed.account.provider,
      apiKeys: removed.apiKeys,
      rules: removed.rules,
      drafts: removed.drafts,
      credential,
    });
    return { ...removed, credential };
  }
}

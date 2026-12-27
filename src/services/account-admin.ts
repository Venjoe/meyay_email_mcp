import type { EncryptedCredentialStore } from '../auth/crypto-store.js';
import { withFileLock } from '../auth/file-lock.js';
import type { AccountStore, RemovedAccount } from '../db/account-store.js';
import type { AuditStore } from '../db/audit-store.js';
import { AppError, type AccountConfig } from '../types.js';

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

/** Adding, changing and removing accounts, for the CLI and later the web console, with an entry in the audit log. */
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
  private whenIdle<T>(alias: string, task: () => T): Promise<T> {
    const { id, config: { alias: name } } = this.accounts.getStored(alias);
    const run = async () => {
      if (this.accounts.getStored(alias).id === id) return task();
      throw new AppError('ACCOUNT_CHANGED', `'${name}' was replaced by another account. Nothing was done.`, 409);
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

  add(input: Record<string, unknown>): AccountConfig {
    const alias = String(input.alias ?? '');
    const defaults: Record<string, unknown> = { displayName: input.email, credentialKey: alias.toLowerCase() };
    if (input.provider === 'graph_delegated_oauth') defaults.scopes = HOTMAIL_SCOPES;
    if (input.provider === 'graph_app_cert') {
      defaults.privateKeyPath = `./certs/${alias}.key.pem`;
      // `m365-account enable` fills these in
      const pending = ['tenantId', 'clientId', 'certThumbprint'].filter((field) => !input[field]);
      for (const field of pending) defaults[field] = PENDING;
      if (pending.length > 0) input = { ...input, enabled: false };
    }
    const account = this.accounts.add({ ...defaults, ...input });
    this.record('admin_add_account', account.alias, { provider: account.provider, enabled: account.enabled });
    return account;
  }

  async update(alias: string, patch: Record<string, unknown>): Promise<AccountConfig> {
    const missing = Object.entries({ ...this.accounts.get(alias), ...patch }).filter(([, value]) => value === PENDING);
    if (patch.enabled === true && missing.length > 0) {
      const names = missing.map(([field]) => field).join(', ');
      throw new AppError('ACCOUNT_INCOMPLETE', `'${alias}' has no ${names} yet. \`m365-account enable\` fills them in.`, 400);
    }
    const account = await this.whenIdle(alias, () => this.accounts.update(alias, patch));
    this.record('admin_update_account', account.alias, { fields: Object.keys(patch), enabled: account.enabled });
    return account;
  }

  /** Access ends first. A sign-in that could not be deleted is reported, not hidden. */
  async remove(alias: string): Promise<RemovedAccount & { credential: 'deleted' | 'none' | 'shared' | 'not_deleted' }> {
    const removed = await this.whenIdle(alias, () => this.accounts.remove(alias));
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

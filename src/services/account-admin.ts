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

/** How to store the sign-in of an account. */
export function signInStep(account: AccountConfig): string {
  const { alias, email } = account;
  switch (account.provider) {
    case 'imap_password':
      return `Store its app password: imap-password --account ${alias}`;
    case 'gmail_oauth':
      return `Sign in: gmail-oauth login and store, both with --email ${email}, and store with --credential-key ${account.credentialKey}. See scripts/setup-gmail-notes.md.`;
    case 'graph_delegated_oauth':
      return `Sign in, with HOTMAIL_CLIENT_ID=${account.clientId} in .env: hotmail-oauth --email ${email} --credential-key ${account.credentialKey}`;
    case 'graph_app_cert':
      return account.enabled
        ? `Put the private key of the certificate at ${account.privateKeyPath}.`
        : `Create a certificate: m365-account cert ${alias}. Then have the app registered, and run m365-account enable ${alias} TENANT_ID CLIENT_ID. See scripts/setup-m365-app-notes.md.`;
  }
}

/** Whether a stored app password would go to another server than the one that it was entered for. */
function changesServer(before: AccountConfig, after: AccountConfig): boolean {
  if (before.provider !== 'imap_password' || after.provider !== 'imap_password') return false;
  return (['imapHost', 'imapPort', 'smtpHost', 'smtpPort'] as const).some((field) => before[field] !== after[field]);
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
    // The sign-in of another account must not be used by accident, or with a server of someone's choice
    if (input.credentialKey === undefined && this.accounts.usesCredential(alias.toLowerCase())) {
      throw new AppError('CREDENTIAL_KEY_IN_USE', `Another account uses the credential key '${alias.toLowerCase()}'. Choose another name.`, 409);
    }
    // An app password is stored after its account, so this one was left behind by a removal
    if (input.provider === 'imap_password' && input.credentialKey === undefined && this.credentials?.has(alias.toLowerCase())) {
      throw new AppError('CREDENTIAL_KEY_IN_USE', `A sign-in is still stored under '${alias.toLowerCase()}'. Choose another name.`, 409);
    }
    const account = this.accounts.add({ ...defaults, ...input });
    this.record('admin_add_account', account.alias, { provider: account.provider, enabled: account.enabled });
    return account;
  }

  /**
   * `seenVersion` is the version that the change is based on, if a person has looked at one. A new mail server
   * needs the app password again: otherwise changing the address would be a way to get hold of it.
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
        if (changesServer(before, after) && before.provider === 'imap_password') {
          if (this.accounts.usesCredential(before.credentialKey, before.alias)) {
            throw new AppError('CREDENTIAL_SHARED', 'Another account uses the same app password, so the mail server cannot be changed.', 409);
          }
          passwordDeleted = (await this.credentials?.delete(before.credentialKey)) ?? false;
        }
        return this.accounts.update(alias, patch);
      },
      seenVersion
    );
    this.record('admin_update_account', account.alias, { fields: Object.keys(patch), enabled: account.enabled, passwordDeleted });
    return { account, passwordDeleted };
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

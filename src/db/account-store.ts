import crypto from 'node:crypto';
import fs from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import { parseAccount, readAccountsFile } from '../config.js';
import { AppError, type AccountConfig } from '../types.js';
import { transaction } from './database.js';

const IMPORTED = 'accounts_file_sha256';
/** Names with a meaning of their own in rules, audit logs and API keys. */
const RESERVED = ['global', 'admin'];

export interface StoredAccount {
  config: AccountConfig;
  /** Another one when the account was removed and added again. */
  id: number;
  /** Differs whenever the account was changed, or removed and added again. */
  version: string;
}

export interface RemovedAccount {
  account: AccountConfig;
  /** API keys that had access to the account by name. */
  apiKeys: string[];
  rules: number;
  drafts: number;
  /** Set when no other account uses the stored sign-in. */
  unusedCredentialKey?: string;
}

export type ImportResult = { status: 'imported'; count: number } | { status: 'none' | 'done' | 'ignored_change' };

const hashFile = (file: string) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');

/** Whether an already imported file has accounts that will not be imported. */
function hasIgnoredChange(file: string, importedHash: string): boolean {
  try {
    // An empty one is what `init` of earlier versions created
    return hashFile(file) !== importedHash && readAccountsFile(file).length > 0;
  } catch {
    // The file no longer matters, so being unreadable must not stop anything
    return false;
  }
}

export class AccountStore {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  listStored(): StoredAccount[] {
    const rows = this.db.prepare('SELECT id, revision, config_json FROM accounts ORDER BY id').all() as unknown as Array<{
      id: number;
      revision: number;
      config_json: string;
    }>;
    return rows.map((row) => ({ config: parseAccount(JSON.parse(row.config_json)), id: row.id, version: `${row.id}.${row.revision}` }));
  }

  list(): AccountConfig[] {
    return this.listStored().map((row) => row.config);
  }

  get(alias: string): AccountConfig {
    return this.getStored(alias).config;
  }

  getStored(alias: string): StoredAccount {
    const account = this.listStored().find((a) => a.config.alias.toLowerCase() === alias.trim().toLowerCase());
    if (!account) throw new AppError('ACCOUNT_NOT_FOUND', `There is no account '${alias}'.`, 404);
    return account;
  }

  /** Request limits, send limits and locks are kept per account, so a mailbox needs exactly one. */
  private assertOnlyOne(account: AccountConfig): void {
    if (!account.enabled) return;
    const email = account.email.toLowerCase();
    const other = this.list().find(
      (a) => a.enabled && a.email.toLowerCase() === email && a.alias.toLowerCase() !== account.alias.toLowerCase()
    );
    if (other) {
      throw new AppError('DUPLICATE_ACCOUNT', `The enabled account '${other.alias}' already uses ${account.email}.`, 409);
    }
  }

  /** Whether an account, other than the one named `except`, signs in with this entry of the credential store. */
  usesCredential(key: string | undefined, except?: string): boolean {
    return key !== undefined && this.list().some((a) => 'credentialKey' in a && a.credentialKey === key && a.alias !== except);
  }

  private insert(account: AccountConfig): void {
    const now = new Date().toISOString();
    this.db
      .prepare('INSERT INTO accounts (alias, config_json, created_at, updated_at) VALUES (?, ?, ?, ?)')
      .run(account.alias, JSON.stringify(account), now, now);
  }

  private importedHash(): string | undefined {
    const row = this.db.prepare('SELECT value FROM server_settings WHERE key = ?').get(IMPORTED) as { value: string } | undefined;
    return row?.value;
  }

  private markImported(hash: string): void {
    this.db
      .prepare('INSERT OR REPLACE INTO server_settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)')
      .run(IMPORTED, hash, 'import', new Date().toISOString());
  }

  /**
   * Takes over the accounts file of earlier versions. This happens once: later the file would bring back
   * accounts that were removed. A missing or empty file does not count, so it can still be filled in.
   */
  importOnce(file: string): ImportResult {
    const known = this.importedHash();
    if (known !== undefined) return { status: hasIgnoredChange(file, known) ? 'ignored_change' : 'done' };
    if (!fs.existsSync(file)) return { status: 'none' };
    const hash = hashFile(file);
    const accounts = readAccountsFile(file);
    if (accounts.length === 0) return { status: 'none' };
    return transaction(this.db, () => {
      // Another process may have been faster
      if (this.importedHash() !== undefined) return { status: 'done' };
      for (const account of accounts) this.insert(account);
      this.markImported(hash);
      return { status: 'imported', count: accounts.length };
    });
  }

  add(input: unknown): AccountConfig {
    const account = parseAccount(input);
    if (RESERVED.includes(account.alias.toLowerCase())) {
      throw new AppError('INVALID_ALIAS', `'${account.alias}' is reserved. Choose another name.`, 400);
    }
    return transaction(this.db, () => {
      if (this.list().some((a) => a.alias.toLowerCase() === account.alias.toLowerCase())) {
        throw new AppError('ACCOUNT_EXISTS', `There already is an account '${account.alias}'.`, 409);
      }
      this.assertOnlyOne(account);
      this.insert(account);
      // From now on the database is in charge, so a file that appears later must not be imported
      if (this.importedHash() === undefined) this.markImported('');
      return account;
    });
  }

  /** The account with the given fields changed, not yet saved. */
  preview(alias: string, patch: Record<string, unknown>): AccountConfig {
    const current = this.get(alias);
    const merged = { ...current, ...patch, alias: current.alias, provider: current.provider };
    const next = parseAccount(Object.fromEntries(Object.entries(merged).filter(([, value]) => value !== null)));
    this.assertOnlyOne(next);
    return next;
  }

  /** Changes the given fields; null removes an optional one. Name and type of an account are fixed. */
  update(alias: string, patch: Record<string, unknown>): AccountConfig {
    return transaction(this.db, () => {
      const next = this.preview(alias, patch);
      this.db
        .prepare('UPDATE accounts SET config_json = ?, revision = revision + 1, updated_at = ? WHERE alias = ?')
        .run(JSON.stringify(next), new Date().toISOString(), next.alias);
      return next;
    });
  }

  /** Also withdraws all that refers to the account, or a new one of the same name would inherit it. Audit logs stay. */
  remove(alias: string): RemovedAccount {
    return transaction(this.db, () => {
      const account = this.get(alias);
      const name = account.alias.toLowerCase();
      this.db.prepare('DELETE FROM accounts WHERE alias = ?').run(account.alias);

      const apiKeys: string[] = [];
      const keys = this.db.prepare('SELECT client_id, accounts_json FROM api_keys').all() as Array<Record<string, string>>;
      for (const key of keys) {
        const granted = JSON.parse(key.accounts_json!) as string[];
        const left = granted.filter((a) => a.toLowerCase() !== name);
        if (left.length === granted.length) continue;
        this.db
          .prepare('UPDATE api_keys SET accounts_json = ?, updated_at = ? WHERE client_id = ?')
          .run(JSON.stringify(left), new Date().toISOString(), key.client_id!);
        apiKeys.push(key.client_id!);
      }

      // An imported account may have the name that stands for the rules of all accounts
      const rules = RESERVED.includes(name)
        ? 0
        : this.db.prepare('DELETE FROM policy_rules WHERE LOWER(account_scope) = ?').run(name).changes;
      // Sent and replaced ones can still be in the mailbox, and must not be sent if it is added again
      const drafts = this.db.prepare('DELETE FROM draft_records WHERE LOWER(account) = ? AND sent_at IS NULL').run(name).changes;

      const credentialKey = 'credentialKey' in account ? account.credentialKey : undefined;
      return {
        account,
        apiKeys,
        rules: Number(rules),
        drafts: Number(drafts),
        unusedCredentialKey: this.usesCredential(credentialKey) ? undefined : credentialKey,
      };
    });
  }
}

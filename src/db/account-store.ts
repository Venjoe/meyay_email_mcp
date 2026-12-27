import crypto from 'node:crypto';
import fs from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import { parseAccount, readAccountsFile } from '../config.js';
import { AppError, type AccountConfig } from '../types.js';

const IMPORTED = 'accounts_file_sha256';
/** Names with a meaning of their own in rules, audit logs and API keys. */
const RESERVED = ['global', 'admin'];

export interface StoredAccount {
  config: AccountConfig;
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

/** Such as the one that `init` of earlier versions created. */
function isEmptyFile(file: string): boolean {
  try {
    return readAccountsFile(file).length === 0;
  } catch {
    return false;
  }
}

export class AccountStore {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  private transaction<T>(task: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = task();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  listStored(): StoredAccount[] {
    const rows = this.db.prepare('SELECT id, revision, config_json FROM accounts ORDER BY id').all() as unknown as Array<{
      id: number;
      revision: number;
      config_json: string;
    }>;
    return rows.map((row) => ({ config: parseAccount(JSON.parse(row.config_json)), version: `${row.id}.${row.revision}` }));
  }

  list(): AccountConfig[] {
    return this.listStored().map((row) => row.config);
  }

  get(alias: string): AccountConfig {
    const account = this.list().find((a) => a.alias.toLowerCase() === alias.trim().toLowerCase());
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
    if (!fs.existsSync(file)) return { status: 'none' };
    const hash = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    const known = this.importedHash();
    if (known !== undefined) return { status: known === hash || isEmptyFile(file) ? 'done' : 'ignored_change' };
    const accounts = readAccountsFile(file);
    if (accounts.length === 0) return { status: 'none' };
    return this.transaction(() => {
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
    return this.transaction(() => {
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

  /** Changes the given fields; null removes an optional one. Name and type of an account are fixed. */
  update(alias: string, patch: Record<string, unknown>): AccountConfig {
    return this.transaction(() => {
      const current = this.get(alias);
      const merged = { ...current, ...patch, alias: current.alias, provider: current.provider };
      const next = parseAccount(Object.fromEntries(Object.entries(merged).filter(([, value]) => value !== null)));
      this.assertOnlyOne(next);
      this.db
        .prepare('UPDATE accounts SET config_json = ?, revision = revision + 1, updated_at = ? WHERE alias = ?')
        .run(JSON.stringify(next), new Date().toISOString(), current.alias);
      return next;
    });
  }

  /** Also withdraws all that refers to the account, or a new one of the same name would inherit it. Audit logs stay. */
  remove(alias: string): RemovedAccount {
    return this.transaction(() => {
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
      const drafts = this.db.prepare('DELETE FROM draft_records WHERE LOWER(account) = ?').run(name).changes;
      this.db.prepare('DELETE FROM replaced_drafts WHERE LOWER(account) = ?').run(name);

      const credentialKey = 'credentialKey' in account ? account.credentialKey : undefined;
      const shared = this.list().some((a) => 'credentialKey' in a && a.credentialKey === credentialKey);
      return {
        account,
        apiKeys,
        rules: Number(rules),
        drafts: Number(drafts),
        unusedCredentialKey: shared ? undefined : credentialKey,
      };
    });
  }
}

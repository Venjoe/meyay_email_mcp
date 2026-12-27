import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

/** SQLite does not apply the busy timeout to this switch, so others that open a new database at the same moment need a retry. */
function useWal(db: DatabaseSync): void {
  const until = Date.now() + 5000;
  for (;;) {
    try {
      db.exec('PRAGMA journal_mode = WAL;');
      return;
    } catch (err) {
      const isBusy = ((err as { errcode?: number }).errcode ?? 0) % 256 === 5;
      if (!isBusy || Date.now() > until) throw err;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 + Math.random() * 20);
    }
  }
}

export function openDatabase(dbPath: string): DatabaseSync {
  const isMemory = dbPath === ':memory:';
  if (!isMemory) {
    const dir = path.dirname(path.resolve(dbPath));
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  const db = new DatabaseSync(dbPath);
  // First of all: other servers can be opening the same database
  db.exec('PRAGMA busy_timeout = 5000;');
  useWal(db);
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS policy_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      list_type TEXT NOT NULL CHECK (list_type IN ('allowlist', 'blocklist')),
      account_scope TEXT NOT NULL,
      match_field TEXT NOT NULL CHECK (match_field IN ('email', 'domain', 'subdomain', 'reply_to_domain', 'subject_keyword')),
      pattern TEXT NOT NULL,
      reason TEXT,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE (list_type, account_scope, match_field, pattern)
    );

    CREATE INDEX IF NOT EXISTS idx_policy_scope
      ON policy_rules (list_type, account_scope);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT NOT NULL,
      client_id TEXT NOT NULL,
      account TEXT NOT NULL,
      action TEXT NOT NULL,
      old_message_id TEXT,
      new_message_id TEXT,
      from_folder TEXT,
      to_folder TEXT,
      status TEXT NOT NULL CHECK (status IN ('ok', 'blocked', 'error')),
      details_json TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_audit_account_ts
      ON audit_logs (account, timestamp DESC);

    CREATE INDEX IF NOT EXISTS idx_audit_action_ts
      ON audit_logs (action, timestamp DESC);

    CREATE TABLE IF NOT EXISTS draft_records (
      draft_id TEXT NOT NULL,
      account TEXT NOT NULL,
      content_sha256 TEXT NOT NULL,
      created_by TEXT NOT NULL,
      auto_cc_applied INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      sent_at TEXT,
      sent_by TEXT,
      PRIMARY KEY (account, draft_id)
    );

    CREATE TABLE IF NOT EXISTS accounts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alias TEXT NOT NULL UNIQUE COLLATE NOCASE,
      config_json TEXT NOT NULL,
      revision INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS replaced_drafts (
      account TEXT NOT NULL,
      draft_id TEXT NOT NULL,
      PRIMARY KEY (account, draft_id)
    );

    CREATE TABLE IF NOT EXISTS unconfirmed_sends (
      fingerprint TEXT PRIMARY KEY,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS api_keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      client_id TEXT NOT NULL UNIQUE,
      description TEXT,
      token_prefix TEXT NOT NULL,
      token_sha256 TEXT NOT NULL UNIQUE,
      accounts_json TEXT NOT NULL,
      scopes_json TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      expires_at TEXT,
      allowed_ips_json TEXT,
      rate_limit_per_min INTEGER,
      last_used_at TEXT,
      last_used_ip TEXT,
      request_count INTEGER NOT NULL DEFAULT 0,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_api_keys_hash
      ON api_keys (token_sha256);

    CREATE TABLE IF NOT EXISTS admin_users (
      username TEXT PRIMARY KEY,
      password_hash TEXT NOT NULL,
      must_change_password INTEGER NOT NULL DEFAULT 1,
      password_updated_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS admin_sessions (
      token_sha256 TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      csrf_token TEXT NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      FOREIGN KEY (username) REFERENCES admin_users(username) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires
      ON admin_sessions (expires_at);

    CREATE TABLE IF NOT EXISTS server_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  return db;
}

/** Runs `task` as one change: nobody else writes between what it reads and what it writes. */
export function transaction<T>(db: DatabaseSync, task: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = task();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

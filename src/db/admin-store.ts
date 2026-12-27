import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import {
  ALL_PERMISSION_SCOPES,
  AppError,
  type ClientConfig,
  type PermissionScope,
} from '../types.js';
import { transaction } from './database.js';
import { readEnvText } from '../env.js';
import {
  generateApiToken,
  generateSessionToken,
  hashPassword,
  normalizeClientIp,
  verifyPassword,
} from '../auth/password.js';

export interface ApiKeyRecord {
  id: number;
  clientId: string;
  description?: string;
  tokenPrefix: string;
  accounts: string[];
  scopes: PermissionScope[];
  enabled: boolean;
  expiresAt?: string;
  allowedIps: string[];
  rateLimitPerMin?: number;
  lastUsedAt?: string;
  lastUsedIp?: string;
  requestCount: number;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface ApiKeyAuthRecord extends ApiKeyRecord {
  tokenSha256: string;
}

export interface AdminUserRecord {
  username: string;
  mustChangePassword: boolean;
  passwordUpdatedAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface AdminSessionRecord {
  tokenSha256: string;
  username: string;
  csrfToken: string;
  ipAddress?: string;
  userAgent?: string;
  createdAt: string;
  expiresAt: string;
}

export interface NetworkSettings {
  bindIp: string;
  port: number;
  listenHost: string;
  updatedBy?: string;
  updatedAt?: string;
}

export interface NetworkDefaults {
  bindIp: string;
  port: number;
  /** Falls back to the bind IP when unset. */
  listenHost?: string;
}

interface ApiKeyRow {
  id: number;
  client_id: string;
  description: string | null;
  token_prefix: string;
  token_sha256: string;
  accounts_json: string;
  scopes_json: string;
  enabled: number;
  expires_at: string | null;
  allowed_ips_json: string | null;
  rate_limit_per_min: number | null;
  last_used_at: string | null;
  last_used_ip: string | null;
  request_count: number;
  created_by: string;
  created_at: string;
  updated_at: string;
}

interface AdminUserRow {
  username: string;
  password_hash: string;
  must_change_password: number;
  password_updated_at: string;
  created_at: string;
  updated_at: string;
}

interface AdminSessionRow {
  token_sha256: string;
  username: string;
  csrf_token: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
}

const MIN_PASSWORD_LENGTH = 8;

export type BootstrapAdminStatus = 'exists' | 'created' | 'setup_required';

const VALID_SCOPES = new Set<string>(ALL_PERMISSION_SCOPES);

function validateScopes(scopes: string[]): PermissionScope[] {
  const unique = [...new Set(scopes.map((s) => s.trim()).filter(Boolean))];
  if (unique.length === 0) {
    throw new AppError('INVALID_SCOPES', 'At least one permission scope is required.', 400);
  }
  for (const s of unique) {
    if (!VALID_SCOPES.has(s)) {
      throw new AppError('INVALID_SCOPES', `Unknown permission scope '${s}'.`, 400);
    }
  }
  return unique as PermissionScope[];
}

function validateAccounts(accounts: string[]): string[] {
  const unique = [...new Set(accounts.map((a) => a.trim()).filter(Boolean))];
  if (unique.length === 0) {
    throw new AppError('INVALID_ACCOUNTS', 'At least one allowed account (or "*") is required.', 400);
  }
  return unique;
}

function validateClientId(clientId: string): string {
  const trimmed = clientId.trim();
  if (!/^[a-z0-9_.-]{1,64}$/i.test(trimmed)) {
    throw new AppError(
      'INVALID_CLIENT_ID',
      'clientId must be 1-64 characters containing only letters, numbers, "_", ".", or "-".',
      400
    );
  }
  return trimmed;
}

function validateBindIp(bindIp: string): string {
  const trimmed = bindIp.trim();
  if (!trimmed) {
    throw new AppError('INVALID_BIND_IP', 'Bind IP must not be empty.', 400);
  }
  if (trimmed === 'localhost' || net.isIP(trimmed) !== 0) {
    return trimmed;
  }
  throw new AppError('INVALID_BIND_IP', `Invalid IP address '${trimmed}'. Use an IPv4/IPv6 address or 'localhost'.`, 400);
}

function validatePort(port: number): number {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new AppError('INVALID_PORT', 'Port must be an integer between 1 and 65535.', 400);
  }
  return port;
}

function validateAllowedIps(ips: string[] | undefined): string[] {
  if (!ips) return [];
  const cleaned = [...new Set(ips.map((s) => s.trim()).filter(Boolean))];
  for (const entry of cleaned) {
    if (entry === '*') continue;
    if (entry.endsWith('*')) {
      const prefix = entry.slice(0, -1);
      if (!/^[0-9a-fA-F.:]+$/.test(prefix)) {
        throw new AppError('INVALID_ALLOWED_IP', `Invalid IP wildcard pattern '${entry}'.`, 400);
      }
      continue;
    }
    if (net.isIP(normalizeClientIp(entry)) === 0) {
      throw new AppError('INVALID_ALLOWED_IP', `Invalid IP allowlist entry '${entry}'.`, 400);
    }
  }
  return cleaned;
}

function validateExpiresAt(expiresAt: string | null | undefined): string | null {
  if (!expiresAt || !expiresAt.trim()) return null;
  const parsed = Date.parse(expiresAt.trim());
  if (!Number.isFinite(parsed)) {
    throw new AppError('INVALID_EXPIRES_AT', `Invalid ISO timestamp for expiresAt: '${expiresAt}'.`, 400);
  }
  return new Date(parsed).toISOString();
}

function rowToApiKey(row: ApiKeyRow): ApiKeyAuthRecord {
  return {
    id: row.id,
    clientId: row.client_id,
    description: row.description ?? undefined,
    tokenPrefix: row.token_prefix,
    tokenSha256: row.token_sha256,
    accounts: JSON.parse(row.accounts_json) as string[],
    scopes: JSON.parse(row.scopes_json) as PermissionScope[],
    enabled: row.enabled === 1,
    expiresAt: row.expires_at ?? undefined,
    allowedIps: row.allowed_ips_json ? (JSON.parse(row.allowed_ips_json) as string[]) : [],
    rateLimitPerMin: row.rate_limit_per_min ?? undefined,
    lastUsedAt: row.last_used_at ?? undefined,
    lastUsedIp: row.last_used_ip ?? undefined,
    requestCount: row.request_count,
    createdBy: row.created_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function stripHash(record: ApiKeyAuthRecord): ApiKeyRecord {
  const { tokenSha256: _unused, ...publicRecord } = record;
  return publicRecord;
}

/**
 * Safely updates KEY=VALUE lines in a .env file without clobbering unrelated settings.
 */
export function syncEnvFile(envFilePath: string, updates: Record<string, string>): { updated: boolean; detail: string } {
  const requested = path.resolve(envFilePath);
  if (!fs.existsSync(requested)) {
    return { updated: false, detail: `Env file not found at ${requested}; saved to SQLite only.` };
  }
  // Replacing a symlink would leave its target unchanged
  const resolved = fs.lstatSync(requested).isSymbolicLink() ? fs.realpathSync.native(requested) : requested;

  // Reading a pipe of a password manager again would wait for ever
  if (!fs.statSync(resolved).isFile()) return { updated: false, detail: `${requested} is not a regular file; saved to SQLite only.` };

  let content = readEnvText(resolved);
  for (const [key, value] of Object.entries(updates)) {
    // The last of several lines counts, so all are changed
    const lines = new RegExp(`^${key}=.*$`, 'gm');
    if (content.search(lines) >= 0) {
      content = content.replace(lines, `${key}=${value}`);
    } else {
      const separator = content.endsWith('\n') || content.length === 0 ? '' : '\n';
      content += `${separator}${key}=${value}\n`;
    }
  }

  const tmpPath = `${resolved}.${process.pid}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, { mode: 0o600 });
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    // On Docker single-file bind mounts (e.g. ./.env:/app/.env), rename() throws EBUSY.
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // ignore cleanup error
    }
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    // With a read-only root filesystem or directory, the sibling temp file cannot even be created.
    if (code && ['EBUSY', 'EXDEV', 'EROFS', 'EACCES', 'EPERM'].includes(code)) {
      fs.writeFileSync(resolved, content, { mode: 0o600 });
    } else {
      throw err;
    }
  }
  return { updated: true, detail: `Updated ${Object.keys(updates).join(', ')} in ${resolved}` };
}

export class AdminStore {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  // ---- Seeding ----

  hasAdminUser(): boolean {
    return this.db.prepare('SELECT 1 FROM admin_users LIMIT 1').get() !== undefined;
  }

  /**
   * Creates the first Web admin from an operator-chosen bootstrap password. Without one no
   * account exists and the console stays locked until `password set` is run in the local CLI.
   */
  ensureBootstrapAdmin(username: string, bootstrapPassword: string | undefined): BootstrapAdminStatus {
    // Earlier versions seeded a publicly known admin/admin login; drop it if it was never changed
    for (const user of this.listAdminUsers()) {
      if (user.mustChangePassword && this.verifyAdminCredentials(user.username, 'admin')) {
        this.db.prepare('DELETE FROM admin_users WHERE username = ?').run(user.username);
      }
    }
    if (this.hasAdminUser()) return 'exists';
    if (!bootstrapPassword || bootstrapPassword.length < MIN_PASSWORD_LENGTH) return 'setup_required';

    const now = new Date().toISOString();
    const passwordHash = hashPassword(bootstrapPassword);
    this.db
      .prepare(`
        INSERT INTO admin_users (username, password_hash, must_change_password, password_updated_at, created_at, updated_at)
        VALUES (?, ?, 1, ?, ?, ?)
      `)
      .run(username, passwordHash, now, now, now);
    return 'created';
  }

  /** One-time import of clients.json; a no-op once any API key has ever existed. */
  seedApiKeysOnce(clients: ClientConfig[]): number {
    return transaction(this.db, () => {
      // AUTOINCREMENT remembers past rows even after deletion, so revoking every key never
      // causes the next restart to re-import (and thereby resurrect) the old tokens.
      const sequence = this.db.prepare("SELECT seq FROM sqlite_sequence WHERE name = 'api_keys'").get() as
        | { seq: number }
        | undefined;
      if (sequence && Number(sequence.seq) > 0) return 0;

      let inserted = 0;
      const now = new Date().toISOString();
      const stmt = this.db.prepare(`
        INSERT OR IGNORE INTO api_keys (
          client_id, description, token_prefix, token_sha256,
          accounts_json, scopes_json, enabled, expires_at,
          allowed_ips_json, rate_limit_per_min, created_by, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, 1, NULL, '[]', NULL, 'bootstrap', ?, ?)
      `);

      for (const c of clients) {
        // Skip placeholder hashes from example config
        if (!/^[a-f0-9]{64}$/i.test(c.tokenSha256)) continue;
        stmt.run(
          c.clientId,
          c.description ?? null,
          `sha256:${c.tokenSha256.slice(0, 6)}`,
          c.tokenSha256.toLowerCase(),
          JSON.stringify(c.accounts),
          JSON.stringify(c.scopes),
          now,
          now
        );
        inserted += 1;
      }
      return inserted;
    });
  }

  // ---- Admin Users & Auth ----

  getAdminUser(username: string): AdminUserRecord | null {
    const row = this.db
      .prepare('SELECT username, must_change_password, password_updated_at, created_at, updated_at FROM admin_users WHERE username = ?')
      .get(username) as unknown as Omit<AdminUserRow, 'password_hash'> | undefined;
    if (!row) return null;
    return {
      username: row.username,
      mustChangePassword: row.must_change_password === 1,
      passwordUpdatedAt: row.password_updated_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  listAdminUsers(): AdminUserRecord[] {
    const rows = this.db
      .prepare('SELECT username, must_change_password, password_updated_at, created_at, updated_at FROM admin_users ORDER BY username ASC')
      .all() as unknown as Array<Omit<AdminUserRow, 'password_hash'>>;
    return rows.map((row) => ({
      username: row.username,
      mustChangePassword: row.must_change_password === 1,
      passwordUpdatedAt: row.password_updated_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    }));
  }

  verifyAdminCredentials(username: string, password: string): AdminUserRecord | null {
    const row = this.db
      .prepare('SELECT * FROM admin_users WHERE username = ?')
      .get(username.trim()) as unknown as AdminUserRow | undefined;
    if (!row) return null;
    if (!verifyPassword(password, row.password_hash)) return null;
    return {
      username: row.username,
      mustChangePassword: row.must_change_password === 1,
      passwordUpdatedAt: row.password_updated_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  setAdminPassword(
    username: string,
    newPassword: string,
    options?: { mustChangePassword?: boolean; revokeSessions?: boolean; keepSessionHash?: string }
  ): AdminUserRecord {
    const targetUser = username.trim() || 'admin';
    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      throw new AppError('WEAK_PASSWORD', 'Password must be at least 8 characters long.', 400);
    }
    const now = new Date().toISOString();
    const passwordHash = hashPassword(newPassword);
    const mustChange = options?.mustChangePassword ? 1 : 0;

    const existing = this.getAdminUser(targetUser);
    if (existing) {
      this.db
        .prepare(
          'UPDATE admin_users SET password_hash = ?, must_change_password = ?, password_updated_at = ?, updated_at = ? WHERE username = ?'
        )
        .run(passwordHash, mustChange, now, now, targetUser);
    } else {
      this.db
        .prepare(`
          INSERT INTO admin_users (username, password_hash, must_change_password, password_updated_at, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?)
        `)
        .run(targetUser, passwordHash, mustChange, now, now, now);
    }

    if (options?.revokeSessions !== false) {
      if (options?.keepSessionHash) {
        this.db
          .prepare('DELETE FROM admin_sessions WHERE username = ? AND token_sha256 != ?')
          .run(targetUser, options.keepSessionHash);
      } else {
        this.db.prepare('DELETE FROM admin_sessions WHERE username = ?').run(targetUser);
      }
    }

    return this.getAdminUser(targetUser)!;
  }

  // ---- Admin Sessions ----

  createSession(input: {
    username: string;
    ipAddress?: string;
    userAgent?: string;
    ttlHours?: number;
  }): { rawToken: string; session: AdminSessionRecord } {
    this.cleanupExpiredSessions();
    const { rawToken, tokenSha256, csrfToken } = generateSessionToken();
    const now = new Date();
    const ttlHours = Math.max(1, Math.min(input.ttlHours ?? 24, 24 * 30));
    const expiresAt = new Date(now.getTime() + ttlHours * 3600_000).toISOString();

    this.db
      .prepare(`
        INSERT INTO admin_sessions (token_sha256, username, csrf_token, ip_address, user_agent, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        tokenSha256,
        input.username,
        csrfToken,
        input.ipAddress ?? null,
        input.userAgent?.slice(0, 200) ?? null,
        now.toISOString(),
        expiresAt
      );

    return {
      rawToken,
      session: {
        tokenSha256,
        username: input.username,
        csrfToken,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent?.slice(0, 200),
        createdAt: now.toISOString(),
        expiresAt,
      },
    };
  }

  getSessionByRawToken(rawToken: string): AdminSessionRecord | null {
    const hash = cryptoHashSha256(rawToken);
    const row = this.db
      .prepare('SELECT * FROM admin_sessions WHERE token_sha256 = ?')
      .get(hash) as unknown as AdminSessionRow | undefined;
    if (!row) return null;
    if (Date.parse(row.expires_at) <= Date.now()) {
      this.db.prepare('DELETE FROM admin_sessions WHERE token_sha256 = ?').run(hash);
      return null;
    }
    return {
      tokenSha256: row.token_sha256,
      username: row.username,
      csrfToken: row.csrf_token,
      ipAddress: row.ip_address ?? undefined,
      userAgent: row.user_agent ?? undefined,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    };
  }

  /** Whether the login still counts: it ends by logging out, by a new password, or with time. */
  hasSession(tokenSha256: string): boolean {
    const row = this.db.prepare('SELECT expires_at FROM admin_sessions WHERE token_sha256 = ?').get(tokenSha256) as
      | { expires_at: string }
      | undefined;
    return row !== undefined && Date.parse(row.expires_at) > Date.now();
  }

  deleteSessionByHash(tokenSha256: string): void {
    this.db.prepare('DELETE FROM admin_sessions WHERE token_sha256 = ?').run(tokenSha256);
  }

  cleanupExpiredSessions(): void {
    this.db.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').run(new Date().toISOString());
  }

  // ---- API Keys ----

  listApiKeys(): ApiKeyRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM api_keys ORDER BY client_id ASC')
      .all() as unknown as ApiKeyRow[];
    return rows.map((r) => stripHash(rowToApiKey(r)));
  }

  getApiKeyByClientId(clientId: string): ApiKeyRecord | null {
    const row = this.db
      .prepare('SELECT * FROM api_keys WHERE client_id = ?')
      .get(clientId) as unknown as ApiKeyRow | undefined;
    return row ? stripHash(rowToApiKey(row)) : null;
  }

  findApiKeyByTokenHash(tokenSha256: string): ApiKeyAuthRecord | null {
    const row = this.db
      .prepare('SELECT * FROM api_keys WHERE token_sha256 = ?')
      .get(tokenSha256.toLowerCase()) as unknown as ApiKeyRow | undefined;
    return row ? rowToApiKey(row) : null;
  }

  recordApiKeyUsage(clientId: string, ip: string): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        'UPDATE api_keys SET last_used_at = ?, last_used_ip = ?, request_count = request_count + 1 WHERE client_id = ?'
      )
      .run(now, normalizeClientIp(ip) || null, clientId);
  }

  createApiKey(input: {
    clientId: string;
    description?: string;
    accounts: string[];
    scopes: string[];
    expiresAt?: string | null;
    allowedIps?: string[];
    rateLimitPerMin?: number | null;
    createdBy: string;
  }): { record: ApiKeyRecord; rawToken: string } {
    const clientId = validateClientId(input.clientId);
    const existing = this.getApiKeyByClientId(clientId);
    if (existing) {
      throw new AppError('CLIENT_EXISTS', `API key with clientId '${clientId}' already exists.`, 409);
    }

    const accounts = validateAccounts(input.accounts);
    const scopes = validateScopes(input.scopes);
    const expiresAt = validateExpiresAt(input.expiresAt);
    const allowedIps = validateAllowedIps(input.allowedIps);
    const rateLimit =
      input.rateLimitPerMin && input.rateLimitPerMin > 0 ? Math.min(Math.trunc(input.rateLimitPerMin), 10000) : null;

    const { rawToken, tokenPrefix, tokenSha256 } = generateApiToken();
    const now = new Date().toISOString();

    const row = this.db
      .prepare(`
        INSERT INTO api_keys (
          client_id, description, token_prefix, token_sha256,
          accounts_json, scopes_json, enabled, expires_at,
          allowed_ips_json, rate_limit_per_min, created_by, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
        RETURNING *
      `)
      .get(
        clientId,
        input.description?.trim() || null,
        tokenPrefix,
        tokenSha256,
        JSON.stringify(accounts),
        JSON.stringify(scopes),
        expiresAt,
        JSON.stringify(allowedIps),
        rateLimit,
        input.createdBy,
        now,
        now
      ) as unknown as ApiKeyRow;

    return { record: stripHash(rowToApiKey(row)), rawToken };
  }

  updateApiKey(
    clientId: string,
    patch: {
      description?: string | null;
      accounts?: string[];
      /** The accounts that the new list was based on. */
      expectedAccounts?: string[];
      scopes?: string[];
      enabled?: boolean;
      expiresAt?: string | null;
      allowedIps?: string[];
      rateLimitPerMin?: number | null;
    }
  ): ApiKeyRecord {
    // Otherwise saving a description could bring back an account that was removed meanwhile
    return transaction(this.db, () => {
      const existing = this.db
        .prepare('SELECT * FROM api_keys WHERE client_id = ?')
        .get(clientId) as unknown as ApiKeyRow | undefined;
      if (!existing) {
        throw new AppError('CLIENT_NOT_FOUND', `API key '${clientId}' not found.`, 404);
      }

      if (patch.expectedAccounts && JSON.stringify(patch.expectedAccounts) !== existing.accounts_json) {
        throw new AppError('KEY_CHANGED', `The accounts of '${clientId}' changed meanwhile. Reload the page and try again.`, 409);
      }

      const nextDescription =
        patch.description !== undefined ? patch.description?.trim() || null : existing.description;
      const nextAccounts =
        patch.accounts !== undefined ? JSON.stringify(validateAccounts(patch.accounts)) : existing.accounts_json;
      const nextScopes =
        patch.scopes !== undefined ? JSON.stringify(validateScopes(patch.scopes)) : existing.scopes_json;
      const nextEnabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : existing.enabled;
      const nextExpiresAt =
        patch.expiresAt !== undefined ? validateExpiresAt(patch.expiresAt) : existing.expires_at;
      const nextAllowedIps =
        patch.allowedIps !== undefined
          ? JSON.stringify(validateAllowedIps(patch.allowedIps))
          : existing.allowed_ips_json ?? '[]';
      const nextRateLimit =
        patch.rateLimitPerMin !== undefined
          ? patch.rateLimitPerMin && patch.rateLimitPerMin > 0
            ? Math.min(Math.trunc(patch.rateLimitPerMin), 10000)
            : null
          : existing.rate_limit_per_min;

      const now = new Date().toISOString();
      const updated = this.db
        .prepare(`
          UPDATE api_keys
          SET description = ?, accounts_json = ?, scopes_json = ?, enabled = ?,
              expires_at = ?, allowed_ips_json = ?, rate_limit_per_min = ?, updated_at = ?
          WHERE client_id = ?
          RETURNING *
        `)
        .get(
          nextDescription,
          nextAccounts,
          nextScopes,
          nextEnabled,
          nextExpiresAt,
          nextAllowedIps,
          nextRateLimit,
          now,
          clientId
        ) as unknown as ApiKeyRow;

      return stripHash(rowToApiKey(updated));
    });
  }

  rotateApiKey(clientId: string): { record: ApiKeyRecord; rawToken: string } {
    const existing = this.db
      .prepare('SELECT * FROM api_keys WHERE client_id = ?')
      .get(clientId) as unknown as ApiKeyRow | undefined;
    if (!existing) {
      throw new AppError('CLIENT_NOT_FOUND', `API key '${clientId}' not found.`, 404);
    }

    const { rawToken, tokenPrefix, tokenSha256 } = generateApiToken();
    const now = new Date().toISOString();
    const updated = this.db
      .prepare(`
        UPDATE api_keys
        SET token_prefix = ?, token_sha256 = ?, enabled = 1, updated_at = ?
        WHERE client_id = ?
        RETURNING *
      `)
      .get(tokenPrefix, tokenSha256, now, clientId) as unknown as ApiKeyRow;

    return { record: stripHash(rowToApiKey(updated)), rawToken };
  }

  deleteApiKey(clientId: string): boolean {
    const res = this.db.prepare('DELETE FROM api_keys WHERE client_id = ?').run(clientId);
    return Number(res.changes) > 0;
  }

  // ---- Server Network Settings ----

  getNetworkSettings(defaults: NetworkDefaults): NetworkSettings {
    const rows = this.db
      .prepare("SELECT key, value, updated_by, updated_at FROM server_settings WHERE key IN ('bind_ip', 'port', 'listen_host')")
      .all() as unknown as Array<{ key: string; value: string; updated_by: string; updated_at: string }>;

    const map = new Map(rows.map((r) => [r.key, r]));
    const latestTs = rows.map((r) => r.updated_at).sort().at(-1);
    const latestBy = rows.sort((a, b) => a.updated_at.localeCompare(b.updated_at)).at(-1)?.updated_by;

    const portRaw = map.get('port')?.value;
    const parsedPort = portRaw ? Number.parseInt(portRaw, 10) : defaults.port;

    const bindIp = map.get('bind_ip')?.value ?? defaults.bindIp;

    return {
      bindIp,
      port: Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : defaults.port,
      listenHost: map.get('listen_host')?.value ?? defaults.listenHost ?? bindIp,
      updatedBy: latestBy,
      updatedAt: latestTs,
    };
  }

  /**
   * Forgets saved settings that the environment or .env contradicts, and returns their names. Someone who closes the
   * server there must not find it open because of an older value.
   */
  dropOverriddenNetworkSettings(explicit: { bindIp?: string; port?: string; listenHost?: string }): string[] {
    const rows = this.db.prepare('SELECT key, value FROM server_settings').all() as unknown as Array<{ key: string; value: string }>;
    const saved = new Map(rows.map((row) => [row.key, row.value]));
    const differs = (key: string, value?: string) => Boolean(value) && saved.has(key) && saved.get(key) !== value;
    const dropped = new Set<string>();
    if (differs('bind_ip', explicit.bindIp)) dropped.add('bind_ip').add('listen_host');
    if (differs('listen_host', explicit.listenHost)) dropped.add('listen_host');
    if (differs('port', explicit.port)) dropped.add('port');
    for (const key of dropped) this.db.prepare('DELETE FROM server_settings WHERE key = ?').run(key);
    return [...dropped];
  }

  setNetworkSettings(
    input: { bindIp?: string; port?: number; listenHost?: string },
    updatedBy: string,
    envFilePath?: string,
    defaults: NetworkDefaults = { bindIp: '127.0.0.1', port: 3840 }
  ): { settings: NetworkSettings; envSync: { updated: boolean; detail: string } | null; restartRequired: boolean } {
    const now = new Date().toISOString();
    const upsert = this.db.prepare(`
      INSERT INTO server_settings (key, value, updated_by, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET
        value = excluded.value,
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at
    `);

    const isWildcard = (ip: string) => ip === '0.0.0.0' || ip === '::';
    if (input.bindIp !== undefined && input.listenHost === undefined && process.env.DOCKER_CONTAINER !== 'true') {
      // Without Docker the listen host is what counts
      if (isWildcard(this.getNetworkSettings(defaults).listenHost) && !isWildcard(input.bindIp)) input = { ...input, listenHost: input.bindIp };
    }

    const envUpdates: Record<string, string> = {};
    if (input.bindIp !== undefined) {
      const valid = validateBindIp(input.bindIp);
      upsert.run('bind_ip', valid, updatedBy, now);
      envUpdates.BIND_IP = valid;
    }
    if (input.port !== undefined) {
      const valid = validatePort(input.port);
      upsert.run('port', String(valid), updatedBy, now);
      envUpdates.PORT = String(valid);
    }
    if (input.listenHost !== undefined) {
      const valid = validateBindIp(input.listenHost);
      upsert.run('listen_host', valid, updatedBy, now);
      envUpdates.HOST = valid;
    }

    const envSync =
      envFilePath && Object.keys(envUpdates).length > 0
        ? syncEnvFile(envFilePath, envUpdates)
        : null;

    return {
      settings: this.getNetworkSettings(defaults),
      envSync,
      restartRequired: Object.keys(envUpdates).length > 0,
    };
  }
}

import crypto from 'node:crypto';
function cryptoHashSha256(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

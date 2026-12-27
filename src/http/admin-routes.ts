import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { ROLE_PRESETS, normalizeClientIp } from '../auth/password.js';
import type { AdminSessionRecord, AdminStore } from '../db/admin-store.js';
import type { AuditStore } from '../db/audit-store.js';
import { accountFields } from '../config.js';
import { signInStep, type AccountAdmin } from '../services/account-admin.js';
import type { AccountRegistry } from '../services/account-registry.js';
import { ALL_PERMISSION_SCOPES, AppError } from '../types.js';
import { renderAdminUiHtml } from './admin-ui.js';

const SESSION_COOKIE = 'emcp_admin_session';

interface LoginLockout {
  failures: number;
  lockedUntilMs: number;
}

export interface AdminRouterOptions {
  adminStore: AdminStore;
  auditStore: AuditStore;
  accounts: AccountRegistry;
  accountAdmin: (actor: string) => AccountAdmin;
  defaultBindIp: string;
  defaultPort: number;
  defaultListenHost?: string;
  envFilePath?: string;
  sessionTtlHours: number;
}

interface AuthedRequest extends Request {
  adminSession?: AdminSessionRecord;
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    out[key] = decodeURIComponent(val);
  }
  return out;
}

function setSessionCookie(res: Response, rawToken: string, maxAgeSec: number, isSecure: boolean): void {
  const attrs = [
    `${SESSION_COOKIE}=${encodeURIComponent(rawToken)}`,
    'Path=/admin',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAgeSec}`,
  ];
  if (isSecure) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(res: Response): void {
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=0`);
}

function getClientIp(req: Request): string {
  return normalizeClientIp(req.socket.remoteAddress ?? req.ip ?? '');
}

const createKeySchema = z.object({
  clientId: z.string().min(1).max(64),
  description: z.string().max(300).optional(),
  accounts: z.array(z.string().min(1)).min(1),
  scopes: z.array(z.string().min(1)).min(1),
  expiresAt: z.string().nullable().optional(),
  allowedIps: z.array(z.string()).optional(),
  rateLimitPerMin: z.number().int().positive().max(10000).nullable().optional(),
});

const updateKeySchema = z.object({
  description: z.string().max(300).nullable().optional(),
  accounts: z.array(z.string().min(1)).min(1).optional(),
  expectedAccounts: z.array(z.string()).optional(),
  scopes: z.array(z.string().min(1)).min(1).optional(),
  enabled: z.boolean().optional(),
  expiresAt: z.string().nullable().optional(),
  allowedIps: z.array(z.string()).optional(),
  rateLimitPerMin: z.number().int().positive().max(10000).nullable().optional(),
});

/** Settings that name files and stored sign-ins of the server, which only the CLI can change. */
const CLI_ONLY_SETTINGS = ['credentialKey', 'privateKeyPath', 'certThumbprint', 'scopes'];

const accountSettingsSchema = z.record(z.string(), z.union([z.string(), z.number(), z.boolean(), z.null()]));
const createAccountSchema = z.object({ alias: z.string().min(1), provider: z.string(), settings: accountSettingsSchema });
const updateAccountSchema = z.object({ version: z.string(), settings: accountSettingsSchema });
const testAccountSchema = z.object({ version: z.string() });

function assertAccountSettings(provider: string, settings: Record<string, unknown>): void {
  const allowed = accountFields(provider)?.filter((field) => !['alias', 'provider', ...CLI_ONLY_SETTINGS].includes(field));
  if (!allowed) throw new AppError('INVALID_ACCOUNT', `Unknown account type '${provider}'.`, 400);
  const other = Object.keys(settings).find((field) => !allowed.includes(field));
  if (other) throw new AppError('INVALID_ACCOUNT', `'${other}' cannot be set here.`, 400);
  // These appear in commands that the operator copies into a shell
  const unsafe = ['tenantId', 'clientId'].find((field) => settings[field] && !/^[a-z0-9.-]+$/i.test(String(settings[field])));
  if (unsafe) throw new AppError('INVALID_ACCOUNT', `${unsafe}: only letters, digits, dots and hyphens are allowed.`, 400);
}

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1),
  newPassword: z.string().min(8),
});

const networkSchema = z.object({
  bindIp: z.string().min(1).optional(),
  port: z.number().int().min(1).max(65535).optional(),
  listenHost: z.string().min(1).optional(),
});

function parseBody<T>(schema: z.ZodType<T>, body: unknown): T {
  const parsed = schema.safeParse(body);
  if (parsed.success) return parsed.data;
  throw new AppError('INVALID_INPUT', parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '), 400);
}

export function createAdminRouter(options: AdminRouterOptions) {
  const router = express.Router();
  const lockouts = new Map<string, LoginLockout>();
  const MAX_FAILURES = 5;
  const LOCKOUT_MS = 5 * 60_000;

  const uiHtml = renderAdminUiHtml();

  // Serve Web Console HTML
  router.get('/', (_req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.send(uiHtml);
  });

  // Security headers for Admin API
  router.use('/api', (_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });

  // Auth middleware helper
  function requireSession(allowMustChange = false) {
    return (req: AuthedRequest, res: Response, next: NextFunction) => {
      const cookies = parseCookies(req.headers.cookie);
      const rawToken = cookies[SESSION_COOKIE];
      if (!rawToken) {
        res.status(401).json({ code: 'UNAUTHENTICATED', message: 'Admin login required.' });
        return;
      }

      const session = options.adminStore.getSessionByRawToken(rawToken);
      if (!session) {
        clearSessionCookie(res);
        res.status(401).json({ code: 'SESSION_EXPIRED', message: 'Session expired or invalid.' });
        return;
      }

      // CSRF protection on all mutating calls
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        const csrfHeader = req.headers['x-csrf-token'];
        if (typeof csrfHeader !== 'string' || csrfHeader !== session.csrfToken) {
          res.status(403).json({ code: 'CSRF_INVALID', message: 'Missing or invalid CSRF token.' });
          return;
        }
      }

      if (!allowMustChange) {
        const user = options.adminStore.getAdminUser(session.username);
        if (user?.mustChangePassword) {
          res.status(403).json({
            code: 'PASSWORD_CHANGE_REQUIRED',
            message: 'Bootstrap password must be changed before accessing admin resources.',
          });
          return;
        }
      }

      req.adminSession = session;
      next();
    };
  }

  // ---- Auth Endpoints ----

  router.post('/api/auth/login', (req: Request, res: Response) => {
    const ip = getClientIp(req);
    const lock = lockouts.get(ip);
    if (lock && lock.lockedUntilMs > Date.now()) {
      const waitSec = Math.ceil((lock.lockedUntilMs - Date.now()) / 1000);
      res.status(429).json({
        code: 'LOGIN_LOCKED',
        message: `Too many failed attempts. Try again in ${waitSec} seconds.`,
      });
      return;
    }

    const parsed = z
      .object({ username: z.string().min(1), password: z.string().min(1) })
      .safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ code: 'INVALID_INPUT', message: 'Username and password are required.' });
      return;
    }

    if (!options.adminStore.hasAdminUser()) {
      res.status(503).json({
        code: 'ADMIN_SETUP_REQUIRED',
        message: '尚未设置管理员密码。请在服务器本机执行 CLI 命令 password set 完成初始化。',
      });
      return;
    }

    const user = options.adminStore.verifyAdminCredentials(parsed.data.username, parsed.data.password);
    if (!user) {
      const nextFailures = (lock?.failures ?? 0) + 1;
      lockouts.set(ip, {
        failures: nextFailures,
        lockedUntilMs: nextFailures >= MAX_FAILURES ? Date.now() + LOCKOUT_MS : 0,
      });
      options.auditStore.record({
        clientId: `web:${parsed.data.username}`,
        account: 'admin',
        action: 'admin_login_failed',
        status: 'blocked',
        details: { ip, failures: nextFailures },
      });
      res.status(401).json({ code: 'INVALID_CREDENTIALS', message: '用户名或密码错误。' });
      return;
    }

    lockouts.delete(ip);
    const { rawToken, session } = options.adminStore.createSession({
      username: user.username,
      ipAddress: ip,
      userAgent: req.headers['user-agent'],
      ttlHours: options.sessionTtlHours,
    });

    const isSecure = req.secure || req.headers['x-forwarded-proto'] === 'https';
    setSessionCookie(res, rawToken, options.sessionTtlHours * 3600, isSecure);

    options.auditStore.record({
      clientId: `web:${user.username}`,
      account: 'admin',
      action: 'admin_login',
      status: 'ok',
      details: { ip, mustChangePassword: user.mustChangePassword },
    });

    res.json({
      username: user.username,
      mustChangePassword: user.mustChangePassword,
      csrfToken: session.csrfToken,
    });
  });

  router.get('/api/auth/me', requireSession(true), (req: AuthedRequest, res: Response) => {
    const session = req.adminSession!;
    const user = options.adminStore.getAdminUser(session.username);
    if (!user) {
      clearSessionCookie(res);
      res.status(401).json({ code: 'UNAUTHENTICATED', message: 'Admin user not found.' });
      return;
    }
    res.json({
      username: user.username,
      mustChangePassword: user.mustChangePassword,
      passwordUpdatedAt: user.passwordUpdatedAt,
      csrfToken: session.csrfToken,
    });
  });

  router.post('/api/auth/logout', requireSession(true), (req: AuthedRequest, res: Response) => {
    const session = req.adminSession!;
    options.adminStore.deleteSessionByHash(session.tokenSha256);
    clearSessionCookie(res);
    res.json({ ok: true });
  });

  router.post('/api/auth/change-password', requireSession(true), (req: AuthedRequest, res: Response) => {
    const session = req.adminSession!;
    const parsed = changePasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ code: 'INVALID_INPUT', message: '新密码至少需要 8 位字符。' });
      return;
    }

    const verified = options.adminStore.verifyAdminCredentials(session.username, parsed.data.currentPassword);
    if (!verified) {
      res.status(403).json({ code: 'WRONG_PASSWORD', message: '当前密码不正确。' });
      return;
    }

    if (parsed.data.newPassword === parsed.data.currentPassword) {
      res.status(400).json({ code: 'SAME_PASSWORD', message: '新密码不能与当前密码相同。' });
      return;
    }

    const updated = options.adminStore.setAdminPassword(session.username, parsed.data.newPassword, {
      mustChangePassword: false,
      revokeSessions: true,
      keepSessionHash: session.tokenSha256,
    });

    options.auditStore.record({
      clientId: `web:${session.username}`,
      account: 'admin',
      action: 'admin_change_password',
      status: 'ok',
      details: { ip: getClientIp(req) },
    });

    res.json({ ok: true, mustChangePassword: updated.mustChangePassword, passwordUpdatedAt: updated.passwordUpdatedAt });
  });

  /** A form that was opened earlier can still name an account that was removed since. */
  const unknownAccount = (accounts: string[], current: string[] = []): string | undefined => {
    const known = new Set(['*', ...options.accounts.list().map((a) => a.alias), ...current].map((a) => a.toLowerCase()));
    return accounts.find((a) => !known.has(a.trim().toLowerCase()));
  };
  const refuseUnknownAccount = (res: Response, alias: string) =>
    res.status(400).json({ code: 'UNKNOWN_ACCOUNT', message: `账户 '${alias}' 不存在，可能已被删除。请刷新页面后重试。` });

  // ---- Metadata ----

  router.get('/api/meta', requireSession(false), (_req: AuthedRequest, res: Response) => {
    res.json({
      scopes: ALL_PERMISSION_SCOPES,
      accounts: options.accounts.list().map((a) => ({
        alias: a.alias,
        email: a.email,
        displayName: a.displayName,
        enabled: a.enabled,
      })),
      presets: ROLE_PRESETS,
    });
  });

  // ---- Accounts ----

  router.get('/api/accounts', requireSession(false), (_req: AuthedRequest, res: Response) => {
    const accounts = options.accounts.describe().map((entry) => ({ ...entry, signInStep: signInStep(entry.account) }));
    res.json({ accounts });
  });

  router.post('/api/accounts', requireSession(false), (req: AuthedRequest, res: Response) => {
    const { alias, provider, settings } = parseBody(createAccountSchema, req.body);
    assertAccountSettings(provider, settings);
    const account = options.accountAdmin(`web:${req.adminSession!.username}`).add({ ...settings, alias, provider });
    res.status(201).json({ account, signInStep: signInStep(account) });
  });

  router.patch('/api/accounts/:alias', requireSession(false), async (req: AuthedRequest, res: Response) => {
    const alias = String(req.params.alias);
    const { version, settings } = parseBody(updateAccountSchema, req.body);
    const provider = options.accounts.list().find((a) => a.alias === alias)?.provider;
    if (!provider) throw new AppError('ACCOUNT_NOT_FOUND', `There is no account '${alias}'.`, 404);
    assertAccountSettings(provider, settings);
    const { account, passwordDeleted } = await options
      .accountAdmin(`web:${req.adminSession!.username}`)
      .update(alias, settings, version);
    res.json({ account, passwordDeleted, signInStep: signInStep(account) });
  });

  router.delete('/api/accounts/:alias', requireSession(false), async (req: AuthedRequest, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : '';
    const { account, apiKeys, credential } = await options
      .accountAdmin(`web:${req.adminSession!.username}`)
      .remove(String(req.params.alias), version);
    res.json({ removed: account.alias, apiKeys, credential });
  });

  router.post('/api/accounts/:alias/test', requireSession(false), async (req: AuthedRequest, res: Response) => {
    const { version } = parseBody(testAccountSchema, req.body);
    res.json(await options.accounts.test(String(req.params.alias), version));
  });

  // ---- API Key CRUD ----

  router.get('/api/keys', requireSession(false), (_req: AuthedRequest, res: Response) => {
    res.json({ keys: options.adminStore.listApiKeys() });
  });

  router.post('/api/keys', requireSession(false), (req: AuthedRequest, res: Response) => {
    const session = req.adminSession!;
    const parsed = createKeySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ code: 'INVALID_INPUT', message: parsed.error.issues.map((i) => i.message).join('; ') });
      return;
    }
    const unknown = unknownAccount(parsed.data.accounts);
    if (unknown) {
      refuseUnknownAccount(res, unknown);
      return;
    }
    const { record, rawToken } = options.adminStore.createApiKey({
      ...parsed.data,
      createdBy: `web:${session.username}`,
    });
    options.auditStore.record({
      clientId: `web:${session.username}`,
      account: 'admin',
      action: 'admin_create_api_key',
      status: 'ok',
      details: { targetClientId: record.clientId, accounts: record.accounts, scopes: record.scopes },
    });
    res.status(201).json({ key: record, rawToken });
  });

  router.patch('/api/keys/:clientId', requireSession(false), (req: AuthedRequest, res: Response) => {
    const session = req.adminSession!;
    const clientId = String(req.params.clientId ?? '');
    const parsed = updateKeySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ code: 'INVALID_INPUT', message: parsed.error.issues.map((i) => i.message).join('; ') });
      return;
    }
    const current = options.adminStore.getApiKeyByClientId(clientId)?.accounts;
    const unknown = unknownAccount(parsed.data.accounts ?? [], current);
    if (unknown) {
      refuseUnknownAccount(res, unknown);
      return;
    }
    const updated = options.adminStore.updateApiKey(clientId, parsed.data);
    options.auditStore.record({
      clientId: `web:${session.username}`,
      account: 'admin',
      action: 'admin_update_api_key',
      status: 'ok',
      details: {
        targetClientId: clientId,
        enabled: updated.enabled,
        accounts: updated.accounts,
        scopes: updated.scopes,
        expiresAt: updated.expiresAt,
        rateLimitPerMin: updated.rateLimitPerMin,
        allowedIps: updated.allowedIps,
      },
    });
    res.json({ key: updated });
  });

  router.post('/api/keys/:clientId/rotate', requireSession(false), (req: AuthedRequest, res: Response) => {
    const session = req.adminSession!;
    const clientId = String(req.params.clientId ?? '');
    const { record, rawToken } = options.adminStore.rotateApiKey(clientId);
    options.auditStore.record({
      clientId: `web:${session.username}`,
      account: 'admin',
      action: 'admin_rotate_api_key',
      status: 'ok',
      details: { targetClientId: clientId, newPrefix: record.tokenPrefix },
    });
    res.json({ key: record, rawToken });
  });

  router.delete('/api/keys/:clientId', requireSession(false), (req: AuthedRequest, res: Response) => {
    const session = req.adminSession!;
    const clientId = String(req.params.clientId ?? '');
    const deleted = options.adminStore.deleteApiKey(clientId);
    if (!deleted) {
      res.status(404).json({ code: 'CLIENT_NOT_FOUND', message: `API key '${clientId}' not found.` });
      return;
    }
    options.auditStore.record({
      clientId: `web:${session.username}`,
      account: 'admin',
      action: 'admin_delete_api_key',
      status: 'ok',
      details: { targetClientId: clientId },
    });
    res.json({ ok: true, deletedClientId: clientId });
  });

  // ---- Network Settings ----

  router.get('/api/network', requireSession(false), (_req: AuthedRequest, res: Response) => {
    const settings = options.adminStore.getNetworkSettings({
      bindIp: options.defaultBindIp,
      port: options.defaultPort,
      listenHost: options.defaultListenHost,
    });
    res.json({ settings });
  });

  router.put('/api/network', requireSession(false), (req: AuthedRequest, res: Response) => {
    const session = req.adminSession!;
    const parsed = networkSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ code: 'INVALID_INPUT', message: parsed.error.issues.map((i) => i.message).join('; ') });
      return;
    }
    const result = options.adminStore.setNetworkSettings(
      parsed.data,
      `web:${session.username}`,
      options.envFilePath,
      { bindIp: options.defaultBindIp, port: options.defaultPort, listenHost: options.defaultListenHost }
    );
    options.auditStore.record({
      clientId: `web:${session.username}`,
      account: 'admin',
      action: 'admin_update_network',
      status: 'ok',
      details: {
        bindIp: result.settings.bindIp,
        port: result.settings.port,
        listenHost: result.settings.listenHost,
        envSync: result.envSync,
      },
    });
    res.json(result);
  });

  // ---- Audit Logs ----

  router.get('/api/audit', requireSession(false), (req: AuthedRequest, res: Response) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 100;
    const account = typeof req.query.account === 'string' && req.query.account ? req.query.account : undefined;
    const logs = options.auditStore.list({ account, limit: Number.isFinite(limitRaw) ? limitRaw : 100 });
    res.json({ logs });
  });

  // Error handler for AppError inside admin router
  router.use('/api', (err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof AppError) {
      res.status(err.statusCode).json({ code: err.code, message: err.message });
      return;
    }
    res.status(500).json({
      code: 'INTERNAL_ERROR',
      message: err instanceof Error ? err.message : 'Internal server error',
    });
  });

  return router;
}

import crypto from 'node:crypto';
import type { AdminStore, ApiKeyRecord } from '../db/admin-store.js';
import { AppError, type ClientConfig, type ClientPrincipal, type PermissionScope } from '../types.js';
import { isIpAllowed } from './password.js';
import { RateLimiter } from './rate-limiter.js';

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.toLowerCase(), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export interface AuthenticatorOptions {
  adminStore?: AdminStore;
  rateLimiter?: RateLimiter;
}

export class RbacAuthenticator {
  private readonly staticClients: ClientConfig[];
  private readonly adminStore?: AdminStore;
  private readonly rateLimiter: RateLimiter;

  constructor(clients: ClientConfig[], options?: AuthenticatorOptions) {
    this.staticClients = clients;
    this.adminStore = options?.adminStore;
    this.rateLimiter = options?.rateLimiter ?? new RateLimiter(60_000);
  }

  /** Applies the live restrictions of an API key and returns its rights. Only requests count, not the start of a server. */
  private authorizeKey(adminStore: AdminStore, record: ApiKeyRecord, clientIp: string, isRequest = true): ClientPrincipal {
    if (!record.enabled) {
      throw new AppError('TOKEN_DISABLED', `API key '${record.clientId}' is disabled.`, 403);
    }
    if (record.expiresAt && Date.parse(record.expiresAt) <= Date.now()) {
      throw new AppError('TOKEN_EXPIRED', `API key '${record.clientId}' has expired.`, 401);
    }
    if (!isIpAllowed(clientIp, record.allowedIps)) {
      throw new AppError(
        'IP_NOT_ALLOWED',
        `API key '${record.clientId}' is not permitted from IP '${clientIp || 'unknown'}'.`,
        403
      );
    }
    if (isRequest && record.rateLimitPerMin) {
      const limitCheck = this.rateLimiter.check(record.clientId, record.rateLimitPerMin);
      if (!limitCheck.allowed) {
        throw new AppError(
          'RATE_LIMITED',
          `API key '${record.clientId}' exceeded rate limit (${record.rateLimitPerMin}/min). Retry in ${limitCheck.retryAfterSec}s.`,
          429
        );
      }
    }
    if (isRequest) adminStore.recordApiKeyUsage(record.clientId, clientIp);
    return {
      clientId: record.clientId,
      accounts: [...record.accounts],
      scopes: new Set<PermissionScope>(record.scopes),
    };
  }

  /**
   * For a client that started this process itself. Such a client can read the key database anyway, so a
   * token would prove nothing: the name only selects whose rights apply.
   */
  authenticateLocalClient(clientId: string, isRequest = true): ClientPrincipal {
    const record = this.adminStore?.getApiKeyByClientId(clientId);
    if (!this.adminStore || !record) {
      throw new AppError('UNAUTHORIZED', `There is no API key '${clientId}'. Create it with the CLI command \`key add\`.`, 401);
    }
    return this.authorizeKey(this.adminStore, record, '127.0.0.1', isRequest);
  }

  authenticateAuthorizationHeader(authHeader: string | undefined, clientIp = ''): ClientPrincipal {
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new AppError('UNAUTHORIZED', 'Missing or malformed Bearer token.', 401);
    }
    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) {
      throw new AppError('UNAUTHORIZED', 'Empty Bearer token.', 401);
    }

    const tokenHash = sha256Hex(token);

    // Preferred live path: SQLite api_keys (instant revocation, permission edits, expiry, IP, rate limit)
    if (this.adminStore) {
      const record = this.adminStore.findApiKeyByTokenHash(tokenHash);
      if (record && timingSafeHexEqual(tokenHash, record.tokenSha256)) {
        return this.authorizeKey(this.adminStore, record, clientIp);
      }
      throw new AppError('UNAUTHORIZED', 'Invalid Bearer token.', 401);
    }

    // Fallback static mode (used by lightweight unit tests without AdminStore)
    let matched: ClientConfig | undefined;
    for (const client of this.staticClients) {
      if (timingSafeHexEqual(tokenHash, client.tokenSha256)) {
        matched = client;
      }
    }

    if (!matched) {
      throw new AppError('UNAUTHORIZED', 'Invalid Bearer token.', 401);
    }

    return {
      clientId: matched.clientId,
      accounts: [...matched.accounts],
      scopes: new Set<PermissionScope>(matched.scopes),
    };
  }
}

export function hasScope(principal: ClientPrincipal, scope: PermissionScope): boolean {
  return principal.scopes.has(scope);
}

export function assertScope(principal: ClientPrincipal, scope: PermissionScope): void {
  if (!hasScope(principal, scope)) {
    throw new AppError(
      'FORBIDDEN_SCOPE',
      `Client '${principal.clientId}' does not have required scope '${scope}'.`,
      403
    );
  }
}

export function canAccessAccount(principal: ClientPrincipal, accountAlias: string): boolean {
  if (principal.accounts.includes('*')) return true;
  return principal.accounts.some((a) => a.toLowerCase() === accountAlias.toLowerCase());
}

export function assertAccountAccess(principal: ClientPrincipal, accountAlias: string): void {
  if (!canAccessAccount(principal, accountAlias)) {
    throw new AppError(
      'FORBIDDEN_ACCOUNT',
      `Client '${principal.clientId}' is not authorized to access account '${accountAlias}'.`,
      403
    );
  }
}

import crypto from 'node:crypto';
import type { AdminStore } from '../db/admin-store.js';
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
        if (record.rateLimitPerMin) {
          const limitCheck = this.rateLimiter.check(record.clientId, record.rateLimitPerMin);
          if (!limitCheck.allowed) {
            throw new AppError(
              'RATE_LIMITED',
              `API key '${record.clientId}' exceeded rate limit (${record.rateLimitPerMin}/min). Retry in ${limitCheck.retryAfterSec}s.`,
              429
            );
          }
        }
        this.adminStore.recordApiKeyUsage(record.clientId, clientIp);
        return {
          clientId: record.clientId,
          accounts: [...record.accounts],
          scopes: new Set<PermissionScope>(record.scopes),
        };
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

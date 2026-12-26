import crypto from 'node:crypto';
import type { PermissionScope } from '../types.js';

const SCRYPT_KEYLEN = 64;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 } as const;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN, SCRYPT_PARAMS).toString('hex');
  return `scrypt$${SCRYPT_PARAMS.N}$${SCRYPT_PARAMS.r}$${SCRYPT_PARAMS.p}$${salt}$${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const n = Number.parseInt(parts[1] ?? '', 10);
  const r = Number.parseInt(parts[2] ?? '', 10);
  const p = Number.parseInt(parts[3] ?? '', 10);
  const salt = parts[4] ?? '';
  const expectedHex = parts[5] ?? '';
  if (!n || !r || !p || !salt || !expectedHex) return false;

  try {
    const derived = crypto.scryptSync(password, salt, expectedHex.length / 2, { N: n, r, p });
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function generateApiToken(): { rawToken: string; tokenPrefix: string; tokenSha256: string } {
  const rawToken = `emcp_${crypto.randomBytes(32).toString('base64url')}`;
  const tokenPrefix = rawToken.slice(0, 12);
  const tokenSha256 = crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
  return { rawToken, tokenPrefix, tokenSha256 };
}

export function generateSessionToken(): { rawToken: string; tokenSha256: string; csrfToken: string } {
  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenSha256 = crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
  const csrfToken = crypto.randomBytes(24).toString('base64url');
  return { rawToken, tokenSha256, csrfToken };
}

export function normalizeClientIp(rawIp: string | undefined | null): string {
  if (!rawIp) return '';
  const trimmed = rawIp.trim();
  if (trimmed.startsWith('::ffff:')) return trimmed.slice('::ffff:'.length);
  return trimmed;
}

/**
 * Matches an incoming IP against an allowlist entry:
 * - exact IP (e.g. "127.0.0.1", "100.64.0.12")
 * - wildcard prefix (e.g. "100.64.*")
 * - "*" matches any IP
 */
export function isIpAllowed(clientIp: string, allowedIps: string[] | undefined | null): boolean {
  if (!allowedIps || allowedIps.length === 0) return true;
  const ip = normalizeClientIp(clientIp);
  if (!ip) return false;

  for (const entryRaw of allowedIps) {
    const entry = normalizeClientIp(entryRaw);
    if (!entry) continue;
    if (entry === '*') return true;
    if (entry.endsWith('*')) {
      const prefix = entry.slice(0, -1);
      if (ip.startsWith(prefix)) return true;
    } else if (ip === entry) {
      return true;
    }
  }
  return false;
}

export const ROLE_PRESETS: Record<string, { label: string; description: string; scopes: PermissionScope[] }> = {
  'triage-bot': {
    label: 'Triage Bot (Anti-Spam)',
    description: 'Read, analyze security, move between Inbox/Junk/Archive, flag/tag. Cannot trash, draft, or send.',
    scopes: ['mail:read', 'mail:analyze', 'mail:move', 'mail:update', 'policy:read', 'audit:read'],
  },
  'assistant-agent': {
    label: 'Daily Assistant',
    description: 'Read, analyze, move, soft-delete to trash, undo moves, and create/edit drafts. Cannot send.',
    scopes: [
      'mail:read',
      'mail:analyze',
      'mail:move',
      'mail:trash',
      'mail:update',
      'draft:write',
      'policy:read',
      'audit:read',
      'audit:undo',
    ],
  },
  'approved-sender': {
    label: 'Approved Draft Sender',
    description: 'Read drafts and send ONLY human-approved drafts via SHA-256 verification.',
    scopes: ['mail:read', 'draft:write', 'draft:send', 'audit:read'],
  },
  'policy-admin': {
    label: 'Policy & Allowlist Admin',
    description: 'Manage allowlist/blocklist rules and override allowlist protection when authorized.',
    scopes: [
      'mail:read',
      'mail:analyze',
      'mail:move',
      'mail:trash',
      'mail:move:override_whitelist',
      'mail:update',
      'policy:read',
      'policy:write',
      'audit:read',
      'audit:undo',
    ],
  },
  'security-auditor': {
    label: 'Security Auditor (Read-Only)',
    description: 'Strictly read-only access to messages, security analyzer, policy rules, and audit logs.',
    scopes: ['mail:read', 'mail:analyze', 'policy:read', 'audit:read'],
  },
};

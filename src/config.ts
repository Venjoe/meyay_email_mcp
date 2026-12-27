import { X509Certificate } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { ALL_PERMISSION_SCOPES, AppError, type AccountConfig, type ClientConfig, type ServerConfig } from './types.js';

const scopeSchema = z.enum(ALL_PERMISSION_SCOPES as [string, ...string[]]);

const graphAppCertSchema = z.object({
  alias: z.string().min(1).regex(/^[a-z0-9_-]+$/i),
  email: z.string().email(),
  displayName: z.string().min(1),
  provider: z.literal('graph_app_cert'),
  tenantId: z.string().min(1),
  clientId: z.string().min(1),
  certThumbprint: z.string().min(1),
  credentialKey: z.string().min(1).optional(),
  privateKeyPath: z.string().min(1).optional(),
  autoCcSelf: z.boolean().default(true),
  dailySendLimit: z.number().int().positive().max(500).default(20),
  enabled: z.boolean().default(true),
});

const graphDelegatedOAuthSchema = z.object({
  alias: z.string().min(1).regex(/^[a-z0-9_-]+$/i),
  email: z.string().email(),
  displayName: z.string().min(1),
  provider: z.literal('graph_delegated_oauth'),
  tenantId: z.string().min(1).default('consumers'),
  clientId: z.string().min(1),
  credentialKey: z.string().min(1),
  scopes: z.array(z.string().min(1)).min(1),
  autoCcSelf: z.boolean().default(true),
  dailySendLimit: z.number().int().positive().max(500).default(20),
  enabled: z.boolean().default(true),
});

const gmailOAuthSchema = z.object({
  alias: z.string().min(1).regex(/^[a-z0-9_-]+$/i),
  email: z.string().email(),
  displayName: z.string().min(1),
  provider: z.literal('gmail_oauth'),
  credentialKey: z.string().min(1),
  autoCcSelf: z.boolean().default(true),
  dailySendLimit: z.number().int().positive().max(500).default(20),
  enabled: z.boolean().default(true),
});

/** Keeps only the certificates, in one form. Its messages never quote the text, which could be a private key. */
const certificateSchema = z.string().max(50_000).transform((text, ctx) => {
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  try {
    if (blocks.length === 0 || text.includes('PRIVATE KEY')) throw new Error();
    return blocks.map((block) => new X509Certificate(block).toString().trim()).join('\n');
  } catch {
    ctx.addIssue({ code: 'custom', message: 'must be the public certificate in PEM form (-----BEGIN CERTIFICATE-----), without a private key' });
    return z.NEVER;
  }
});

/** The client secret and the refresh token are sent there. */
const httpsUrl = z.string().refine((value) => {
  if (!URL.canParse(value)) return false;
  const { protocol, username, password } = new URL(value);
  return protocol === 'https:' && !username && !password;
}, 'must be an https:// address without a user name or password');
const securitySchema = z.enum(['tls', 'starttls']).optional();

const imapPasswordSchema = z.object({
  alias: z.string().min(1).regex(/^[a-z0-9_-]+$/i),
  email: z.string().email(),
  displayName: z.string().min(1),
  provider: z.literal('imap_password'),
  imapHost: z.string().min(1),
  imapPort: z.number().int().positive().max(65535).default(993),
  imapSecurity: securitySchema,
  smtpHost: z.string().min(1),
  smtpPort: z.number().int().positive().max(65535).default(465),
  smtpSecurity: securitySchema,
  tlsCertificate: certificateSchema.optional(),
  credentialKey: z.string().min(1),
  trustedAuthservId: z
    .string()
    .regex(/^[a-z0-9-]+(\.[a-z0-9-]+)*$/i, 'trustedAuthservId must be a host name such as mail.example.com')
    .optional(),
  autoCcSelf: z.boolean().default(true),
  dailySendLimit: z.number().int().positive().max(500).default(20),
  enabled: z.boolean().default(true),
});

const imapOAuthSchema = imapPasswordSchema.extend({
  provider: z.literal('imap_oauth'),
  clientId: z.string().min(1),
  scopes: z.preprocess((value) => (typeof value === 'string' ? value.split(/[\s,]+/).filter(Boolean) : value), z.array(z.string().min(1)).min(1)),
  tokenUrl: httpsUrl,
  deviceUrl: httpsUrl.optional(),
  authorizeUrl: httpsUrl.optional(),
});

const accountSchema = z.discriminatedUnion('provider', [
  graphAppCertSchema,
  graphDelegatedOAuthSchema,
  gmailOAuthSchema,
  imapPasswordSchema,
  imapOAuthSchema,
]);

const accountsFileSchema = z.object({ accounts: z.array(accountSchema) });

/** The settings that an account of this type can have, or undefined for an unknown type. */
export function accountFields(provider: string): string[] | undefined {
  const schema = accountSchema.options.find((option) => option.shape.provider.value === provider);
  return schema && Object.keys(schema.shape);
}

/** Checks an account and fills in defaults. The message names each wrong setting, for people. */
export function parseAccount(input: unknown): AccountConfig {
  const result = accountSchema.safeParse(input);
  if (result.success) {
    const account = result.data as AccountConfig;
    if (account.provider === 'imap_oauth' && !account.deviceUrl && !account.authorizeUrl) {
      throw new AppError('INVALID_ACCOUNT', 'Invalid account settings. deviceUrl or authorizeUrl is needed to sign in.', 400);
    }
    return account;
  }
  const problems = result.error.issues.map((issue) => `${issue.path.join('.') || 'account'}: ${issue.message}`);
  throw new AppError('INVALID_ACCOUNT', `Invalid account settings. ${problems.join('; ')}`, 400);
}

/** Unedited entries copied from config/clients.example.json. */
function isPlaceholderClient(entry: unknown): boolean {
  const hash = (entry as { tokenSha256?: unknown } | null)?.tokenSha256;
  return typeof hash === 'string' && hash.startsWith('REPLACE_WITH');
}

const clientsFileSchema = z.object({
  // Skip placeholders so an untouched example file cannot block startup; real typos still fail
  clients: z.preprocess(
    (list) => (Array.isArray(list) ? list.filter((entry) => !isPlaceholderClient(entry)) : list),
    z.array(z.object({
      clientId: z.string().min(1).regex(/^[a-z0-9_.-]+$/i),
      description: z.string().optional(),
      tokenSha256: z.string().regex(/^[a-f0-9]{64}$/i, 'tokenSha256 must be a 64-char hex SHA-256 hash'),
      accounts: z.array(z.string().min(1)).min(1),
      scopes: z.array(scopeSchema).min(1),
    }))
  ),
});

function loadJsonFile<T>(filePath: string, schema: z.ZodType<T>, label: string): T {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Missing ${label} file at ${resolved}`);
  }
  const raw = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  return schema.parse(raw);
}

/** Reads the accounts file of earlier versions, which is imported into the database once. */
export function readAccountsFile(filePath: string): AccountConfig[] {
  const accountsFile = loadJsonFile(filePath, accountsFileSchema, 'accounts config');
  const seenAliases = new Set<string>();
  const seenEmails = new Set<string>();
  for (const acc of accountsFile.accounts) {
    const key = acc.alias.toLowerCase();
    if (seenAliases.has(key)) {
      throw new Error(`Duplicate account alias: ${acc.alias}`);
    }
    seenAliases.add(key);
    // Request limits, send limits and locks are kept per account, so a mailbox needs exactly one
    if (!acc.enabled) continue;
    const email = acc.email.toLowerCase();
    if (seenEmails.has(email)) {
      throw new Error(`Duplicate account email: ${acc.email} (alias ${acc.alias}). Enable only one of them.`);
    }
    seenEmails.add(email);
  }
  // What the database would not read back must not get into it
  return accountsFile.accounts.map(parseAccount);
}

function parseIntEnv(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return parsed;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const accountsConfigPath = env.ACCOUNTS_CONFIG_PATH?.trim() || './config/accounts.json';
  const clientsConfigPath = env.CLIENTS_CONFIG_PATH?.trim() || './config/clients.json';

  const resolvedClientsPath = path.resolve(clientsConfigPath);
  const clientsFile = fs.existsSync(resolvedClientsPath)
    ? loadJsonFile(clientsConfigPath, clientsFileSchema, 'clients config')
    : { clients: [] };

  const seenClients = new Set<string>();
  for (const client of clientsFile.clients) {
    if (seenClients.has(client.clientId)) {
      throw new Error(`Duplicate clientId: ${client.clientId}`);
    }
    seenClients.add(client.clientId);
  }

  const list = (raw = '') => raw.split(',').map((s) => s.trim()).filter(Boolean);

  const adminUiRaw = (env.ADMIN_UI_ENABLED ?? 'true').trim().toLowerCase();
  const adminUiEnabled = adminUiRaw !== 'false' && adminUiRaw !== '0' && adminUiRaw !== 'no';

  return {
    host: env.HOST?.trim() || undefined,
    bindIp: env.BIND_IP?.trim() || '127.0.0.1',
    port: parseIntEnv(env.PORT, 3840),
    logLevel: env.LOG_LEVEL?.trim() || 'info',
    accountsConfigPath,
    clientsConfigPath,
    sqliteDbPath: env.SQLITE_DB_PATH?.trim() || './data/email-mcp.db',
    credentialsFilePath: env.CREDENTIALS_FILE_PATH?.trim() || './data/credentials.enc',
    credentialsMasterKey: env.CREDENTIALS_MASTER_KEY?.trim() || undefined,
    envFilePath: env.ENV_FILE_PATH?.trim() || undefined,
    adminUiEnabled,
    adminDefaultUser: env.ADMIN_DEFAULT_USER?.trim() || 'admin',
    adminDefaultPassword: env.ADMIN_DEFAULT_PASSWORD?.trim() || undefined,
    adminSessionTtlHours: parseIntEnv(env.ADMIN_SESSION_TTL_HOURS, 24),
    gmailBaseUrl: (env.GMAIL_BASE_URL?.trim() || 'https://gmail.googleapis.com').replace(/\/+$/, ''),
    graphBaseUrl: (env.GRAPH_BASE_URL?.trim() || 'https://graph.microsoft.com/v1.0').replace(/\/+$/, ''),
    allowedCorsOrigins: list(env.ALLOWED_CORS_ORIGINS),
    allowedHosts: list(env.ALLOWED_HOSTS),
    maxBatchSize: Math.min(parseIntEnv(env.MAX_BATCH_SIZE, 25), 100),
    defaultMaxMessageChars: parseIntEnv(env.DEFAULT_MAX_MESSAGE_CHARS, 8000),
    maxAttachmentBytes: parseIntEnv(env.MAX_ATTACHMENT_BYTES, 10 * 1024 * 1024),
    defaultDailySendLimit: parseIntEnv(env.DEFAULT_DAILY_SEND_LIMIT, 20),
    clients: clientsFile.clients.map((c) => ({
      ...c,
      tokenSha256: c.tokenSha256.toLowerCase(),
    })) as ClientConfig[],
  };
}

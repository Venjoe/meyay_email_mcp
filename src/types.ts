export type PermissionScope =
  | 'mail:read'
  | 'mail:analyze'
  | 'mail:move'
  | 'mail:move:override_whitelist'
  | 'mail:trash'
  | 'mail:update'
  | 'draft:write'
  | 'draft:send'
  | 'policy:read'
  | 'policy:write'
  | 'audit:read'
  | 'audit:undo';

export const ALL_PERMISSION_SCOPES: readonly PermissionScope[] = [
  'mail:read',
  'mail:analyze',
  'mail:move',
  'mail:move:override_whitelist',
  'mail:trash',
  'mail:update',
  'draft:write',
  'draft:send',
  'policy:read',
  'policy:write',
  'audit:read',
  'audit:undo',
];

export type WellKnownFolderAlias =
  | 'inbox'
  | 'junk'
  | 'trash'
  | 'drafts'
  | 'sent'
  | 'archive';

export type AccountProviderType = 'graph_app_cert' | 'graph_delegated_oauth' | 'gmail_oauth' | 'imap_password' | 'imap_oauth';

export interface GraphAppCertAccountConfig {
  alias: string;
  email: string;
  displayName: string;
  provider: 'graph_app_cert';
  tenantId: string;
  clientId: string;
  /** Of a key that was stored without its certificate. Otherwise the stored certificate counts. */
  certThumbprint: string;
  /** Entry in the encrypted store that holds the private key. */
  credentialKey?: string;
  /** Where earlier versions kept the private key. It moves to the store at the next start. */
  privateKeyPath?: string;
  autoCcSelf: boolean;
  dailySendLimit: number;
  enabled: boolean;
}

export interface GraphDelegatedOAuthAccountConfig {
  alias: string;
  email: string;
  displayName: string;
  provider: 'graph_delegated_oauth';
  tenantId: string;
  clientId: string;
  credentialKey: string;
  scopes: string[];
  autoCcSelf: boolean;
  dailySendLimit: number;
  enabled: boolean;
}

export interface GmailOAuthAccountConfig {
  alias: string;
  email: string;
  displayName: string;
  provider: 'gmail_oauth';
  /** Entry in the encrypted store that holds the OAuth client and refresh token. */
  credentialKey: string;
  autoCcSelf: boolean;
  dailySendLimit: number;
  enabled: boolean;
}

/** TLS from the start, or plain text that must switch to TLS before the sign-in. */
export type MailSecurity = 'tls' | 'starttls';

interface ImapServerSettings {
  alias: string;
  /** Also the user name for IMAP and SMTP. */
  email: string;
  displayName: string;
  imapHost: string;
  imapPort: number;
  /** By default STARTTLS on port 143 and TLS on others. */
  imapSecurity?: MailSecurity;
  smtpHost: string;
  smtpPort: number;
  /** By default TLS on port 465 and STARTTLS on others. */
  smtpSecurity?: MailSecurity;
  /** Certificates that both servers may use besides those of public authorities, as PEM text. */
  tlsCertificate?: string;
  /** Entry in the encrypted store that holds the app password or the refresh token. */
  credentialKey: string;
  /** Name (or parent domain) with which the receiving server signs its Authentication-Results headers. */
  trustedAuthservId?: string;
  autoCcSelf: boolean;
  dailySendLimit: number;
  enabled: boolean;
}

export interface ImapPasswordAccountConfig extends ImapServerSettings {
  provider: 'imap_password';
}

/** IMAP and SMTP with access tokens. The addresses of the sign-in service are settings, since every provider has its own. */
export interface ImapOAuthAccountConfig extends ImapServerSettings {
  provider: 'imap_oauth';
  clientId: string;
  scopes: string[];
  tokenUrl: string;
  /** For the sign-in with a code on any device. Used if both are set. */
  deviceUrl?: string;
  /** For the sign-in in a browser that returns to an address of this computer. */
  authorizeUrl?: string;
}

export type ImapAccountConfig = ImapPasswordAccountConfig | ImapOAuthAccountConfig;

export type AccountConfig =
  | GraphAppCertAccountConfig
  | GraphDelegatedOAuthAccountConfig
  | GmailOAuthAccountConfig
  | ImapAccountConfig;

export interface ClientConfig {
  clientId: string;
  description?: string;
  tokenSha256: string;
  accounts: string[];
  scopes: PermissionScope[];
}

export interface ClientPrincipal {
  clientId: string;
  accounts: string[];
  scopes: Set<PermissionScope>;
}

export interface ServerConfig {
  /** Explicit HOST override; when unset the server listens on the configured bind IP. */
  host?: string;
  bindIp: string;
  port: number;
  logLevel: string;
  accountsConfigPath: string;
  clientsConfigPath: string;
  sqliteDbPath: string;
  credentialsFilePath: string;
  credentialsMasterKey?: string;
  envFilePath?: string;
  adminUiEnabled: boolean;
  adminDefaultUser: string;
  adminDefaultPassword?: string;
  adminSessionTtlHours: number;
  graphBaseUrl: string;
  gmailBaseUrl: string;
  allowedCorsOrigins: string[];
  allowedHosts: string[];
  maxBatchSize: number;
  defaultMaxMessageChars: number;
  maxAttachmentBytes: number;
  defaultDailySendLimit: number;
  clients: ClientConfig[];
}

export interface MailAddress {
  address: string;
  name?: string;
}

export interface FolderInfo {
  id: string;
  alias?: WellKnownFolderAlias;
  displayName: string;
  totalItemCount: number;
  unreadItemCount: number;
  childFolderCount: number;
  parentFolderId?: string;
}

export interface MessageSummary {
  id: string;
  conversationId?: string;
  internetMessageId?: string;
  subject: string;
  from: MailAddress | null;
  to: MailAddress[];
  receivedAt: string;
  isRead: boolean;
  isDraft: boolean;
  hasAttachments: boolean;
  flagStatus: 'notFlagged' | 'flagged' | 'complete';
  categories: string[];
  parentFolderId?: string;
  bodyPreview: string;
}

export interface AttachmentMeta {
  id: string;
  name: string;
  contentType: string;
  size: number;
  isInline: boolean;
}

export interface MessageHeader {
  name: string;
  value: string;
}

export interface MessageDetail extends MessageSummary {
  cc: MailAddress[];
  bcc: MailAddress[];
  replyTo: MailAddress[];
  bodyFormat: 'text' | 'html';
  body: string;
  bodyTruncated: boolean;
  attachments: AttachmentMeta[];
  /** The parts of the message are not known, so attachments may be missing in the list. */
  structureUnreadable?: true;
  internetMessageHeaders?: MessageHeader[];
  untrustedContentNotice: string;
}

/** Attachment identity shown to the reviewer and covered by a draft's contentSha256. */
export interface DraftAttachmentMeta extends AttachmentMeta {
  lastModifiedAt?: string;
}

export interface AttachmentContent extends AttachmentMeta {
  contentBytesBase64: string;
}

export interface ListMessagesFilter {
  folder?: string;
  from?: string;
  to?: string;
  subject?: string;
  query?: string;
  unreadOnly?: boolean;
  hasAttachments?: boolean;
  since?: string;
  before?: string;
  limit?: number;
  cursor?: string;
}

export interface ListMessagesResult {
  messages: MessageSummary[];
  nextCursor: string | null;
}

export interface MoveResult {
  oldMessageId: string;
  newMessageId: string;
  fromFolderId?: string;
  toFolderId: string;
  destination: string;
}

export interface UpdateMessagePatch {
  isRead?: boolean;
  flagStatus?: 'notFlagged' | 'flagged' | 'complete';
  categories?: string[];
}

export interface DraftInput {
  to: string[];
  cc?: string[];
  bcc?: string[];
  subject: string;
  body: string;
  bodyType?: 'text' | 'html';
}

export interface ReplyDraftInput {
  messageId: string;
  comment: string;
  replyAll?: boolean;
}

export interface ForwardDraftInput {
  messageId: string;
  to: string[];
  cc?: string[];
  comment?: string;
}

export interface DraftSnapshot {
  draftId: string;
  account: string;
  from: string;
  /** Where replies go, when the draft names other addresses than the sender. */
  replyTo?: string[];
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string;
  body: string;
  bodyType: 'text' | 'html';
  attachments: DraftAttachmentMeta[];
  autoCcApplied: boolean;
  contentSha256: string;
  createdAt?: string;
  lastModifiedAt?: string;
  /** Something the user has to know or do about this draft. */
  warning?: string;
}

export type PolicyListType = 'allowlist' | 'blocklist';
export type PolicyMatchField = 'email' | 'domain' | 'subdomain' | 'reply_to_domain' | 'subject_keyword';

export interface PolicyRule {
  id: number;
  listType: PolicyListType;
  accountScope: string; // 'global' or account alias
  matchField: PolicyMatchField;
  pattern: string;
  reason?: string;
  createdBy: string;
  createdAt: string;
}

export interface AuditRecord {
  id: number;
  timestamp: string;
  clientId: string;
  account: string;
  action: string;
  oldMessageId?: string;
  newMessageId?: string;
  fromFolder?: string;
  toFolder?: string;
  status: 'ok' | 'blocked' | 'error';
  detailsJson?: string;
}

export interface AuthSignals {
  spf: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'unknown';
  dkim: 'pass' | 'fail' | 'none' | 'unknown';
  dmarc: 'pass' | 'fail' | 'bestguesspass' | 'none' | 'unknown';
  /** Microsoft composite authentication verdict (compauth=...). */
  compauth: 'pass' | 'softpass' | 'fail' | 'none' | 'unknown';
  /** True only when the receiving server positively authenticated the From domain. */
  fromDomainVerified: boolean;
  rawAuthenticationResults?: string;
}

export interface MicrosoftAntispamSignals {
  scl?: number;
  pcl?: number;
  bcl?: number;
  categories: string[];
  rawForefront?: string;
}

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type SecurityCategory =
  | 'trusted'
  | 'normal'
  | 'bulk_marketing'
  | 'spam_suspected'
  | 'phishing_suspected'
  | 'spoofing_critical'
  | 'blocklisted';

export interface SecurityAnalysisResult {
  account: string;
  messageId: string;
  riskLevel: RiskLevel;
  category: SecurityCategory;
  score: number;
  auth: AuthSignals;
  microsoftSignals: MicrosoftAntispamSignals;
  policyMatch: 'allowlist' | 'blocklist' | 'none';
  matchedRules: Array<{ id: number; listType: PolicyListType; matchField: PolicyMatchField; pattern: string }>;
  signals: string[];
  warnings: string[];
  recommendedAction:
    | 'keep_in_inbox'
    | 'review'
    | 'move_to_junk'
    | 'move_to_junk_and_tag'
    | 'alert_spoofing_and_quarantine';
  untrustedContentNotice: string;
}

export interface Readiness {
  ok: boolean;
  detail: string;
  /** Set when there is a sign-in, but it no longer works. */
  expired?: boolean;
  /** When a certificate ends. */
  expiresAt?: string;
}

export class AppError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = 'AppError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

import crypto from 'node:crypto';
import { thumbprint } from '../auth/certificate.js';
import type { EncryptedCredentialStore, StoredCredential } from '../auth/crypto-store.js';
import {
  awaitDeviceCode,
  finishGoogleSignIn,
  readGoogleAnswer,
  readGoogleClient,
  requestDeviceCode,
  startGoogleSignIn,
  type GoogleClient,
  type GoogleSignIn,
} from '../auth/oauth-sign-in.js';
import type { AccountStore, StoredAccount } from '../db/account-store.js';
import type { AuditStore } from '../db/audit-store.js';
import type { Connection } from '../providers/create.js';
import { testConnection } from '../providers/create.js';
import { ImapSession, passwordServers } from '../providers/imap-session.js';
import { AppError, type AccountConfig, type ImapPasswordAccountConfig } from '../types.js';
import type { AccountAdmin } from './account-admin.js';

const GOOGLE_TIMEOUT_MS = 15 * 60_000;
/** How long the result of a sign-in can still be asked for. */
const KEEP_MS = 10 * 60_000;

/** Who signs in. `isAllowed` is asked again before saving, since a sign-in takes minutes. */
export interface Operator {
  actor: string;
  isAllowed: () => boolean;
}

export type SignInStatus = { status: 'waiting' | 'checking' | 'done' } | { status: 'failed'; code: string; message: string };

interface Flow {
  account: StoredAccount;
  operator: Operator;
  expiresAt: number;
  state: SignInStatus;
  abort: AbortController;
  google?: GoogleSignIn;
}

type Provider<P extends AccountConfig['provider']> = Extract<AccountConfig, { provider: P }>;

const failure = (err: unknown) =>
  err instanceof AppError ? err : new AppError('SIGN_IN_FAILED', err instanceof Error ? err.message : String(err), 502);

/** Accepts an ID with or without dashes or braces and returns it in the usual form. */
export function parseEntraId(id: string): string {
  const parts = /^\{?([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})\}?$/i.exec(id.trim());
  // Without quoting it, since it could be a client secret
  if (!parts) throw new AppError('INVALID_ID', 'A tenant or client ID looks like 11111111-2222-3333-4444-555555555555.', 400);
  return parts.slice(1).join('-').toLowerCase();
}

/** Signs in to mailboxes for the web console and the CLI. A sign-in is stored only after it opened the right mailbox. */
export class SignIns {
  private readonly accounts: AccountStore;
  private readonly audit: AuditStore;
  private readonly credentials: EncryptedCredentialStore | null;
  private readonly accountAdmin: (actor: string) => AccountAdmin;
  private readonly connect: (account: AccountConfig) => Connection;
  private readonly verifyPassword: (account: ImapPasswordAccountConfig, credential: StoredCredential) => Promise<void>;
  private readonly flows = new Map<string, Flow>();
  /** Counts the sign-ins started with Microsoft, whose codes can arrive in another order. */
  private readonly started = new Map<string, number>();

  constructor(options: {
    accounts: AccountStore;
    audit: AuditStore;
    credentials: EncryptedCredentialStore | null;
    accountAdmin: (actor: string) => AccountAdmin;
    connect: (account: AccountConfig) => Connection;
    verifyPassword?: (account: ImapPasswordAccountConfig, credential: StoredCredential) => Promise<void>;
  }) {
    this.accounts = options.accounts;
    this.audit = options.audit;
    this.credentials = options.credentials;
    this.accountAdmin = options.accountAdmin;
    this.connect = options.connect;
    this.verifyPassword =
      options.verifyPassword ?? ((account, credential) => new ImapSession(account, { get: async () => credential }).verify());
  }

  private store(): EncryptedCredentialStore {
    if (!this.credentials) throw new AppError('MISSING_MASTER_KEY', 'CREDENTIALS_MASTER_KEY is required.', 400);
    return this.credentials;
  }

  /** `seenVersion` is the version of the account that the person has looked at. */
  private find<P extends AccountConfig['provider']>(alias: string, provider: P, seenVersion?: string) {
    this.store();
    const account = this.accounts.getStored(alias);
    if (seenVersion !== undefined && account.version !== seenVersion) throw this.changed(account);
    if (account.config.provider !== provider) {
      throw new AppError('INVALID_ACCOUNT', `'${account.config.alias}' is not a ${provider} account.`, 400);
    }
    this.assertUnshared(account.config);
    return account as StoredAccount & { config: Provider<P> };
  }

  private changed({ config }: StoredAccount): AppError {
    return new AppError('ACCOUNT_CHANGED', `'${config.alias}' was changed or replaced meanwhile. Nothing was saved.`, 409);
  }

  /** Accounts of earlier versions can share an entry of the credential store. Another mailbox must not lose its sign-in. */
  private assertUnshared(account: AccountConfig): void {
    const key = 'credentialKey' in account ? account.credentialKey : undefined;
    const app = (a: AccountConfig) =>
      JSON.stringify([a.provider, a.email.toLowerCase(), 'clientId' in a && a.clientId, a.provider === 'imap_password' && passwordServers(a)]);
    const other = this.accounts.list().find(
      (a) => key && 'credentialKey' in a && a.credentialKey === key && a.alias !== account.alias && app(a) !== app(account)
    );
    if (!other) return;
    throw new AppError(
      'SIGN_IN_SHARED',
      `'${account.alias}' and '${other.alias}' keep their sign-ins under the same key '${key}', so this would replace the one of '${other.alias}'. ` +
        `Nothing was saved. Give this account a key of its own: account update ${account.alias} --credential-key NAME`,
      409
    );
  }

  private assertAllowed(operator: Operator): void {
    if (!operator.isAllowed()) throw new AppError('SESSION_EXPIRED', 'You are no longer logged in. Nothing was saved.', 403);
  }

  private record(operator: Operator, alias: string, method: string, err?: AppError): void {
    this.audit.record({
      clientId: operator.actor,
      account: 'admin',
      action: 'admin_store_sign_in',
      status: err ? 'error' : 'ok',
      details: { targetAccount: alias, method, ...(err && { code: err.code }) },
    });
  }

  private async save(account: StoredAccount, credential: StoredCredential, operator: Operator, signal?: AbortSignal): Promise<void> {
    const { alias } = account.config;
    if (!('credentialKey' in account.config) || !account.config.credentialKey) throw this.changed(account);
    await this.store().set(account.config.credentialKey, credential, () => {
      signal?.throwIfAborted();
      this.assertAllowed(operator);
      this.assertUnshared(account.config);
      if (this.accounts.listStored().find((a) => a.config.alias === alias)?.version !== account.version) throw this.changed(account);
    });
  }

  // ---- App passwords ----

  private async checkedPassword(account: ImapPasswordAccountConfig, entered: string): Promise<StoredCredential> {
    // Providers display app passwords in groups separated by spaces
    const password = entered.replace(/\s+/g, '');
    if (!password) throw new AppError('MISSING_PASSWORD', 'No password entered. Nothing was saved.', 400);
    const credential = { password, servers: passwordServers(account), accountHint: account.email, updatedAt: new Date().toISOString() };
    await this.verifyPassword(account, credential);
    return credential;
  }

  async savePassword(alias: string, password: string, operator: Operator, seenVersion?: string): Promise<void> {
    const account = this.find(alias, 'imap_password', seenVersion);
    try {
      await this.save(account, await this.checkedPassword(account.config, password), operator);
    } catch (err) {
      this.record(operator, account.config.alias, 'password', failure(err));
      throw err;
    }
    this.record(operator, account.config.alias, 'password');
  }

  /** Adds an IMAP account once its password works, so that a wrong server or password leaves nothing behind. */
  async addWithPassword(input: Record<string, unknown>, password: string, operator: Operator): Promise<AccountConfig> {
    const admin = this.accountAdmin(operator.actor);
    const account = admin.draft(input);
    if (account.provider !== 'imap_password') throw new AppError('INVALID_ACCOUNT', 'Only IMAP accounts have a password.', 400);
    let credential: StoredCredential;
    try {
      credential = await this.checkedPassword(account, password);
    } catch (err) {
      this.record(operator, account.alias, 'password', failure(err));
      throw err;
    }
    let added: AccountConfig | undefined;
    await this.store().set(
      account.credentialKey,
      credential,
      () => {
        this.assertAllowed(operator);
        // Somebody else may have taken the name or its credential key meanwhile
        admin.draft(input);
      },
      () => {
        added = admin.add({ ...input, credentialKey: account.credentialKey });
      }
    );
    this.record(operator, account.alias, 'password');
    return added!;
  }

  // ---- Sign-ins on a page of the provider ----

  private open(account: StoredAccount, operator: Operator, expiresAt: number, google?: GoogleSignIn): { id: string; flow: Flow } {
    for (const [id, other] of this.flows) {
      const isSame = other.account.config.alias === account.config.alias;
      if (isSame) other.abort.abort();
      if (isSame || Date.now() > other.expiresAt + KEEP_MS) this.flows.delete(id);
    }
    const flow: Flow = { account, operator, expiresAt, google, state: { status: 'waiting' }, abort: new AbortController() };
    // Google sends the browser back with its state, which finds the sign-in again
    const id = google?.state ?? crypto.randomBytes(24).toString('base64url');
    this.flows.set(id, flow);
    return { id, flow };
  }

  private async complete(flow: Flow, method: string, task: () => Promise<StoredCredential>): Promise<void> {
    const { alias } = flow.account.config;
    try {
      const credential = await task();
      await this.save(flow.account, credential, flow.operator, flow.abort.signal);
      flow.state = { status: 'done' };
      this.record(flow.operator, alias, method);
    } catch (err) {
      const { code, message } = failure(err);
      flow.state = { status: 'failed', code, message };
      if (!flow.abort.signal.aborted) this.record(flow.operator, alias, method, failure(err));
    }
  }

  status(alias: string, id: string): SignInStatus {
    const flow = this.flows.get(id);
    if (!flow || flow.account.config.alias.toLowerCase() !== alias.toLowerCase()) {
      throw new AppError('SIGN_IN_NOT_FOUND', 'This sign-in was replaced by a newer one, or the server was restarted. Start again.', 404);
    }
    if (flow.state.status === 'waiting' && Date.now() > flow.expiresAt) {
      return { status: 'failed', code: 'SIGN_IN_EXPIRED', message: 'The sign-in has expired. Nothing was saved. Start again.' };
    }
    return flow.state;
  }

  /** Gives up a sign-in that nobody waits for any more. */
  cancel(alias: string, id: string): void {
    const flow = this.flows.get(id);
    if (!flow || flow.account.config.alias.toLowerCase() !== alias.toLowerCase() || !['waiting', 'checking'].includes(flow.state.status)) return;
    flow.abort.abort();
    this.flows.delete(id);
  }

  /** The code for the page of Microsoft. `finished` ends when the person has entered it, or it expired. */
  async startMicrosoft(alias: string, operator: Operator, seenVersion?: string) {
    const account = this.find(alias, 'graph_delegated_oauth', seenVersion);
    const turn = (this.started.get(account.config.alias) ?? 0) + 1;
    this.started.set(account.config.alias, turn);
    const code = await requestDeviceCode(account.config);
    if (this.started.get(account.config.alias) !== turn) {
      throw new AppError('SIGN_IN_NOT_FOUND', 'This sign-in was replaced by a newer one.', 409);
    }
    const { id, flow } = this.open(account, operator, code.expiresAt);
    const finished = this.complete(flow, 'microsoft', () => awaitDeviceCode(account.config, code, account.config.email, flow.abort.signal));
    return { id, userCode: code.userCode, verificationUri: code.verificationUri, expiresAt: new Date(code.expiresAt).toISOString(), finished };
  }

  /** The page of Google. Without `clientJson` it uses the OAuth client of the previous sign-in. */
  async startGoogle(alias: string, operator: Operator, options: { clientJson?: string; redirectUri: string; seenVersion?: string }) {
    const account = this.find(alias, 'gmail_oauth', options.seenVersion);
    let client: GoogleClient;
    if (options.clientJson?.trim()) {
      client = readGoogleClient(options.clientJson, options.redirectUri);
    } else {
      const stored = await this.store().get(account.config.credentialKey);
      if (!stored?.clientId || !stored.clientSecret) {
        throw new AppError('MISSING_GOOGLE_CLIENT', 'No OAuth client is stored for this account yet. Give the JSON file from Google Cloud.', 400);
      }
      client = { clientId: stored.clientId, clientSecret: stored.clientSecret, redirectUri: stored.redirectUri };
    }
    const google = startGoogleSignIn(client, account.config.email, options.redirectUri);
    const { id } = this.open(account, operator, Date.now() + GOOGLE_TIMEOUT_MS, google);
    return { id, url: google.url, redirectUri: google.redirectUri };
  }

  /** `address` is where Google sent the browser. The state in it is a secret of this sign-in. */
  async finishGoogle(id: string, address: string): Promise<SignInStatus> {
    const flow = this.flows.get(id);
    if (!flow?.google) throw new AppError('SIGN_IN_NOT_FOUND', 'This sign-in is unknown or was replaced by a newer one. Start again.', 404);
    const { google, account } = flow;
    const answer = readGoogleAnswer(google, address);
    if (flow.state.status === 'waiting' && Date.now() <= flow.expiresAt) {
      flow.state = { status: 'checking' };
      await this.complete(flow, 'google', () => finishGoogleSignIn(google, answer, account.config.email));
    }
    return this.status(account.config.alias, id);
  }

  // ---- Certificates ----

  /** The public certificate to register in Entra: the waiting one, else the one in use, else a new one. */
  async certificate(alias: string, operator: Operator, options: { renew?: boolean; seenVersion?: string } = {}) {
    const { config } = this.find(alias, 'graph_app_cert', options.seenVersion);
    const certificate = await this.accountAdmin(operator.actor).prepareCertificate(config.alias, { days: 730, renew: options.renew });
    const print = thumbprint(certificate);
    const { config: now, version } = this.accounts.getStored(alias);
    if (options.renew) this.record(operator, config.alias, 'new_certificate');
    return {
      certificate,
      thumbprint: print,
      expiresAt: new Date(new crypto.X509Certificate(certificate).validTo).toISOString(),
      inUse: 'certThumbprint' in now && now.certThumbprint.replaceAll(':', '').toUpperCase() === print,
      version,
    };
  }

  /** Switches the account to the certificate that the person registered, once Microsoft accepts it. */
  async enableCertificate(
    alias: string,
    ids: { tenantId: string; clientId: string; thumbprint: string },
    operator: Operator,
    seenVersion?: string
  ): Promise<AccountConfig> {
    const { config } = this.find(alias, 'graph_app_cert', seenVersion);
    const settings = { tenantId: parseEntraId(ids.tenantId), clientId: parseEntraId(ids.clientId) };
    // Another account with this key would get the new certificate too, which its app does not know
    this.assertUnshared({ ...config, ...settings });
    try {
      const stored = config.credentialKey ? await this.store().get(config.credentialKey) : null;
      const waiting = stored?.next?.certificate ?? stored?.certificate;
      if (!waiting || thumbprint(waiting) !== ids.thumbprint) {
        throw new AppError('CERTIFICATE_CHANGED', 'Another certificate was created meanwhile. Nothing was changed. Register the current one.', 409);
      }
      const next = this.accounts.preview(alias, { ...settings, certThumbprint: ids.thumbprint, enabled: true });
      const result = await testConnection(this.connect(next));
      if (!result.ok) {
        throw new AppError('CERTIFICATE_REFUSED', `The mailbox could not be opened with this certificate, so nothing was changed. ${result.detail}`, 409);
      }
      const check = () => this.assertAllowed(operator);
      return await this.accountAdmin(operator.actor).enableCertificate(alias, settings, { thumbprint: ids.thumbprint, seenVersion, check });
    } catch (err) {
      this.record(operator, config.alias, 'certificate', failure(err));
      throw err;
    }
  }
}

import crypto from 'node:crypto';
import { ImapFlow } from 'imapflow';
import SMTPConnection from 'nodemailer/lib/smtp-connection';
import type { EncryptedCredentialStore, MailServer } from '../auth/crypto-store.js';
import { signInHint } from '../auth/graph-auth.js';
import { ImapOAuthTokenProvider } from '../auth/stored-tokens.js';
import { AppError, type ImapAccountConfig, type ImapPasswordAccountConfig, type Readiness } from '../types.js';
import { imapSecurity, smtpSecurity, tlsOptions } from './mail-tls.js';
import { sendResultUnknown } from './shared.js';

const IDLE_CLOSE_MS = 60_000;
/** Servers lock accounts after repeated failed logins, so do not hammer them with a bad password. */
const AUTH_RETRY_MS = 60_000;

/** The part of ImapFlow the provider uses. */
export type ImapClient = Pick<
  ImapFlow,
  | 'usable'
  | 'capabilities'
  | 'enabled'
  | 'mailbox'
  | 'list'
  | 'mailboxOpen'
  | 'noop'
  | 'search'
  | 'fetchAll'
  | 'append'
  | 'status'
  | 'messageMove'
  | 'messageCopy'
  | 'messageDelete'
  | 'messageFlagsAdd'
  | 'messageFlagsRemove'
>;

export interface SmtpEnvelope {
  from: string;
  to: string[];
}

/** Connections of one mailbox. Tests replace it. */
export interface MailSession {
  run<T>(operation: string, task: (client: ImapClient) => Promise<T>, options?: { retry?: boolean }): Promise<T>;
  /** Throws SEND_RESULT_UNKNOWN when the message may or may not have been accepted. */
  send(envelope: SmtpEnvelope, message: string): Promise<{ rejectedRecipients: string[] }>;
  verifySending?(): Promise<void>;
  /** Closes the connection once all operations are done. */
  close?(): Promise<void>;
}

/** Without `update`, whether the password was refused is not kept. */
type PasswordStore = Pick<EncryptedCredentialStore, 'get'> & Partial<Pick<EncryptedCredentialStore, 'update'>>;

/** Kept with the sign-in, which must never go to another server than the ones it was entered for. */
export function signInServers(account: ImapAccountConfig): string {
  const parts = [`${account.imapHost}:${account.imapPort} ${account.smtpHost}:${account.smtpPort}`.toLowerCase()];
  // Whoever has the key of a trusted certificate can pose as the server
  if (account.tlsCertificate) parts.push(crypto.createHash('sha256').update(account.tlsCertificate).digest('hex'));
  if (account.provider === 'imap_oauth') {
    // With other scopes the old permissions would stay in use
    parts.push(account.clientId, account.tokenUrl, account.deviceUrl ?? '', ...account.scopes);
  }
  return parts.join(' ');
}

export function checkImapReadiness(
  account: ImapPasswordAccountConfig,
  store: EncryptedCredentialStore | null
): Readiness {
  if (!store) return { ok: false, detail: 'CREDENTIALS_MASTER_KEY is not configured' };
  const credential = store.peek(account.credentialKey);
  if (!credential?.password) return { ok: false, detail: `No app password stored. ${signInHint(account.alias)}` };
  return credential.refusedAt
    ? { ok: false, expired: true, detail: `The mail server refused the stored app password. ${signInHint(account.alias)}` }
    : { ok: true, detail: 'App password present (encrypted)' };
}

const UNTRUSTED = [
  'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_HAS_EXPIRED',
];

/** Answers to a login that say nothing about the password (RFC 5530). */
const TEMPORARY = ['UNAVAILABLE', 'INUSE', 'LIMIT', 'SERVERBUG'];

/** What goes to a server: an app password or an access token. */
interface Login {
  secret: string;
  isToken: boolean;
}

/** `renew` asks for a new token instead of the last one. */
export type AccessTokens = { getAccessToken(renew?: boolean): Promise<string> };

class LoginRefused extends Error {}

type SmtpAuth = {
  auth: { credentials?: { user: string; pass: string }; user?: string; pass?: string };
  sendCommand(command: string): Promise<{ response: string }>;
};

/** Not called XOAUTH2, for which nodemailer would choose another method and send the token as a password. */
const TOKEN_METHOD = 'ACCESS-TOKEN';

/** What fits into a command, which may have 512 characters with its line break. Longer ones go on a line of their own. */
const MAX_AUTH_TOKEN = 512 - 'AUTH XOAUTH2 \r\n'.length;

/** nodemailer's own way would try a refused token twice. */
async function smtpToken({ auth, sendCommand }: SmtpAuth): Promise<void> {
  const { user, pass } = auth.credentials ?? auth;
  const token = Buffer.from(`user=${user}\x01auth=Bearer ${pass}\x01\x01`).toString('base64');
  // Not its `status`, which is missing for a code without text
  const send = async (command: string) => (await sendCommand(command)).response.slice(0, 3);
  let answer = await send(token.length > MAX_AUTH_TOKEN ? 'AUTH XOAUTH2' : `AUTH XOAUTH2 ${token}`);
  if (token.length > MAX_AUTH_TOKEN && answer === '334') answer = await send(token);
  // Before the refusal the server sends its reason, which has to be answered
  if (answer === '334') answer = await send('');
  if (answer !== '235') throw new Error('Refused');
}

export class ImapSession implements MailSession {
  private readonly account: ImapAccountConfig;
  private readonly store: PasswordStore | null;
  /** OAuth accounts only. */
  private readonly tokens: AccessTokens | null;
  private client: ImapFlow | null = null;
  private queue: Promise<unknown> = Promise.resolve();
  private idleTimer: NodeJS.Timeout | undefined;
  private refusedBy: MailServer[] = [];
  private authFailure: { secret: string; until: number } | null = null;

  constructor(account: ImapAccountConfig, store: PasswordStore | null, tokens: AccessTokens | null = null) {
    this.account = account;
    this.store = store;
    this.tokens = tokens;
  }

  private async login(renew = false): Promise<Login> {
    const secret = this.tokens ? await this.tokens.getAccessToken(renew) : await this.password();
    if (this.tokens) this.refusedBy = (await this.store?.get(this.account.credentialKey))?.refusedBy ?? [];
    if (this.authFailure?.secret === secret && Date.now() < this.authFailure.until) throw this.authError();
    return { secret, isToken: this.tokens !== null };
  }

  private async password(): Promise<string> {
    const { alias, email, credentialKey } = this.account;
    const credential = await this.store?.get(credentialKey);
    const isForThese = credential?.servers === undefined || credential.servers === signInServers(this.account);
    if (!credential?.password || !isForThese || credential.accountHint?.toLowerCase() !== email.toLowerCase()) {
      throw new AppError('MISSING_PASSWORD', `No app password found for '${alias}'. ${signInHint(alias)}`, 503);
    }
    this.refusedBy = credential.refusedBy ?? [];
    return credential.password;
  }

  /** Keeps whether the server refuses the password, so that the web console can tell which accounts need a person. */
  private async mark({ secret, isToken }: Login, server: MailServer, refused: boolean): Promise<void> {
    if (this.refusedBy.includes(server) === refused || !this.store?.update) return;
    const change = (list: MailServer[]) => [...list.filter((other) => other !== server), ...(refused ? [server] : [])];
    this.refusedBy = change(this.refusedBy);
    await this.store
      .update(this.account.credentialKey, async (current) => {
        // Not one that was entered meanwhile
        if (!current || (isToken ? !current.refreshToken : current.password !== secret)) return { result: null };
        const refusedBy = change(current.refusedBy ?? []);
        const refusal = refusedBy.length > 0 ? { refusedAt: current.refusedAt ?? new Date().toISOString(), refusedBy } : { refusedAt: undefined, refusedBy: undefined };
        return { next: { ...current, ...refusal }, result: null };
      })
      .catch(() => {});
  }

  private authError(): AppError {
    const { alias } = this.account;
    const reason = this.tokens
      ? `the access token for '${alias}'. The scopes may be wrong, IMAP or SMTP switched off, or another mailbox signed in.`
      : `the app password for '${alias}'. It may have been revoked.`;
    return new AppError(
      'MAIL_AUTH_FAILED',
      `The mail server refused ${reason} ${signInHint(alias)}`,
      502
    );
  }

  /** Opens a connection with the stored sign-in, and once more with a new token if the server refuses the last one. */
  private async signedIn<T>(server: MailServer, open: (login: Login) => Promise<T>): Promise<T> {
    let login = await this.login();
    for (let isFirst = true; ; isFirst = false) {
      try {
        const connection = await open(login);
        await this.mark(login, server, false);
        return connection;
      } catch (err) {
        if (!(err instanceof LoginRefused)) throw err;
        const next = login.isToken && isFirst ? await this.login(true) : login;
        if (next.secret === login.secret) break;
        login = next;
      }
    }
    await this.mark(login, server, true);
    this.authFailure = { secret: login.secret, until: Date.now() + AUTH_RETRY_MS };
    throw this.authError();
  }

  private async connect(): Promise<ImapFlow> {
    if (this.client?.usable) return this.client;
    this.client = await this.signedIn('imap', (login) => this.openImap(login));
    return this.client;
  }

  private async openImap({ secret, isToken }: Login): Promise<ImapFlow> {
    const isTls = imapSecurity(this.account) === 'tls';
    const client = new ImapFlow({
      host: this.account.imapHost,
      port: this.account.imapPort,
      secure: isTls,
      // Required, not only used if the server offers it: someone on the way could hide the offer
      ...(!isTls && { doSTARTTLS: true }),
      tls: tlsOptions(this.account),
      auth: { user: this.account.email, ...(isToken ? { accessToken: secret } : { pass: secret }) },
      // 163 refuses to open folders for clients that do not name themselves. Nothing about this computer
      clientInfo: { name: 'meyay-email-mcp', version: '1', vendor: '', 'support-url': '', os: '' },
      logger: false,
      disableAutoIdle: true,
      connectionTimeout: 15_000,
      greetingTimeout: 10_000,
      socketTimeout: 60_000,
    });
    // Without a listener, a dropped idle connection would crash the process
    client.on('error', () => {});
    try {
      await client.connect();
    } catch (err) {
      const { authenticationFailed, serverResponseCode = '', message } = err as { authenticationFailed?: boolean; serverResponseCode?: string; message?: string };
      if (authenticationFailed && !TEMPORARY.includes(serverResponseCode)) throw new LoginRefused();
      client.close();
      if (message === 'Unsupported authentication mechanism') {
        throw new AppError('UNSUPPORTED_MAIL_SERVER', `${this.account.imapHost} does not accept ${isToken ? 'OAuth tokens' : 'passwords'}.`, 501);
      }
      throw err;
    }
    return client;
  }

  /**
   * Runs tasks one at a time: they share a connection, on which only one folder is open. Only tasks
   * marked `retry` are repeated after a lost connection, since a write may have taken effect.
   */
  async run<T>(
    operation: string,
    task: (client: ImapClient) => Promise<T>,
    options?: { retry?: boolean }
  ): Promise<T> {
    const attempt = async () => {
      clearTimeout(this.idleTimer);
      const client = await this.connect();
      try {
        return await task(client);
      } finally {
        this.idleTimer = setTimeout(() => {
          this.client = null;
          void client.logout().catch(() => client.close());
        }, IDLE_CLOSE_MS);
        this.idleTimer.unref();
      }
    };
    const result = this.queue.then(async () => {
      try {
        try {
          return await attempt();
        } catch (err) {
          if (err instanceof AppError || !options?.retry || this.client?.usable) throw err;
          return await attempt();
        }
      } catch (err) {
        throw this.toAppError(operation, err);
      }
    });
    this.queue = result.catch(() => {});
    return result;
  }

  private toAppError(operation: string, err: unknown): AppError {
    if (err instanceof AppError) return err;
    const { code, serverResponseCode, responseStatus } = err as Record<string, unknown>;
    const reason = [serverResponseCode, code, responseStatus].find((v) => typeof v === 'string') ?? 'UNKNOWN';
    // Server messages may quote folder names or searches, so only codes are logged
    console.error(
      JSON.stringify({ event: 'imap_request_failed', account: this.account.alias, operation, imapCode: reason })
    );
    if (UNTRUSTED.includes(reason)) {
      const message = `${this.account.imapHost} shows a certificate that is not trusted (${reason}). If it is your own server, enter its certificate in the settings of the account.`;
      return new AppError('UNTRUSTED_CERTIFICATE', message, 502);
    }
    return new AppError('IMAP_ERROR', `IMAP ${operation} failed for '${this.account.alias}': ${reason}.`, 502);
  }

  private async openSmtp({ secret, isToken }: Login): Promise<{ connection: SMTPConnection; lost: Promise<never> }> {
    const { email, smtpHost, smtpPort } = this.account;
    const isTls = smtpSecurity(this.account) === 'tls';
    const connection = new SMTPConnection({
      host: smtpHost,
      port: smtpPort,
      secure: isTls,
      requireTLS: !isTls,
      tls: tlsOptions(this.account),
      ...(isToken && { customAuth: { [TOKEN_METHOD]: smtpToken } }),
      connectionTimeout: 15_000,
      greetingTimeout: 10_000,
      socketTimeout: 60_000,
    });
    const lost = new Promise<never>((_, reject) => {
      connection.on('error', reject);
      connection.on('end', () => reject(new Error('Connection closed')));
    });
    lost.catch(() => {});
    const auth = { user: email, pass: secret, ...(isToken && { method: TOKEN_METHOD }) };
    const step = (run: (done: (err?: Error | null) => void) => void) =>
      Promise.race([lost, new Promise<void>((resolve, reject) => run((err) => (err ? reject(err) : resolve())))]);
    try {
      await step((done) => connection.connect(done));
      await step((done) => connection.login(auth as never, done));
      return { connection, lost };
    } catch (err) {
      connection.close();
      const { code, responseCode } = err as { code?: string; responseCode?: number };
      if (code === 'EAUTH' && responseCode && responseCode >= 500) throw new LoginRefused();
      throw err;
    }
  }

  /** Runs `task` on a signed-in SMTP connection. */
  private async withSmtp<T>(task: (connection: SMTPConnection) => Promise<T>): Promise<T> {
    const { connection, lost } = await this.signedIn('smtp', (login) => this.openSmtp(login));
    try {
      return await Promise.race([lost, task(connection)]);
    } finally {
      connection.close();
    }
  }

  async send(envelope: SmtpEnvelope, message: string): Promise<{ rejectedRecipients: string[] }> {
    let submitting = false;
    try {
      return await this.withSmtp(
        (connection) =>
          new Promise((resolve, reject) => {
            submitting = true;
            connection.send(envelope, message, (err, info) => {
              if (err) reject(err);
              else resolve({ rejectedRecipients: (info?.rejected ?? []).map(String) });
            });
          })
      );
    } catch (err) {
      if (err instanceof AppError) throw err;
      const { code, responseCode } = err as { code?: string; responseCode?: number };
      // An answer from the server is a refusal. Silence after the hand-over began proves nothing.
      const resultUnknown = submitting && !responseCode && code !== 'EENVELOPE';
      console.error(
        JSON.stringify({
          event: 'smtp_send_failed',
          account: this.account.alias,
          smtpCode: code,
          status: responseCode,
          resultUnknown,
        })
      );
      if (resultUnknown) throw sendResultUnknown();
      throw new AppError(
        'SMTP_ERROR',
        `The mail server did not accept the message (${responseCode ?? code ?? 'no connection'}). It was not sent.`,
        502
      );
    }
  }

  async close(): Promise<void> {
    const done = this.queue.then(async () => {
      clearTimeout(this.idleTimer);
      const client = this.client;
      this.client = null;
      await client?.logout().catch(() => client.close());
    });
    this.queue = done;
    await done;
  }

  async verifySending(): Promise<void> {
    try {
      await this.withSmtp(async () => {});
    } catch (err) {
      if (err instanceof AppError) throw err;
      const { code, responseCode } = err as { code?: string; responseCode?: number };
      throw new AppError('SMTP_ERROR', `Signing in to ${this.account.smtpHost} failed: ${responseCode ?? code ?? 'no connection'}.`, 502);
    }
  }

  /**
   * Whether both servers refuse the token under a made-up address. Some look only at the token and open the
   * mailbox of whoever signed in, whatever address they are given.
   */
  static async checksAddress(account: ImapAccountConfig, accessToken: string): Promise<boolean> {
    const email = `check-${crypto.randomBytes(6).toString('hex')}@${account.email.split('@')[1]}`;
    const isRefused = async (check: (session: ImapSession) => Promise<void>) => {
      const session = new ImapSession({ ...account, email }, null, { getAccessToken: async () => accessToken });
      try {
        await check(session);
        return false;
      } catch (err) {
        if (err instanceof AppError && err.code === 'MAIL_AUTH_FAILED') return true;
        throw err;
      } finally {
        await session.close();
      }
    };
    return (await isRefused((session) => session.run('login', (client) => client.noop()))) && (await isRefused((session) => session.verifySending()));
  }

  /** Signs in to both servers once, to check a sign-in before it is stored. */
  async verify(): Promise<void> {
    await this.run('login', (client) => client.noop());
    await this.client?.logout().catch(() => {});
    await this.verifySending();
  }
}

import { ImapFlow } from 'imapflow';
import SMTPConnection from 'nodemailer/lib/smtp-connection';
import type { EncryptedCredentialStore, MailServer } from '../auth/crypto-store.js';
import { signInHint } from '../auth/graph-auth.js';
import { AppError, type ImapPasswordAccountConfig, type Readiness } from '../types.js';
import { sendResultUnknown } from './shared.js';

const IDLE_CLOSE_MS = 60_000;
/** Servers lock accounts after repeated failed logins, so do not hammer them with a bad password. */
const AUTH_RETRY_MS = 60_000;

/** The part of ImapFlow the provider uses. */
export type ImapClient = Pick<
  ImapFlow,
  | 'usable'
  | 'mailbox'
  | 'list'
  | 'mailboxOpen'
  | 'noop'
  | 'search'
  | 'fetchAll'
  | 'append'
  | 'messageMove'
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

/** Kept with the app password, which must never go to another server than the ones it was entered for. */
export function passwordServers(account: ImapPasswordAccountConfig): string {
  return `${account.imapHost}:${account.imapPort} ${account.smtpHost}:${account.smtpPort}`.toLowerCase();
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

/** Answers to a login that say nothing about the password (RFC 5530). */
const TEMPORARY = ['UNAVAILABLE', 'INUSE', 'LIMIT', 'SERVERBUG'];

export class ImapSession implements MailSession {
  private readonly account: ImapPasswordAccountConfig;
  private readonly store: PasswordStore | null;
  private client: ImapFlow | null = null;
  private queue: Promise<unknown> = Promise.resolve();
  private idleTimer: NodeJS.Timeout | undefined;
  private refusedBy: MailServer[] = [];
  private authFailure: { password: string; until: number } | null = null;

  constructor(account: ImapPasswordAccountConfig, store: PasswordStore | null) {
    this.account = account;
    this.store = store;
  }

  private async password(): Promise<string> {
    const { alias, email, credentialKey } = this.account;
    const credential = await this.store?.get(credentialKey);
    const isForThese = credential?.servers === undefined || credential.servers === passwordServers(this.account);
    if (!credential?.password || !isForThese || credential.accountHint?.toLowerCase() !== email.toLowerCase()) {
      throw new AppError('MISSING_PASSWORD', `No app password found for '${alias}'. ${signInHint(alias)}`, 503);
    }
    if (this.authFailure?.password === credential.password && Date.now() < this.authFailure.until) {
      throw this.authError();
    }
    this.refusedBy = credential.refusedBy ?? [];
    return credential.password;
  }

  /** Keeps whether the server refuses the password, so that the web console can tell which accounts need a person. */
  private async mark(password: string, server: MailServer, refused: boolean): Promise<void> {
    if (this.refusedBy.includes(server) === refused || !this.store?.update) return;
    const change = (list: MailServer[]) => [...list.filter((other) => other !== server), ...(refused ? [server] : [])];
    this.refusedBy = change(this.refusedBy);
    await this.store
      .update(this.account.credentialKey, async (current) => {
        // Not one that was entered meanwhile
        if (current?.password !== password) return { result: null };
        const refusedBy = change(current.refusedBy ?? []);
        const refusal = refusedBy.length > 0 ? { refusedAt: current.refusedAt ?? new Date().toISOString(), refusedBy } : { refusedAt: undefined, refusedBy: undefined };
        return { next: { ...current, ...refusal }, result: null };
      })
      .catch(() => {});
  }

  private authError(): AppError {
    const { alias } = this.account;
    return new AppError(
      'MAIL_AUTH_FAILED',
      `The mail server refused the app password for '${alias}'. It may have been revoked. ${signInHint(alias)}`,
      502
    );
  }

  private async rejectPassword(password: string, server: MailServer): Promise<AppError> {
    await this.mark(password, server, true);
    this.authFailure = { password, until: Date.now() + AUTH_RETRY_MS };
    return this.authError();
  }

  private async connect(): Promise<ImapFlow> {
    if (this.client?.usable) return this.client;
    const password = await this.password();
    const client = new ImapFlow({
      host: this.account.imapHost,
      port: this.account.imapPort,
      secure: true,
      auth: { user: this.account.email, pass: password },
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
      const { authenticationFailed, serverResponseCode = '' } = err as { authenticationFailed?: boolean; serverResponseCode?: string };
      if (authenticationFailed && !TEMPORARY.includes(serverResponseCode)) throw await this.rejectPassword(password, 'imap');
      throw err;
    }
    await this.mark(password, 'imap', false);
    // Without these, moving means "copy, then permanently delete", and new message IDs stay unknown
    if (!client.capabilities.has('MOVE') || !client.capabilities.has('UIDPLUS')) {
      client.close();
      throw new AppError('UNSUPPORTED_MAIL_SERVER', 'The IMAP server must support MOVE and UIDPLUS.', 501);
    }
    this.client = client;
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
    return new AppError('IMAP_ERROR', `IMAP ${operation} failed for '${this.account.alias}': ${reason}.`, 502);
  }

  /** Runs `task` on a signed-in SMTP connection. */
  private async withSmtp<T>(password: string, task: (connection: SMTPConnection) => Promise<T>): Promise<T> {
    const { email, smtpHost, smtpPort } = this.account;
    const connection = new SMTPConnection({
      host: smtpHost,
      port: smtpPort,
      secure: smtpPort === 465,
      requireTLS: smtpPort !== 465,
      connectionTimeout: 15_000,
      greetingTimeout: 10_000,
      socketTimeout: 60_000,
    });
    try {
      return await new Promise<T>((resolve, reject) => {
        connection.on('error', reject);
        connection.on('end', () => reject(new Error('Connection closed')));
        connection.connect((connectError) => {
          if (connectError) return reject(connectError);
          connection.login({ user: email, pass: password } as never, (loginError) => {
            if (loginError) return reject(loginError);
            this.mark(password, 'smtp', false)
              .then(() => task(connection))
              .then(resolve, reject);
          });
        });
      });
    } catch (err) {
      const { code, responseCode } = err as { code?: string; responseCode?: number };
      if (code === 'EAUTH' && responseCode && responseCode >= 500) throw await this.rejectPassword(password, 'smtp');
      throw err;
    } finally {
      connection.close();
    }
  }

  async send(envelope: SmtpEnvelope, message: string): Promise<{ rejectedRecipients: string[] }> {
    const password = await this.password();
    let submitting = false;
    try {
      return await this.withSmtp(
        password,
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
      await this.withSmtp(await this.password(), async () => {});
    } catch (err) {
      if (err instanceof AppError) throw err;
      const { code, responseCode } = err as { code?: string; responseCode?: number };
      throw new AppError('SMTP_ERROR', `Signing in to ${this.account.smtpHost} failed: ${responseCode ?? code ?? 'no connection'}.`, 502);
    }
  }

  /** Signs in to both servers once, to check a password before it is stored. */
  async verify(): Promise<void> {
    await this.run('login', (client) => client.noop());
    await this.client?.logout().catch(() => {});
    await this.verifySending();
  }
}

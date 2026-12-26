import { setTimeout as sleep } from 'node:timers/promises';
import { AppError } from '../types.js';
import { messageNotFound, sendResultUnknown } from './shared.js';

const MAX_READ_ATTEMPTS = 3;
const MAX_RETRY_AFTER_MS = 5_000;
const RETRYABLE_STATUS = new Set([429, 500, 502, 503, 504]);
/** Failures to connect at all: the request certainly never reached the server. */
const NOT_CONNECTED = new Set([
  'ECONNREFUSED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'UND_ERR_CONNECT_TIMEOUT',
  // The server's certificate is checked before the request is sent
  // (Node's list: https://nodejs.org/api/tls.html#x509-certificate-error-codes)
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'CERT_CHAIN_TOO_LONG',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'CERT_REJECTED',
  'CERT_REVOKED',
  'CERT_SIGNATURE_FAILURE',
  'CERT_UNTRUSTED',
  'CRL_HAS_EXPIRED',
  'CRL_NOT_YET_VALID',
  'CRL_SIGNATURE_FAILURE',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'ERROR_IN_CERT_NOT_AFTER_FIELD',
  'ERROR_IN_CERT_NOT_BEFORE_FIELD',
  'ERROR_IN_CRL_LAST_UPDATE_FIELD',
  'ERROR_IN_CRL_NEXT_UPDATE_FIELD',
  'HOSTNAME_MISMATCH',
  'INVALID_CA',
  'INVALID_PURPOSE',
  'PATH_LENGTH_EXCEEDED',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY',
  'UNABLE_TO_DECRYPT_CERT_SIGNATURE',
  'UNABLE_TO_DECRYPT_CRL_SIGNATURE',
  'UNABLE_TO_GET_CRL',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
]);
/** Requests whose 404 with one of these codes means the message or draft, not an attachment or a folder. */
const MESSAGE_NOT_FOUND = {
  Graph: { codes: ['ErrorItemNotFound'], path: /^\/messages\/:id(\/(send|createReply|createReplyAll|createForward))?$/ },
  // "/drafts/:id" includes /drafts/send
  Gmail: { codes: ['notFound', 'NOT_FOUND'], path: /^\/(messages\/:id(\/(modify|trash))?|drafts\/:id)$/ },
};
/** Google reports throttling as 403 with one of these reasons. */
const RETRYABLE_CODES = new Set(['rateLimitExceeded', 'userRateLimitExceeded']);

export interface MailApiClientOptions {
  /** Used in messages ("Graph GET ... failed"), log events and the error code. */
  service: 'Graph' | 'Gmail';
  account: string;
  maxConcurrent: number;
  /** URL path segments that start a mailbox resource path, e.g. "messages". */
  collections: string[];
  retryBaseDelayMs?: number;
}

/** Reads the provider's error code: Graph `error.code`, or Google's reason or status. */
function apiErrorCode(body: string): string | undefined {
  try {
    const { error } = JSON.parse(body) as {
      error?: { code?: unknown; status?: unknown; errors?: Array<{ reason?: unknown }> };
    };
    const code = [error?.code, error?.errors?.[0]?.reason, error?.status].find((v) => typeof v === 'string');
    return (code as string | undefined)?.slice(0, 100);
  } catch {
    return undefined;
  }
}

function networkErrorName(err: unknown): string {
  const code = (err as { cause?: { code?: unknown } }).cause?.code;
  return typeof code === 'string' ? code : (err as Error).name;
}

/** Queueing, failure logging and read retries for one mailbox's HTTP API. */
export class MailApiClient {
  private readonly options: MailApiClientOptions;
  private activeRequests = 0;
  private readonly waitingRequests: Array<() => void> = [];

  constructor(options: MailApiClientOptions) {
    this.options = options;
  }

  /**
   * Runs `task` once fewer than `maxConcurrent` requests are open for this mailbox. `task` must read
   * the whole response, and must not call `withRequestSlot` itself or it could wait forever.
   */
  async withRequestSlot<T>(task: () => Promise<T>): Promise<T> {
    if (this.activeRequests < this.options.maxConcurrent) this.activeRequests += 1;
    else await new Promise<void>((resolve) => this.waitingRequests.push(resolve));
    try {
      return await task();
    } finally {
      // Hand the slot straight to the next in line, so a newcomer cannot slip in between
      const next = this.waitingRequests.shift();
      if (next) next();
      else this.activeRequests -= 1;
    }
  }

  /**
   * Path for logs, e.g. "/mailFolders/:id/messages". Mailbox paths alternate collection and ID, so
   * dropping every second segment (and the query string) keeps addresses, IDs and searches out.
   */
  private redactPath(url: string): string {
    const segments = url.split('?')[0]!.split('/');
    const start = segments.findIndex((s) => this.options.collections.includes(s));
    if (start < 0) return '/:unknown';
    return `/${segments.slice(start).map((s, i) => (i % 2 ? ':id' : s)).join('/')}`;
  }

  /**
   * Performs one API call and logs every failure. Only GET is retried: a write or send may have
   * taken effect even though its response was an error or got lost, so repeating it is unsafe.
   * `read` consumes the response body here, so a connection lost meanwhile is handled the same way.
   * With `sending`, a failure that leaves open whether the mail went out is SEND_RESULT_UNKNOWN.
   */
  async fetch<T>(
    method: string,
    url: string,
    label: string,
    init: RequestInit,
    read: (res: Response) => Promise<T>,
    { sending = false } = {}
  ): Promise<T> {
    const { service, account } = this.options;
    const name = service.toLowerCase();
    for (let attempt = 1; ; attempt += 1) {
      const canRetry = method === 'GET' && attempt < MAX_READ_ATTEMPTS;
      let delayMs = (this.options.retryBaseDelayMs ?? 300) * 3 ** (attempt - 1) * (0.5 + Math.random());
      const log = (willRetry: boolean, details: Record<string, unknown>) =>
        console.error(
          JSON.stringify({
            event: `${name}_request_failed`,
            account,
            method,
            path: this.redactPath(url),
            ...details,
            attempt,
            willRetry,
          })
        );

      let res: Response;
      try {
        res = await fetch(url, { ...init, method });
        if (res.ok) return await read(res);
      } catch (err) {
        if (err instanceof AppError) throw err;
        log(canRetry, { networkError: networkErrorName(err) });
        if (!canRetry) {
          if (!sending) throw err;
          if (!NOT_CONNECTED.has(networkErrorName(err))) throw sendResultUnknown();
          throw new AppError(
            `${service.toUpperCase()}_API_ERROR`,
            `Could not connect to ${service} (${networkErrorName(err)}). The message was not sent.`,
            502
          );
        }
        await sleep(delayMs);
        continue;
      }
      // If the connection breaks here, the status is still known, but the error code may be lost
      let networkError: string | undefined;
      const text = await res.text().catch((err: unknown) => {
        networkError = networkErrorName(err);
        return '';
      });
      const code = apiErrorCode(text);
      const retryAfter = res.headers.get('retry-after');
      if (retryAfter !== null) {
        // Retry-After is either seconds or an HTTP date
        const seconds = Number(retryAfter);
        const waitMs = Number.isNaN(seconds) ? Date.parse(retryAfter) - Date.now() : seconds * 1000;
        if (!Number.isNaN(waitMs)) delayMs = Math.max(delayMs, waitMs);
      }
      const transient = networkError !== undefined || RETRYABLE_STATUS.has(res.status) || RETRYABLE_CODES.has(code ?? '');
      const willRetry = canRetry && transient && delayMs <= MAX_RETRY_AFTER_MS;
      log(willRetry, {
        status: res.status,
        [`${name}Code`]: code,
        requestId: res.headers.get('request-id') ?? undefined,
        networkError,
      });
      if (!willRetry) {
        // A 4xx is a refusal. After a 5xx the server, or one behind a gateway, may still have sent it.
        if (sending && res.status >= 500) throw sendResultUnknown();
        const { codes, path } = MESSAGE_NOT_FOUND[service];
        if (res.status === 404 && codes.includes(code ?? '') && path.test(this.redactPath(url))) throw messageNotFound();
        throw new AppError(
          `${service.toUpperCase()}_API_ERROR`,
          `${service} ${method} ${label} failed (${res.status}): ${text.slice(0, 500)}`,
          res.status >= 400 && res.status < 600 ? res.status : 502
        );
      }
      await sleep(delayMs);
    }
  }
}

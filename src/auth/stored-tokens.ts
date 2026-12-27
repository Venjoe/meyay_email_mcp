import { AppError, type GmailOAuthAccountConfig, type ImapOAuthAccountConfig, type Readiness } from '../types.js';
import type { EncryptedCredentialStore, StoredCredential } from './crypto-store.js';
import { signInHint, type AccessTokenProvider } from './graph-auth.js';
import { describeRefusal, isRefused } from './oauth-sign-in.js';

/** Where the tokens of an account come from. */
interface TokenService {
  name: string;
  tokenUrl: string;
  /** Missing if the client is in the encrypted store. */
  clientId?: string;
  /** The servers that the stored sign-in is for, if they are settings of the account. */
  servers?: string;
}

/** OAuth2 access tokens for one mailbox. The refresh token and the client secret live in the encrypted store. */
class StoredTokenProvider implements AccessTokenProvider {
  private readonly config: Pick<GmailOAuthAccountConfig, 'alias' | 'email' | 'credentialKey'>;
  private readonly service: TokenService;
  private readonly store: EncryptedCredentialStore | null;
  private cachedToken: { accessToken: string; expiresAtMs: number } | null = null;

  constructor(config: StoredTokenProvider['config'], service: TokenService, store: EncryptedCredentialStore | null) {
    this.config = config;
    this.service = service;
    this.store = store;
  }

  checkReadiness(): Readiness {
    if (!this.store) {
      return { ok: false, detail: 'CREDENTIALS_MASTER_KEY is not configured' };
    }
    if (!this.store.has(this.config.credentialKey)) {
      return {
        ok: false,
        detail: `No refresh token stored under credentialKey '${this.config.credentialKey}'. ${signInHint(this.config.alias)}`,
      };
    }
    const credential = this.store.peek(this.config.credentialKey);
    try {
      this.assertUsable(credential);
    } catch (err) {
      return { ok: false, detail: (err as Error).message };
    }
    if (credential.refusedAt) {
      return { ok: false, expired: true, detail: `${this.service.name} no longer accepts the stored sign-in. ${signInHint(this.config.alias)}` };
    }
    return { ok: true, detail: 'OAuth2 refresh token present (encrypted)' };
  }

  private freshToken(): string | null {
    return this.cachedToken && Date.now() < this.cachedToken.expiresAtMs - 60_000
      ? this.cachedToken.accessToken
      : null;
  }

  private assertUsable(
    credential: StoredCredential | null | undefined
  ): asserts credential is StoredCredential & { refreshToken: string } {
    const { alias, email } = this.config;
    const { name, clientId, servers } = this.service;
    const hasClient = clientId !== undefined || (credential?.clientId && credential.clientSecret);
    if (!credential?.refreshToken || !hasClient || credential.servers !== servers) {
      throw new AppError('MISSING_REFRESH_TOKEN', `No ${name} authorization found for '${alias}'. ${signInHint(alias)}`, 503);
    }
    // The API acts on whichever mailbox authorized the token, so it must be the configured one
    if (credential.accountHint?.toLowerCase() !== email.toLowerCase()) {
      throw new AppError(
        'CREDENTIAL_ACCOUNT_MISMATCH',
        `The stored ${name} authorization for '${alias}' belongs to a different mailbox. ${signInHint(alias)}`,
        503
      );
    }
  }

  /** `renew` asks for another token, because the last one was not accepted. */
  async getAccessToken(renew = false): Promise<string> {
    if (renew) this.cachedToken = null;
    const cached = this.freshToken();
    if (cached) return cached;
    if (!this.store) {
      throw new AppError('MISSING_MASTER_KEY', 'CREDENTIALS_MASTER_KEY must be set to use OAuth accounts.', 500);
    }

    const result = await this.store.update<string | AppError>(this.config.credentialKey, async (current) => {
      // Another request may have refreshed the token while this one waited for the lock
      const refreshed = this.freshToken();
      if (refreshed) return { result: refreshed };
      this.assertUsable(current);

      const { name, tokenUrl, clientId } = this.service;
      const secret = current.clientSecret;
      const form = {
        client_id: clientId ?? current.clientId!,
        ...(secret && { client_secret: secret }),
        grant_type: 'refresh_token',
        refresh_token: current.refreshToken,
        // No scope, which means all that were granted. Asking for one that was not would be refused
      };
      const res = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(form).toString(),
        // The form must not go anywhere else, and other accounts wait for the store meanwhile
        redirect: 'error',
        signal: AbortSignal.timeout(20_000),
      }).catch(() => null);
      if (!res) return { result: new AppError('OAUTH_REFRESH_FAILED', `${name} could not be reached to refresh the token for '${this.config.alias}'.`, 502) };
      const payload = (await res.json().catch(() => ({}))) as {
        access_token?: string;
        refresh_token?: string;
        expires_in?: number;
        error?: string;
        error_description?: string;
      };
      if (!res.ok || !payload.access_token) {
        const refused = isRefused(payload.error);
        const hint = refused ? ` The authorization expired or was revoked. ${signInHint(this.config.alias)}` : '';
        const error = new AppError(
          'OAUTH_REFRESH_FAILED',
          `${name} token refresh failed for '${this.config.alias}': ${describeRefusal(payload, res.status, form)}` +
            hint,
          502
        );
        // Kept, so that the web console can tell which accounts need a person
        const next = refused && !current.refusedAt ? { ...current, refusedAt: new Date().toISOString() } : undefined;
        return { next, result: error };
      }

      this.cachedToken = {
        accessToken: payload.access_token,
        expiresAtMs: Date.now() + (payload.expires_in ?? 3600) * 1000,
      };
      const refreshToken = payload.refresh_token ?? current.refreshToken;
      const next =
        refreshToken !== current.refreshToken || (current.refusedAt && !current.refusedBy)
          ? // What the mail servers refuse is up to them
            { ...current, refreshToken, refusedAt: current.refusedBy && current.refusedAt, updatedAt: new Date().toISOString() }
          : undefined;
      return { next, result: payload.access_token };
    });
    if (result instanceof AppError) throw result;
    return result;
  }
}

/** Gmail OAuth2 user credentials. The OAuth client is in the encrypted store too. */
export class GoogleOAuthTokenProvider extends StoredTokenProvider {
  constructor(config: GmailOAuthAccountConfig, store: EncryptedCredentialStore | null) {
    super(config, { name: 'Google', tokenUrl: 'https://oauth2.googleapis.com/token' }, store);
  }
}

/** Access tokens for IMAP and SMTP. `servers` binds the sign-in to the servers that it was made for. */
export class ImapOAuthTokenProvider extends StoredTokenProvider {
  constructor(config: ImapOAuthAccountConfig, servers: string, store: EncryptedCredentialStore | null) {
    const { tokenUrl, clientId } = config;
    super(config, { name: new URL(tokenUrl).hostname, tokenUrl, clientId, servers }, store);
  }
}

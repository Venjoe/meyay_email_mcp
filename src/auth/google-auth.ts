import { AppError, type GmailOAuthAccountConfig, type Readiness } from '../types.js';
import type { EncryptedCredentialStore, StoredCredential } from './crypto-store.js';
import { signInHint, type AccessTokenProvider } from './graph-auth.js';
import { isRefused } from './oauth-sign-in.js';

const TOKEN_URL = 'https://oauth2.googleapis.com/token';

/** Gmail OAuth2 user credentials. The refresh token and OAuth client live in the encrypted store. */
export class GoogleOAuthTokenProvider implements AccessTokenProvider {
  private readonly config: GmailOAuthAccountConfig;
  private readonly store: EncryptedCredentialStore | null;
  private cachedToken: { accessToken: string; expiresAtMs: number } | null = null;

  constructor(config: GmailOAuthAccountConfig, store: EncryptedCredentialStore | null) {
    this.config = config;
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
    if (this.store.peek(this.config.credentialKey)?.refusedAt) {
      return { ok: false, expired: true, detail: `Google no longer accepts the stored sign-in. ${signInHint(this.config.alias)}` };
    }
    return { ok: true, detail: 'Google OAuth2 refresh token present (encrypted)' };
  }

  private freshToken(): string | null {
    return this.cachedToken && Date.now() < this.cachedToken.expiresAtMs - 60_000
      ? this.cachedToken.accessToken
      : null;
  }

  private assertUsable(
    credential: StoredCredential | null
  ): asserts credential is StoredCredential & { refreshToken: string; clientId: string; clientSecret: string } {
    const { alias, email } = this.config;
    if (!credential?.refreshToken || !credential.clientId || !credential.clientSecret) {
      throw new AppError('MISSING_REFRESH_TOKEN', `No Google authorization found for '${alias}'. ${signInHint(alias)}`, 503);
    }
    // The API acts on whichever mailbox authorized the token, so it must be the configured one
    if (credential.accountHint?.toLowerCase() !== email.toLowerCase()) {
      throw new AppError(
        'CREDENTIAL_ACCOUNT_MISMATCH',
        `The stored Google authorization for '${alias}' belongs to a different mailbox. ${signInHint(alias)}`,
        503
      );
    }
  }

  async getAccessToken(): Promise<string> {
    const cached = this.freshToken();
    if (cached) return cached;
    if (!this.store) {
      throw new AppError('MISSING_MASTER_KEY', 'CREDENTIALS_MASTER_KEY must be set to use Gmail accounts.', 500);
    }

    const result = await this.store.update<string | AppError>(this.config.credentialKey, async (current) => {
      // Another request may have refreshed the token while this one waited for the lock
      const refreshed = this.freshToken();
      if (refreshed) return { result: refreshed };
      this.assertUsable(current);

      const res = await fetch(TOKEN_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: current.clientId,
          client_secret: current.clientSecret,
          grant_type: 'refresh_token',
          refresh_token: current.refreshToken,
        }).toString(),
      });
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
          `Google token refresh failed for '${this.config.alias}': ${payload.error ?? res.status} ${payload.error_description ?? ''}`.trim() +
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
        refreshToken !== current.refreshToken || current.refusedAt
          ? { ...current, refreshToken, refusedAt: undefined, updatedAt: new Date().toISOString() }
          : undefined;
      return { next, result: payload.access_token };
    });
    if (result instanceof AppError) throw result;
    return result;
  }
}

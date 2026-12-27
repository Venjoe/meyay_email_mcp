import { AppError, type GmailOAuthAccountConfig } from '../types.js';
import type { EncryptedCredentialStore, StoredCredential } from './crypto-store.js';
import type { AccessTokenProvider } from './graph-auth.js';

const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const LOGIN_HINT = 'See scripts/setup-gmail-notes.md to authorize it with scripts/gmail-oauth.mjs (npm package: meyay-email-mcp gmail-oauth).';

/** Gmail OAuth2 user credentials. The refresh token and OAuth client live in the encrypted store. */
export class GoogleOAuthTokenProvider implements AccessTokenProvider {
  private readonly config: GmailOAuthAccountConfig;
  private readonly store: EncryptedCredentialStore | null;
  private cachedToken: { accessToken: string; expiresAtMs: number } | null = null;

  constructor(config: GmailOAuthAccountConfig, store: EncryptedCredentialStore | null) {
    this.config = config;
    this.store = store;
  }

  checkReadiness(): { ok: boolean; detail: string } {
    if (!this.store) {
      return { ok: false, detail: 'CREDENTIALS_MASTER_KEY is not configured' };
    }
    if (!this.store.has(this.config.credentialKey)) {
      return {
        ok: false,
        detail: `No refresh token stored under credentialKey '${this.config.credentialKey}'. ${LOGIN_HINT}`,
      };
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
      throw new AppError('MISSING_REFRESH_TOKEN', `No Google authorization found for '${alias}'. ${LOGIN_HINT}`, 503);
    }
    // The API acts on whichever mailbox authorized the token, so it must be the configured one
    if (credential.accountHint?.toLowerCase() !== email.toLowerCase()) {
      throw new AppError(
        'CREDENTIAL_ACCOUNT_MISMATCH',
        `The stored Google authorization for '${alias}' belongs to a different mailbox. ${LOGIN_HINT}`,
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

    return this.store.update(this.config.credentialKey, async (current) => {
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
        const hint = payload.error === 'invalid_grant' ? ` The authorization expired or was revoked. ${LOGIN_HINT}` : '';
        throw new AppError(
          'OAUTH_REFRESH_FAILED',
          `Google token refresh failed for '${this.config.alias}': ${payload.error ?? res.status} ${payload.error_description ?? ''}`.trim() +
            hint,
          502
        );
      }

      this.cachedToken = {
        accessToken: payload.access_token,
        expiresAtMs: Date.now() + (payload.expires_in ?? 3600) * 1000,
      };
      const next =
        payload.refresh_token && payload.refresh_token !== current.refreshToken
          ? { ...current, refreshToken: payload.refresh_token, updatedAt: new Date().toISOString() }
          : undefined;
      return { next, result: payload.access_token };
    });
  }
}

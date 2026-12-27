import { X509Certificate } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ConfidentialClientApplication } from '@azure/msal-node';
import {
  AppError,
  type GraphAppCertAccountConfig,
  type GraphDelegatedOAuthAccountConfig,
  type Readiness,
} from '../types.js';
import { thumbprint } from './certificate.js';
import type { EncryptedCredentialStore } from './crypto-store.js';
import { isRefused } from './oauth-sign-in.js';

export interface AccessTokenProvider {
  getAccessToken(): Promise<string>;
  checkReadiness(): Readiness;
}

export const signInHint = (alias: string) => `Sign in to it in the web console, or with the CLI: account sign-in ${alias}`;

const certificateHint = (alias: string) => `Run m365-account cert ${alias} to create one. See scripts/setup-m365-app-notes.md.`;

/**
 * Office 365 App-Only certificate authentication via MSAL Node.
 * Matches existing Exchange Application Access Policy / RBAC setup.
 */
export class GraphAppCertTokenProvider implements AccessTokenProvider {
  private readonly config: GraphAppCertAccountConfig;
  private readonly store: EncryptedCredentialStore | null;
  private cca: ConfidentialClientApplication | null = null;

  constructor(config: GraphAppCertAccountConfig, store: EncryptedCredentialStore | null) {
    this.config = config;
    this.store = store;
  }

  private async readKey(): Promise<{ privateKey: string; thumbprint: string }> {
    const { alias, certThumbprint, credentialKey, privateKeyPath } = this.config;
    const configured = certThumbprint.replace(/:/g, '').trim();
    if (credentialKey) {
      const stored = await this.store?.get(credentialKey);
      // Both are kept while the account switches to a new certificate, so that it can always sign in
      if (stored?.next && thumbprint(stored.next.certificate) === configured) return { privateKey: stored.next.privateKey, thumbprint: configured };
      if (!stored?.privateKey) throw new AppError('MISSING_CERT_KEY', `No private key stored for '${alias}'. ${certificateHint(alias)}`, 503);
      return { privateKey: stored.privateKey, thumbprint: stored.certificate ? thumbprint(stored.certificate) : configured };
    }
    const keyPath = path.resolve(privateKeyPath ?? '');
    if (!privateKeyPath || !fs.existsSync(keyPath)) {
      throw new AppError('MISSING_CERT_KEY', `Private key file not found for account '${alias}' at ${keyPath}`, 500);
    }
    return { privateKey: fs.readFileSync(keyPath, 'utf8'), thumbprint: configured };
  }

  private async getClient(): Promise<ConfidentialClientApplication> {
    this.cca ??= new ConfidentialClientApplication({
      auth: {
        clientId: this.config.clientId,
        authority: `https://login.microsoftonline.com/${this.config.tenantId}`,
        clientCertificate: await this.readKey(),
      },
    });
    return this.cca;
  }

  checkReadiness(): Readiness {
    const { alias, credentialKey, privateKeyPath } = this.config;
    if (!credentialKey) {
      const keyPath = path.resolve(privateKeyPath ?? '');
      return privateKeyPath && fs.existsSync(keyPath)
        ? { ok: true, detail: 'App-only certificate key present (unencrypted file)' }
        : { ok: false, detail: `Missing private key at ${keyPath}` };
    }
    if (!this.store) return { ok: false, detail: 'CREDENTIALS_MASTER_KEY is not configured' };
    const stored = this.store.peek(credentialKey);
    const configured = this.config.certThumbprint.replace(/:/g, '').trim();
    const isNext = stored?.next && thumbprint(stored.next.certificate) === configured;
    const { privateKey, certificate } = (isNext ? stored.next : stored) ?? {};
    if (!privateKey) return { ok: false, detail: `No private key stored. ${certificateHint(alias)}` };
    const expiresAt = certificate && new Date(new X509Certificate(certificate).validTo).toISOString();
    if (expiresAt && Date.parse(expiresAt) <= Date.now()) {
      return { ok: false, expired: true, expiresAt, detail: `The certificate has expired. Renew it in the web console, or with m365-account cert ${alias} --renew.` };
    }
    return { ok: true, detail: 'App-only certificate key present (encrypted)', expiresAt };
  }

  async getAccessToken(): Promise<string> {
    const cca = await this.getClient();
    const result = await cca.acquireTokenByClientCredential({
      scopes: ['https://graph.microsoft.com/.default'],
    });
    if (!result?.accessToken) {
      throw new AppError(
        'GRAPH_AUTH_FAILED',
        `Failed to acquire app-only token for account '${this.config.alias}'.`,
        502
      );
    }
    return result.accessToken;
  }
}

interface OAuthTokenResponse {
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  error?: string;
  error_description?: string;
}

/**
 * Personal Microsoft Account (Hotmail/Outlook.com) Delegated OAuth2 provider.
 * Uses AES-256-GCM encrypted store + mutex to safely persist rotating refresh tokens.
 */
export class GraphDelegatedOAuthTokenProvider implements AccessTokenProvider {
  private readonly config: GraphDelegatedOAuthAccountConfig;
  private readonly store: EncryptedCredentialStore | null;
  private cachedToken: { accessToken: string; expiresAtMs: number } | null = null;

  constructor(config: GraphDelegatedOAuthAccountConfig, store: EncryptedCredentialStore | null) {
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
      return { ok: false, expired: true, detail: `Microsoft no longer accepts the stored sign-in. ${signInHint(this.config.alias)}` };
    }
    return { ok: true, detail: 'Delegated OAuth2 refresh token present (encrypted)' };
  }

  async getAccessToken(): Promise<string> {
    if (this.cachedToken && Date.now() < this.cachedToken.expiresAtMs - 60_000) {
      return this.cachedToken.accessToken;
    }

    if (!this.store) {
      throw new AppError(
        'MISSING_MASTER_KEY',
        'CREDENTIALS_MASTER_KEY must be set to use delegated OAuth accounts.',
        500
      );
    }

    const result = await this.store.update<string | AppError>(this.config.credentialKey, async (current) => {
      // Double-check cache after acquiring the mutex
      if (this.cachedToken && Date.now() < this.cachedToken.expiresAtMs - 60_000) {
        return { result: this.cachedToken.accessToken };
      }

      if (!current?.refreshToken) {
        throw new AppError(
          'MISSING_REFRESH_TOKEN',
          `No OAuth refresh token found for '${this.config.alias}'. ${signInHint(this.config.alias)}`,
          503
        );
      }

      // `/me` is whichever mailbox authorized the token, so it must be the configured one
      if (current.accountHint?.toLowerCase() !== this.config.email.toLowerCase()) {
        throw new AppError(
          'CREDENTIAL_ACCOUNT_MISMATCH',
          `The stored authorization for '${this.config.alias}' belongs to a different mailbox. ${signInHint(this.config.alias)}`,
          503
        );
      }

      const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(this.config.tenantId)}/oauth2/v2.0/token`;
      const body = new URLSearchParams({
        client_id: this.config.clientId,
        grant_type: 'refresh_token',
        refresh_token: current.refreshToken,
        scope: this.config.scopes.join(' '),
      });

      const res = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });

      const payload = (await res.json()) as OAuthTokenResponse;
      if (!res.ok || !payload.access_token) {
        const refused = isRefused(payload.error);
        const hint = refused ? ` ${signInHint(this.config.alias)}` : '';
        const error = new AppError(
          'OAUTH_REFRESH_FAILED',
          `OAuth token refresh failed for '${this.config.alias}': ${payload.error ?? res.status} ${payload.error_description ?? ''}`.trim() + hint,
          502
        );
        // Kept, so that the web console can tell which accounts need a person
        const next = refused && !current.refusedAt ? { ...current, refusedAt: new Date().toISOString() } : undefined;
        return { next, result: error };
      }

      const expiresInSec = payload.expires_in ?? 3600;
      this.cachedToken = {
        accessToken: payload.access_token,
        expiresAtMs: Date.now() + expiresInSec * 1000,
      };

      // Persist rotated refresh token atomically when Microsoft issues a new one
      const refreshToken = payload.refresh_token ?? current.refreshToken;
      if (refreshToken !== current.refreshToken || current.refusedAt) {
        return {
          next: {
            refreshToken,
            updatedAt: new Date().toISOString(),
            accountHint: current.accountHint,
          },
          result: payload.access_token,
        };
      }

      return { result: payload.access_token };
    });
    if (result instanceof AppError) throw result;
    return result;
  }
}

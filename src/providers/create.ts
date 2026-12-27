import type { EncryptedCredentialStore } from '../auth/crypto-store.js';
import { GoogleOAuthTokenProvider } from '../auth/google-auth.js';
import { GraphAppCertTokenProvider, GraphDelegatedOAuthTokenProvider } from '../auth/graph-auth.js';
import type { AccountConfig, ServerConfig } from '../types.js';
import { GmailProvider } from './gmail-provider.js';
import { GraphMailProvider } from './graph-provider.js';
import { ImapProvider } from './imap-provider.js';
import { ImapSession, checkImapReadiness } from './imap-session.js';
import type { MailProvider } from './mail-provider.js';

export interface Connection {
  provider: MailProvider;
  /** Whether the sign-in is stored, without contacting the mail server. */
  checkReadiness(): { ok: boolean; detail: string };
}

export function createConnection(
  account: AccountConfig,
  credentialStore: EncryptedCredentialStore | null,
  config: Pick<ServerConfig, 'gmailBaseUrl' | 'graphBaseUrl' | 'defaultMaxMessageChars'>
): Connection {
  const defaultMaxChars = config.defaultMaxMessageChars;
  if (account.provider === 'imap_password') {
    return {
      provider: new ImapProvider(account, new ImapSession(account, credentialStore), { defaultMaxChars }),
      checkReadiness: () => checkImapReadiness(account, credentialStore),
    };
  }
  if (account.provider === 'gmail_oauth') {
    const tokens = new GoogleOAuthTokenProvider(account, credentialStore);
    return {
      provider: new GmailProvider(account, tokens, { gmailBaseUrl: config.gmailBaseUrl, defaultMaxChars }),
      checkReadiness: () => tokens.checkReadiness(),
    };
  }
  const tokens =
    account.provider === 'graph_app_cert'
      ? new GraphAppCertTokenProvider(account, credentialStore)
      : new GraphDelegatedOAuthTokenProvider(account, credentialStore);
  return {
    provider: new GraphMailProvider(account, tokens, { graphBaseUrl: config.graphBaseUrl, defaultMaxChars }),
    checkReadiness: () => tokens.checkReadiness(),
  };
}

/** Opens the mailbox, for IMAP accounts also the server that sends, and closes the connection again. */
export async function testConnection({ provider }: Connection): Promise<{ ok: boolean; detail: string }> {
  try {
    const health = await provider.healthCheck();
    if (health.ok) await provider.verifySending?.();
    return health;
  } catch (err) {
    return { ok: false, detail: err instanceof Error ? err.message : String(err) };
  } finally {
    await provider.close?.();
  }
}

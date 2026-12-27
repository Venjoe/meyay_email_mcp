import crypto from 'node:crypto';
import { AppError, type ImapOAuthAccountConfig } from '../types.js';
import type { StoredCredential } from './crypto-store.js';

const TIMEOUT_MS = 30_000;
const GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.modify';

/** What the token endpoints say when the stored sign-in no longer counts and a person has to sign in again. */
const REFUSED = ['invalid_grant', 'interaction_required', 'consent_required', 'invalid_client', 'unauthorized_client', 'deleted_client'];
export const isRefused = (error: string | undefined) => error !== undefined && REFUSED.includes(error);

/** The reason that a token endpoint gives, without what was sent to it, which some repeat. */
export function describeRefusal(body: { error?: unknown; error_description?: unknown }, status: number, form: Record<string, string | undefined>): string {
  let text = `${body.error ?? status} ${body.error_description ?? ''}`.trim();
  for (const name of ['client_secret', 'refresh_token', 'code', 'code_verifier', 'device_code']) {
    const secret = form[name];
    if (secret) for (const written of [secret, encodeURIComponent(secret), new URLSearchParams([['', secret]]).toString().slice(1)]) text = text.replaceAll(written, '…');
  }
  return text.slice(0, 500);
}

type Answer = { status: number; ok: boolean; body: Record<string, any>; form?: Record<string, string> };

async function request(service: string, url: string, init: RequestInit): Promise<Answer> {
  let res: Response;
  try {
    res = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
  } catch {
    throw new AppError('SIGN_IN_UNREACHABLE', `${service} could not be reached. Nothing was saved.`, 502);
  }
  return { status: res.status, ok: res.ok, body: ((await res.json().catch(() => ({}))) ?? {}) as Record<string, any> };
}

const post = async (service: string, url: string, form: Record<string, string>): Promise<Answer> => ({
  ...(await request(service, url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(form).toString(),
  })),
  form,
});

const refusal = (service: string, { status, body, form = {} }: Answer) =>
  new AppError('SIGN_IN_FAILED', `${service} refused: ${describeRefusal(body, status, form)}`, 502);

/** The API acts on whichever mailbox signed in, so refuse any other than the configured one. */
function assertMailbox(signedIn: unknown[], expected: string): void {
  const names = signedIn.filter((name): name is string => typeof name === 'string' && name !== '');
  if (names.some((name) => name.trim().toLowerCase() === expected.trim().toLowerCase())) return;
  throw new AppError(
    'WRONG_MAILBOX',
    `Signed in as '${names.join("' / '") || 'unknown'}', expected '${expected}'. Nothing was saved.`,
    409
  );
}

// ---- Microsoft, personal accounts ----

export interface MicrosoftApp {
  tenantId: string;
  clientId: string;
  scopes: string[];
}

export interface DeviceCode {
  userCode: string;
  verificationUri: string;
  deviceCode: string;
  intervalMs: number;
  expiresAt: number;
}

const microsoftUrl = (app: MicrosoftApp, endpoint: string) =>
  `https://login.microsoftonline.com/${encodeURIComponent(app.tenantId)}/oauth2/v2.0/${endpoint}`;

/** Needed for the refresh token and to see which mailbox signed in, whatever scopes the account has for its work. */
const SIGN_IN_SCOPES = ['offline_access', 'https://graph.microsoft.com/User.Read'];

export async function requestDeviceCode(app: MicrosoftApp): Promise<DeviceCode> {
  const short = (scope: string) => scope.toLowerCase().replace('https://graph.microsoft.com/', '');
  const missing = SIGN_IN_SCOPES.filter((scope) => !app.scopes.some((own) => short(own) === short(scope)));
  const scope = [...app.scopes, ...missing].join(' ');
  return startDeviceSignIn('Microsoft', microsoftUrl(app, 'devicecode'), { client_id: app.clientId, scope });
}

async function startDeviceSignIn(service: string, deviceUrl: string, form: Record<string, string>): Promise<DeviceCode> {
  const answer = await post(service, deviceUrl, form);
  const { user_code: userCode, verification_uri: verificationUri, device_code: deviceCode, interval, expires_in: expiresIn } = answer.body;
  if (!answer.ok || !userCode || !deviceCode || !String(verificationUri).startsWith('https://')) throw refusal(service, answer);
  return {
    userCode,
    verificationUri,
    deviceCode,
    intervalMs: Math.max(Number(interval) || 5, 3) * 1000,
    expiresAt: Date.now() + (Number(expiresIn) || 900) * 1000,
  };
}

/** Waits until the person has entered the code. The result is for `email` only. */
export async function awaitDeviceCode(app: MicrosoftApp, code: DeviceCode, email: string, signal?: AbortSignal): Promise<StoredCredential> {
  const answer = await awaitDeviceTokens('Microsoft', microsoftUrl(app, 'token'), { client_id: app.clientId }, code, signal);
  const me = await request('Microsoft', 'https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName', {
    headers: { Authorization: `Bearer ${answer.body.access_token}` },
  });
  if (!me.ok) throw new AppError('SIGN_IN_FAILED', `Could not verify the signed-in account (${me.status}). Nothing was saved.`, 502);
  assertMailbox([me.body.mail, me.body.userPrincipalName], email);
  return { refreshToken: answer.body.refresh_token, accountHint: email, updatedAt: new Date().toISOString() };
}

async function awaitDeviceTokens(service: string, tokenUrl: string, client: Record<string, string>, code: DeviceCode, signal?: AbortSignal): Promise<Answer> {
  let { intervalMs } = code;
  while (Date.now() < code.expiresAt) {
    await new Promise<void>((resolve) => setTimeout(resolve, intervalMs));
    signal?.throwIfAborted();
    const answer = await post(service, tokenUrl, {
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      ...client,
      device_code: code.deviceCode,
    }).catch(() => null);
    // A lost connection is no answer, so ask again
    if (!answer || answer.status >= 500 || answer.body.error === 'authorization_pending') continue;
    if (answer.body.error === 'slow_down') {
      intervalMs += 5000;
      continue;
    }
    assertTokens(service, answer);
    return answer;
  }
  throw new AppError('SIGN_IN_EXPIRED', 'The code has expired. Nothing was saved. Start again.', 410);
}

// ---- Google ----

export interface GoogleClient {
  clientId: string;
  clientSecret: string;
  /** Web clients only accept the exact addresses registered for them. */
  redirectUri?: string;
}

/** A sign-in in a browser that returns to an address of the person's computer. */
export interface BrowserSignIn {
  client: Omit<GoogleClient, 'clientSecret'> & { clientSecret?: string };
  redirectUri: string;
  state: string;
  verifier: string;
  url: string;
}

/** Reads the JSON file of an OAuth client from Google Cloud. `preferred` is where this server would get the answer itself. */
export function readGoogleClient(text: string, preferred?: string): GoogleClient {
  let json: Record<string, any> | null = null;
  try {
    json = JSON.parse(text) as Record<string, any> | null;
  } catch {
    // Its message would quote the text, which has a secret
  }
  const client = json?.installed ?? json?.web;
  if (typeof client?.client_id !== 'string' || typeof client.client_secret !== 'string') {
    throw new AppError('INVALID_GOOGLE_CLIENT', 'This is not an OAuth client file (client_secret_….json) downloaded from Google Cloud.', 400);
  }
  const { client_id: clientId, client_secret: clientSecret } = client;
  if (json!.installed) return { clientId, clientSecret };
  const usable = ((Array.isArray(client.redirect_uris) ? client.redirect_uris : []) as unknown[]).filter((uri): uri is string => {
    const url = typeof uri === 'string' && URL.canParse(uri) ? new URL(uri) : null;
    return url?.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname);
  });
  const redirectUri = usable.find((uri) => uri === preferred) ?? usable[0];
  if (!redirectUri) {
    throw new AppError('INVALID_GOOGLE_CLIENT', 'This is a web client. Create a "Desktop app" client, or register http://127.0.0.1:8765/ as its redirect URI.', 400);
  }
  return { clientId, clientSecret, redirectUri };
}

/** The page on which Google asks for access. It then sends the browser to `redirectUri`, an address of the computer that shows it. */
export function startGoogleSignIn(client: GoogleClient, email: string, redirectUri: string): BrowserSignIn {
  return startBrowserSignIn('https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=consent', client, [GMAIL_SCOPE], email, redirectUri);
}

/** `authorizeUrl` can already have parameters that its service needs. */
export function startBrowserSignIn(authorizeUrl: string, client: BrowserSignIn['client'], scopes: string[], email: string, redirectUri: string): BrowserSignIn {
  const state = crypto.randomBytes(24).toString('base64url');
  const verifier = crypto.randomBytes(48).toString('base64url');
  const target = client.redirectUri ?? redirectUri;
  const url = new URL(authorizeUrl);
  const parameters = {
    client_id: client.clientId,
    redirect_uri: target,
    response_type: 'code',
    scope: scopes.join(' '),
    login_hint: email,
    state,
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
  };
  for (const [name, value] of Object.entries(parameters)) url.searchParams.set(name, value);
  return { client, redirectUri: target, state, verifier, url: url.toString() };
}

/** The address to which the browser was sent, as copied by a person. Throws if it belongs to another sign-in. */
export function readBrowserAnswer(signIn: BrowserSignIn, address: string): { code?: string; error?: string } {
  const text = address.trim();
  const params = URL.canParse(text) ? new URL(text).searchParams : null;
  if (params?.get('state') !== signIn.state || !(params.has('code') || params.has('error'))) {
    throw new AppError('INVALID_SIGN_IN_ANSWER', 'This is not the address to which you were sent in this sign-in. Copy the whole address, with code= and state=.', 400);
  }
  return { code: params.get('code') ?? undefined, error: params.get('error') ?? undefined };
}

async function redeem(service: string, tokenUrl: string, signIn: BrowserSignIn, answer: { code?: string; error?: string }): Promise<Answer> {
  if (!answer.code) {
    // From the address, so anybody could have written it
    const reason = /^[a-z_]{1,40}$/.test(answer.error ?? '') ? answer.error : 'unknown reason';
    throw new AppError('SIGN_IN_FAILED', `${service} refused the sign-in: ${reason}. Nothing was saved.`, 400);
  }
  const { client } = signIn;
  const token = await post(service, tokenUrl, {
    client_id: client.clientId,
    ...(client.clientSecret && { client_secret: client.clientSecret }),
    grant_type: 'authorization_code',
    code: answer.code,
    code_verifier: signIn.verifier,
    redirect_uri: signIn.redirectUri,
  });
  assertTokens(service, token);
  return token;
}

function assertTokens(service: string, token: Answer): void {
  if (!token.ok || !token.body.access_token) throw refusal(service, token);
  if (!token.body.refresh_token) throw new AppError('SIGN_IN_FAILED', `${service} returned no refresh token. Nothing was saved.`, 502);
}

export async function finishGoogleSignIn(signIn: BrowserSignIn, answer: { code?: string; error?: string }, email: string): Promise<StoredCredential> {
  const token = await redeem('Google', 'https://oauth2.googleapis.com/token', signIn, answer);
  if (!String(token.body.scope ?? '').split(' ').includes(GMAIL_SCOPE)) {
    throw new AppError('GMAIL_NOT_GRANTED', 'Access to Gmail was not granted. Tick the Gmail permission on the consent page. Nothing was saved.', 400);
  }
  const profile = await request('Google', 'https://gmail.googleapis.com/gmail/v1/users/me/profile', {
    headers: { Authorization: `Bearer ${token.body.access_token}` },
  });
  if (!profile.ok) {
    throw new AppError('SIGN_IN_FAILED', `Could not verify the mailbox: ${profile.body.error?.message ?? profile.status}. Nothing was saved.`, 502);
  }
  assertMailbox([profile.body.emailAddress], email);
  return {
    refreshToken: token.body.refresh_token,
    ...signIn.client,
    accountHint: email,
    updatedAt: new Date().toISOString(),
  };
}

// ---- Any other service, for IMAP and SMTP ----

/** What a sign-in for IMAP leaves. Only the mail servers can tell which mailbox the token opens. */
export interface MailTokens {
  accessToken: string;
  refreshToken: string;
  /** The address of who signed in, if the service told it. */
  email: string | undefined;
}

/** From the ID token of OpenID Connect. It comes straight from the service, so its signature adds nothing. */
function emailIn(idToken: unknown): string | undefined {
  try {
    const claims = JSON.parse(Buffer.from(String(idToken).split('.')[1]!, 'base64url').toString('utf8'));
    // Other names, such as preferred_username, may be whatever the person chose
    return claims.email_verified === false || typeof claims.email !== 'string' ? undefined : claims.email.trim().toLowerCase();
  } catch {
    return undefined;
  }
}

const serviceOf = (account: ImapOAuthAccountConfig) => new URL(account.tokenUrl).hostname;
const mailTokens = ({ body }: Answer): MailTokens => ({ accessToken: body.access_token, refreshToken: body.refresh_token, email: emailIn(body.id_token) });
const clientForm = (account: ImapOAuthAccountConfig, secret?: string) => ({ client_id: account.clientId, ...(secret && { client_secret: secret }) });

export const requestMailCode = (account: ImapOAuthAccountConfig, secret?: string) =>
  startDeviceSignIn(serviceOf(account), account.deviceUrl!, { ...clientForm(account, secret), scope: account.scopes.join(' ') });

export const awaitMailCode = async (account: ImapOAuthAccountConfig, secret: string | undefined, code: DeviceCode, signal?: AbortSignal) =>
  mailTokens(await awaitDeviceTokens(serviceOf(account), account.tokenUrl, clientForm(account, secret), code, signal));

export const finishMailSignIn = async (account: ImapOAuthAccountConfig, signIn: BrowserSignIn, answer: { code?: string; error?: string }) =>
  mailTokens(await redeem(serviceOf(account), account.tokenUrl, signIn, answer));

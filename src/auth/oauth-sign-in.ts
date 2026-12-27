import crypto from 'node:crypto';
import { AppError } from '../types.js';
import type { StoredCredential } from './crypto-store.js';

const TIMEOUT_MS = 30_000;
const GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.modify';

/** What the token endpoints say when the stored sign-in no longer counts and a person has to sign in again. */
const REFUSED = ['invalid_grant', 'interaction_required', 'consent_required', 'invalid_client', 'unauthorized_client', 'deleted_client'];
export const isRefused = (error: string | undefined) => error !== undefined && REFUSED.includes(error);

type Answer = { status: number; ok: boolean; body: Record<string, any> };

async function request(service: string, url: string, init: RequestInit): Promise<Answer> {
  let res: Response;
  try {
    res = await fetch(url, { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
  } catch {
    throw new AppError('SIGN_IN_UNREACHABLE', `${service} could not be reached. Nothing was saved.`, 502);
  }
  return { status: res.status, ok: res.ok, body: ((await res.json().catch(() => ({}))) ?? {}) as Record<string, any> };
}

const post = (service: string, url: string, form: Record<string, string>) =>
  request(service, url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(form).toString(),
  });

const refusal = (service: string, { status, body }: Answer) =>
  new AppError('SIGN_IN_FAILED', `${service} refused: ${body.error ?? status} ${body.error_description ?? ''}`.trim(), 502);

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
  const answer = await post('Microsoft', microsoftUrl(app, 'devicecode'), { client_id: app.clientId, scope });
  const { user_code: userCode, verification_uri: verificationUri, device_code: deviceCode, interval, expires_in: expiresIn } = answer.body;
  if (!answer.ok || !userCode || !deviceCode || !String(verificationUri).startsWith('https://')) throw refusal('Microsoft', answer);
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
  let { intervalMs } = code;
  while (Date.now() < code.expiresAt) {
    await new Promise<void>((resolve) => setTimeout(resolve, intervalMs));
    signal?.throwIfAborted();
    const answer = await post('Microsoft', microsoftUrl(app, 'token'), {
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      client_id: app.clientId,
      device_code: code.deviceCode,
    }).catch(() => null);
    // A lost connection is no answer, so ask again
    if (!answer || answer.status >= 500 || answer.body.error === 'authorization_pending') continue;
    if (answer.body.error === 'slow_down') {
      intervalMs += 5000;
      continue;
    }
    if (!answer.ok || !answer.body.refresh_token) throw refusal('Microsoft', answer);
    const me = await request('Microsoft', 'https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName', {
      headers: { Authorization: `Bearer ${answer.body.access_token}` },
    });
    if (!me.ok) throw new AppError('SIGN_IN_FAILED', `Could not verify the signed-in account (${me.status}). Nothing was saved.`, 502);
    assertMailbox([me.body.mail, me.body.userPrincipalName], email);
    return { refreshToken: answer.body.refresh_token, accountHint: email, updatedAt: new Date().toISOString() };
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

export interface GoogleSignIn {
  client: GoogleClient;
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
export function startGoogleSignIn(client: GoogleClient, email: string, redirectUri: string): GoogleSignIn {
  const state = crypto.randomBytes(24).toString('base64url');
  const verifier = crypto.randomBytes(48).toString('base64url');
  const target = client.redirectUri ?? redirectUri;
  const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  url.search = new URLSearchParams({
    client_id: client.clientId,
    redirect_uri: target,
    response_type: 'code',
    scope: GMAIL_SCOPE,
    access_type: 'offline',
    prompt: 'consent',
    login_hint: email,
    state,
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
  }).toString();
  return { client, redirectUri: target, state, verifier, url: url.toString() };
}

/** The address to which Google sent the browser, as copied by a person. Throws if it belongs to another sign-in. */
export function readGoogleAnswer(signIn: GoogleSignIn, address: string): { code?: string; error?: string } {
  const text = address.trim();
  const params = URL.canParse(text) ? new URL(text).searchParams : null;
  if (params?.get('state') !== signIn.state || !(params.has('code') || params.has('error'))) {
    throw new AppError('INVALID_GOOGLE_ANSWER', 'This is not the address to which Google sent you in this sign-in. Copy the whole address, with code= and state=.', 400);
  }
  return { code: params.get('code') ?? undefined, error: params.get('error') ?? undefined };
}

export async function finishGoogleSignIn(signIn: GoogleSignIn, answer: { code?: string; error?: string }, email: string): Promise<StoredCredential> {
  if (!answer.code) {
    // From the address, so anybody could have written it
    const reason = /^[a-z_]{1,40}$/.test(answer.error ?? '') ? answer.error : 'unknown reason';
    throw new AppError('SIGN_IN_FAILED', `Google refused the sign-in: ${reason}. Nothing was saved.`, 400);
  }
  const { client } = signIn;
  const token = await post('Google', 'https://oauth2.googleapis.com/token', {
    client_id: client.clientId,
    client_secret: client.clientSecret,
    grant_type: 'authorization_code',
    code: answer.code,
    code_verifier: signIn.verifier,
    redirect_uri: signIn.redirectUri,
  });
  if (!token.ok) throw refusal('Google', token);
  if (!token.body.refresh_token) throw new AppError('SIGN_IN_FAILED', 'Google returned no refresh token. Nothing was saved.', 502);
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
    ...client,
    accountHint: email,
    updatedAt: new Date().toISOString(),
  };
}

#!/usr/bin/env node
/**
 * Authorizes a Gmail mailbox. Google's device-code flow does not support Gmail, so signing in needs
 * a browser on this computer while the credentials are stored on the server. Run both halves as one
 * pipe; nothing secret is displayed or written to disk on the way:
 *
 *   node scripts/gmail-oauth.mjs login --client <client_secret.json> --email <address> \
 *     | ssh <server> 'cd <deployment> && docker compose exec -T email-mcp-server \
 *         node scripts/gmail-oauth.mjs store --credential-key gmail --email <address>'
 *
 * `store` needs CREDENTIALS_MASTER_KEY, which the container already has. Without Docker it is read
 * from .env, and on a single computer the pipe goes straight to `node scripts/gmail-oauth.mjs store`.
 */
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';

const SCOPE = 'https://www.googleapis.com/auth/gmail.modify';
const LOGIN_TIMEOUT_MS = 5 * 60_000;

function arg(flag, fallback) {
  const index = process.argv.indexOf(flag);
  const value = index === -1 ? fallback : process.argv[index + 1];
  if (!value) throw new Error(`Missing ${flag}.`);
  return value;
}

function readClient(file) {
  const json = JSON.parse(fs.readFileSync(file, 'utf8'));
  const client = json.installed ?? json.web;
  if (!client?.client_id || !client.client_secret) {
    throw new Error(`${file} is not an OAuth client file downloaded from Google Cloud.`);
  }
  if (json.installed) return { ...client, redirect: null };
  // Web clients only accept the exact addresses registered for them
  const redirect = (client.redirect_uris ?? []).find((uri) => {
    const { protocol, hostname, port } = new URL(uri);
    return protocol === 'http:' && ['localhost', '127.0.0.1'].includes(hostname) && port;
  });
  if (!redirect) {
    throw new Error('This is a web client. Create a "Desktop app" client, or register http://127.0.0.1:8765/ as its redirect URI.');
  }
  return { ...client, redirect };
}

function openBrowser(url) {
  console.error(`Sign in with Google in your browser. If it does not open, visit:\n\n${url}\n`);
  const [command, ...args] = {
    darwin: ['open'],
    linux: ['xdg-open'],
    win32: ['rundll32', 'url.dll,FileProtocolHandler'],
  }[process.platform] ?? [];
  if (command) spawn(command, [...args, url], { stdio: 'ignore', detached: true }).on('error', () => {}).unref();
}

/** Waits for Google's redirect to this computer and returns the authorization code. */
async function authorize(client, email) {
  const state = crypto.randomBytes(24).toString('base64url');
  const verifier = crypto.randomBytes(48).toString('base64url');
  const server = http.createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    const fixed = client.redirect && new URL(client.redirect);
    server.listen(fixed ? Number(fixed.port) : 0, fixed ? fixed.hostname : '127.0.0.1', resolve);
  });
  // Desktop clients may use any port on this computer
  const redirectUri = client.redirect ?? `http://127.0.0.1:${server.address().port}`;

  const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  url.search = new URLSearchParams({
    client_id: client.client_id,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: SCOPE,
    access_type: 'offline',
    prompt: 'consent',
    login_hint: email,
    state,
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
  }).toString();

  try {
    const code = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timed out waiting for the sign-in.')), LOGIN_TIMEOUT_MS);
      server.on('request', (req, res) => {
        const params = new URL(req.url, 'http://127.0.0.1').searchParams;
        // Ignores favicon requests and anything not started by this sign-in
        if (params.get('state') !== state) return void res.writeHead(404).end();
        const ok = params.has('code');
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', Connection: 'close' });
        res.end(ok ? 'Signed in. Return to the terminal to see the result.' : 'Sign-in was not completed.');
        clearTimeout(timer);
        if (ok) resolve(params.get('code'));
        else reject(new Error(`Google refused the sign-in: ${params.get('error')}`));
      });
      openBrowser(url.toString());
    });
    return { code, verifier, redirectUri };
  } finally {
    server.close();
    server.closeAllConnections();
  }
}

async function login() {
  const email = arg('--email');
  const client = readClient(arg('--client'));
  if (process.stdout.isTTY) {
    throw new Error('The output contains credentials. Pipe it into the "store" command instead of the terminal.');
  }
  const { code, verifier, redirectUri } = await authorize(client, email);
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: client.client_id,
      client_secret: client.client_secret,
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      redirect_uri: redirectUri,
    }).toString(),
  });
  const token = await res.json();
  if (!res.ok) throw new Error(`Google token request failed: ${token.error} ${token.error_description ?? ''}`);
  if (!token.refresh_token) throw new Error('Google returned no refresh token. Nothing was saved.');
  if (!token.scope?.split(' ').includes(SCOPE)) {
    throw new Error('Access to Gmail was not granted. Tick the Gmail permission on the consent page. Nothing was saved.');
  }

  // The API acts on whichever mailbox signed in, so refuse any other than the configured one
  const profileRes = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/profile', {
    headers: { Authorization: `Bearer ${token.access_token}` },
  });
  const profile = await profileRes.json();
  if (!profileRes.ok) {
    throw new Error(`Could not verify the mailbox: ${profile.error?.message ?? profileRes.status}. Nothing was saved.`);
  }
  if (profile.emailAddress?.toLowerCase() !== email.toLowerCase()) {
    throw new Error(`Signed in as '${profile.emailAddress}', expected '${email}'. Nothing was saved.`);
  }
  process.stdout.write(
    JSON.stringify({
      email: profile.emailAddress,
      clientId: client.client_id,
      clientSecret: client.client_secret,
      refreshToken: token.refresh_token,
    })
  );
  console.error(`Signed in as ${profile.emailAddress}. Sending the credentials to the store command.`);
}

async function store() {
  (await import('../dist/env.js')).loadEnvFile();
  const credentialKey = arg('--credential-key', 'gmail');
  const email = arg('--email');
  const masterKey = process.env.CREDENTIALS_MASTER_KEY?.trim();
  if (!masterKey) throw new Error('CREDENTIALS_MASTER_KEY is required.');
  const input = fs.readFileSync(0, 'utf8');
  if (!input.trim()) throw new Error('No credentials received. Nothing was saved.');
  const credential = JSON.parse(input);
  if (!credential.refreshToken || !credential.clientId || !credential.clientSecret) {
    throw new Error('The received credentials are incomplete. Nothing was saved.');
  }
  if (credential.email?.toLowerCase() !== email.toLowerCase()) {
    throw new Error(`Received credentials for '${credential.email}', expected '${email}'. Nothing was saved.`);
  }
  const { EncryptedCredentialStore } = await import('../dist/auth/crypto-store.js');
  const file = process.env.CREDENTIALS_FILE_PATH?.trim() || './data/credentials.enc';
  await new EncryptedCredentialStore(file, masterKey).set(credentialKey, {
    refreshToken: credential.refreshToken,
    clientId: credential.clientId,
    clientSecret: credential.clientSecret,
    accountHint: credential.email,
    updatedAt: new Date().toISOString(),
  });
  console.log(`Saved encrypted credentials for ${credential.email} under '${credentialKey}'.`);
}

const command = { login, store }[process.argv[2]];
try {
  if (!command) throw new Error('Usage: gmail-oauth.mjs login|store (see the comment at the top of this file)');
  await command();
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exitCode = 1;
}

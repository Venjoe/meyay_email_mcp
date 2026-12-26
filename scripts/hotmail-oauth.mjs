#!/usr/bin/env node
/**
 * Headless-friendly Microsoft Device Code OAuth2 helper for Hotmail (MSA consumers).
 * Acquires a delegated refresh token with Microsoft Graph Mail.ReadWrite + Mail.Send scopes
 * and stores it encrypted with AES-256-GCM inside CREDENTIALS_FILE_PATH.
 *
 * Usage, with CREDENTIALS_MASTER_KEY and HOTMAIL_CLIENT_ID in .env or in the environment:
 *   node scripts/hotmail-oauth.mjs --email <address> [--credential-key hotmail]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

function parseArg(flag, fallback) {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && process.argv[idx + 1]) return process.argv[idx + 1];
  return fallback;
}

// Same as src/env.ts
const envFile = process.env.ENV_FILE_PATH?.trim() || './.env';
if (process.env.DOCKER_CONTAINER !== 'true' && fs.existsSync(envFile)) process.loadEnvFile(envFile);

const masterKeyBase64 = process.env.CREDENTIALS_MASTER_KEY?.trim();
const clientId = process.env.HOTMAIL_CLIENT_ID?.trim();
const tenantId = process.env.HOTMAIL_TENANT_ID?.trim() || 'consumers';
const credentialsPath = path.resolve(process.env.CREDENTIALS_FILE_PATH || './data/credentials.enc');
const credentialKey = parseArg('--credential-key', 'hotmail');
const expectedEmail = parseArg('--email');
const scopes = [
  'offline_access',
  'https://graph.microsoft.com/Mail.ReadWrite',
  'https://graph.microsoft.com/Mail.Send',
  'https://graph.microsoft.com/User.Read',
];

if (!expectedEmail) {
  console.error('Error: --email <address> is required: the mailbox you will sign in with.');
  process.exit(1);
}

if (!masterKeyBase64 || !clientId) {
  console.error('Error: CREDENTIALS_MASTER_KEY and HOTMAIL_CLIENT_ID environment variables are required.');
  process.exit(1);
}

const masterKey = Buffer.from(masterKeyBase64, 'base64');
if (masterKey.length !== 32) {
  console.error('Error: CREDENTIALS_MASTER_KEY must decode to exactly 32 bytes.');
  process.exit(1);
}

function readExistingMap() {
  if (!fs.existsSync(credentialsPath)) return {};
  const envelope = JSON.parse(fs.readFileSync(credentialsPath, 'utf8'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey, Buffer.from(envelope.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
    decipher.final(),
  ]);
  return JSON.parse(plain.toString('utf8'));
}

function writeEncryptedMap(map) {
  fs.mkdirSync(path.dirname(credentialsPath), { recursive: true, mode: 0o700 });
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKey, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(map, null, 2), 'utf8')),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  const envelope = {
    version: 1,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
  const tmp = `${credentialsPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(envelope, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, credentialsPath);
  try {
    fs.chmodSync(credentialsPath, 0o600);
  } catch {
    // ignore
  }
}

/**
 * Same lock as src/auth/file-lock.ts, copied because this script must run without a build. The
 * server may be refreshing a token right now and would overwrite the new entry, or lose its own.
 */
async function withCredentialsLock(task) {
  fs.mkdirSync(path.dirname(credentialsPath), { recursive: true, mode: 0o700 });
  const lock = new DatabaseSync(`${credentialsPath}.lock`);
  try {
    const deadline = Date.now() + 60_000;
    for (;;) {
      try {
        lock.exec('BEGIN IMMEDIATE');
        break;
      } catch (err) {
        if (err.errcode !== 5) throw err; // 5 = SQLITE_BUSY
        if (Date.now() > deadline) throw new Error('The credential store is in use. No token was saved; try again.');
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    return task();
  } finally {
    lock.close();
  }
}

/**
 * The provider reads and sends through `/me`, i.e. whichever account signed in. Refuse to store a
 * token for any mailbox other than the configured one.
 */
async function assertSignedInAs(accessToken, expectedEmail) {
  const res = await fetch('https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName', {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    throw new Error(`Could not verify the signed-in account (${res.status}). No token was saved.`);
  }
  const me = await res.json();
  const identities = [me.mail, me.userPrincipalName].filter(Boolean).map((v) => v.trim().toLowerCase());
  if (!identities.includes(expectedEmail.trim().toLowerCase())) {
    throw new Error(
      `Signed in as '${identities.join("' / '") || 'unknown'}', expected '${expectedEmail}'. No token was saved. ` +
        'Sign in with the configured mailbox, or pass its primary address via --email.'
    );
  }
}

async function main() {
  const dcUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/devicecode`;
  const dcRes = await fetch(dcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: clientId,
      scope: scopes.join(' '),
    }).toString(),
  });

  const dc = await dcRes.json();
  if (!dcRes.ok) {
    throw new Error(`Device code request failed: ${dc.error} ${dc.error_description || ''}`);
  }

  console.log('\n' + dc.message + '\n');

  const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
  const intervalMs = Math.max((dc.interval || 5) * 1000, 3000);
  const deadline = Date.now() + (dc.expires_in || 900) * 1000;

  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, intervalMs));
    const res = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        client_id: clientId,
        device_code: dc.device_code,
      }).toString(),
    });
    const payload = await res.json();
    if (res.ok && payload.refresh_token) {
      await assertSignedInAs(payload.access_token, expectedEmail);
      await withCredentialsLock(() => {
        const map = readExistingMap();
        map[credentialKey] = {
          refreshToken: payload.refresh_token,
          updatedAt: new Date().toISOString(),
          accountHint: expectedEmail,
        };
        writeEncryptedMap(map);
      });
      console.log(`Saved encrypted refresh token for '${credentialKey}' to ${credentialsPath}`);
      console.log('Do NOT print, commit, or share credentials.enc or CREDENTIALS_MASTER_KEY.');
      return;
    }
    if (payload.error === 'authorization_pending' || payload.error === 'slow_down') {
      continue;
    }
    throw new Error(`OAuth device code failed: ${payload.error} ${payload.error_description || ''}`);
  }

  throw new Error('Timed out waiting for device code authorization.');
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});

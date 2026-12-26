import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { EncryptedCredentialStore } from '../src/auth/crypto-store.js';
import { GraphDelegatedOAuthTokenProvider } from '../src/auth/graph-auth.js';
import type { GraphDelegatedOAuthAccountConfig } from '../src/types.js';

test('encrypts credentials with AES-256-GCM and serializes concurrent updates', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-cred-'));
  const filePath = path.join(tmpDir, 'credentials.enc');
  const key = crypto.randomBytes(32).toString('base64');

  const store = new EncryptedCredentialStore(filePath, key);
  await store.set('hotmail', {
    refreshToken: 'initial-secret-token',
    updatedAt: new Date().toISOString(),
    accountHint: 'owner@hotmail.example',
  });

  // Plaintext token must not appear on disk
  const rawDisk = fs.readFileSync(filePath, 'utf8');
  assert.ok(!rawDisk.includes('initial-secret-token'));
  assert.equal(store.has('hotmail'), true);

  // Run concurrent mutex-serialized updates
  await Promise.all(
    Array.from({ length: 5 }, (_, i) =>
      store.update('hotmail', async (current) => {
        const nextToken = `${current?.refreshToken ?? ''}-${i}`;
        return {
          next: {
            refreshToken: nextToken,
            updatedAt: new Date().toISOString(),
          },
          result: nextToken,
        };
      })
    )
  );

  const finalCred = await store.get('hotmail');
  assert.ok(finalCred);
  for (let i = 0; i < 5; i += 1) {
    assert.ok(finalCred.refreshToken!.includes(`-${i}`));
  }

  // Wrong key fails to decrypt
  const wrongKeyStore = new EncryptedCredentialStore(filePath, crypto.randomBytes(32).toString('base64'));
  await assert.rejects(() => wrongKeyStore.get('hotmail'));

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('a second process cannot overwrite a refresh that is under way', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-cred-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const filePath = path.join(dir, 'credentials.enc');
  const key = crypto.randomBytes(32).toString('base64');
  const [server, script] = [new EncryptedCredentialStore(filePath, key), new EncryptedCredentialStore(filePath, key)];
  await server.set('hotmail', { refreshToken: 'old', updatedAt: '' });

  let second: Promise<void> | undefined;
  await server.update('hotmail', async () => {
    second = script.set('gmail', { refreshToken: 'g', updatedAt: '' });
    await sleep(200);
    return { next: { refreshToken: 'rotated', updatedAt: '' }, result: null };
  });
  await second;
  assert.equal((await server.get('hotmail'))?.refreshToken, 'rotated');
  assert.equal((await server.get('gmail'))?.refreshToken, 'g');

  // A failed update must release the lock
  await assert.rejects(() => server.update('hotmail', async () => Promise.reject(new Error('refresh failed'))));
  await script.set('gmail', { refreshToken: 'g2', updatedAt: '' });
});

test('hotmail-oauth.mjs waits for a refresh in the running server', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-cred-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const filePath = path.join(dir, 'credentials.enc');
  const key = crypto.randomBytes(32).toString('base64');
  const server = new EncryptedCredentialStore(filePath, key);
  await server.set('gmail', { refreshToken: 'old', updatedAt: '' });

  // Microsoft's answers, and no waiting between polls
  const preload = `
    const timer = globalThis.setTimeout;
    globalThis.setTimeout = (fn, ms, ...args) => timer(fn, Math.min(ms, 20), ...args);
    globalThis.fetch = async (url) => Response.json(
      url.endsWith('/devicecode') ? { message: 'SIGN IN', device_code: 'd' }
      : url.endsWith('/token') ? { refresh_token: 'new', access_token: 'a' }
      : { mail: 'owner@hotmail.example' });`;
  const child = spawn(
    process.execPath,
    ['--import', `data:text/javascript,${encodeURIComponent(preload)}`, path.resolve('scripts/hotmail-oauth.mjs'), '--email', 'owner@hotmail.example'],
    { cwd: dir, env: { CREDENTIALS_MASTER_KEY: key, HOTMAIL_CLIENT_ID: 'c', CREDENTIALS_FILE_PATH: filePath }, stdio: ['ignore', 'pipe', 'pipe'] }
  );
  let errors = '';
  child.stderr.on('data', (chunk) => (errors += String(chunk)));
  const exited = once(child, 'exit');
  await server.update('gmail', async () => {
    await Promise.race([once(child.stdout, 'data'), exited]);
    await Promise.race([exited, sleep(1000)]);
    return { next: { refreshToken: 'rotated', updatedAt: '' }, result: null };
  });
  assert.equal((await exited)[0], 0, errors);
  assert.equal((await server.get('gmail'))?.refreshToken, 'rotated');
  assert.equal((await server.get('hotmail'))?.refreshToken, 'new');
});

test('a Hotmail refresh needs a credential for the configured mailbox', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-cred-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = new EncryptedCredentialStore(path.join(dir, 'c.enc'), crypto.randomBytes(32).toString('base64'));
  const account: GraphDelegatedOAuthAccountConfig = {
    alias: 'hotmail', email: 'owner@hotmail.example', displayName: 'Owner', provider: 'graph_delegated_oauth',
    tenantId: 'consumers', clientId: 'c', credentialKey: 'hotmail', scopes: ['s'], autoCcSelf: true, dailySendLimit: 5, enabled: true,
  };
  let requests = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    requests += 1;
    return Response.json({ access_token: 'at', refresh_token: 'rotated' });
  });
  const token = () => new GraphDelegatedOAuthTokenProvider(account, store).getAccessToken();
  await store.set('hotmail', { refreshToken: 'rt', updatedAt: '', accountHint: 'other@hotmail.example' });
  await assert.rejects(token, (err: { code?: string }) => err.code === 'CREDENTIAL_ACCOUNT_MISMATCH');
  assert.equal(requests, 0);
  await store.set('hotmail', { refreshToken: 'rt', updatedAt: '', accountHint: 'Owner@hotmail.example' });
  assert.equal(await token(), 'at');
  assert.equal((await store.get('hotmail'))?.refreshToken, 'rotated');
});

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

  // A refusal is kept for the web console, a passing problem is not, and a later success clears it
  const readiness = () => new GraphDelegatedOAuthTokenProvider(account, store).checkReadiness();
  const answer = (body: object, status: number) => t.mock.method(globalThis, 'fetch', async () => Response.json(body, { status }));
  answer({ error: 'temporarily_unavailable' }, 503);
  await assert.rejects(token);
  assert.deepEqual([readiness().ok, readiness().expired], [true, undefined]);
  answer({ error: 'invalid_grant' }, 400);
  await assert.rejects(token, /account sign-in hotmail/);
  assert.deepEqual([readiness().ok, readiness().expired], [false, true]);
  answer({ access_token: 'at' }, 200);
  assert.equal(await token(), 'at');
  assert.equal(readiness().ok, true);
  assert.equal((await store.get('hotmail'))?.refreshToken, 'rotated');
});

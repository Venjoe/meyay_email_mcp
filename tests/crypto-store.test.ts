import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { EncryptedCredentialStore } from '../src/auth/crypto-store.js';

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

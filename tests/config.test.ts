import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { loadConfig } from '../src/config.js';

test('example config files load, and no insecure defaults are applied', () => {
  const config = loadConfig({
    ACCOUNTS_CONFIG_PATH: 'config/accounts.example.json',
    CLIENTS_CONFIG_PATH: 'config/clients.example.json',
  });
  assert.equal(config.clients.length, 0);
  assert.equal(config.bindIp, '127.0.0.1');
  assert.equal(config.host, undefined);
  assert.equal(config.adminDefaultPassword, undefined);
});

test('only one enabled account per mailbox is accepted', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-cfg-'));
  const file = path.join(dir, 'accounts.json');
  const account = (alias: string, email: string, enabled = true) => ({
    alias, email, displayName: alias, provider: 'gmail_oauth', credentialKey: alias, enabled,
  });
  const load = (...accounts: unknown[]) => {
    fs.writeFileSync(file, JSON.stringify({ accounts }));
    return loadConfig({ ACCOUNTS_CONFIG_PATH: file, CLIENTS_CONFIG_PATH: 'config/clients.example.json' });
  };
  assert.throws(() => load(account('a', 'me@x.test'), account('b', 'ME@x.test')), /Duplicate account email/);
  assert.equal(load(account('a', 'me@x.test'), account('b', 'me@x.test', false)).accounts.length, 2);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a malformed (non-placeholder) token hash is still rejected', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-cfg-'));
  const file = path.join(dir, 'clients.json');
  fs.writeFileSync(
    file,
    JSON.stringify({ clients: [{ clientId: 'a', tokenSha256: 'abc', accounts: ['*'], scopes: ['mail:read'] }] })
  );
  assert.throws(
    () => loadConfig({ ACCOUNTS_CONFIG_PATH: 'config/accounts.example.json', CLIENTS_CONFIG_PATH: file }),
    /64-char hex/
  );
  fs.rmSync(dir, { recursive: true, force: true });
});

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createCertificate } from '../src/auth/certificate.js';
import { loadConfig, parseAccount, readAccountsFile } from '../src/config.js';

test('the example clients file loads, and no insecure defaults are applied', () => {
  const config = loadConfig({
    CLIENTS_CONFIG_PATH: 'config/clients.example.json',
    SQLITE_DB_PATH: '',
    CREDENTIALS_FILE_PATH: ' ',
    GRAPH_BASE_URL: '',
  });
  // An empty line in .env means the default, as in the CLI and the scripts
  assert.equal(config.sqliteDbPath, './data/email-mcp.db');
  assert.equal(config.credentialsFilePath, './data/credentials.enc');
  assert.equal(config.graphBaseUrl, 'https://graph.microsoft.com/v1.0');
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
    return readAccountsFile(file);
  };
  assert.throws(() => load(account('a', 'me@x.test'), account('b', 'ME@x.test')), /Duplicate account email/);
  assert.equal(load(account('a', 'me@x.test'), account('b', 'me@x.test', false)).length, 2);
  // What could not be read back from the database is refused before it gets there
  const oauth = { ...account('a', 'me@x.test'), provider: 'imap_oauth', imapHost: 'i', smtpHost: 's', clientId: 'c', scopes: 'mail', tokenUrl: 'https://id.x.test/token' };
  assert.throws(() => load(oauth), /deviceUrl or authorizeUrl/);
  assert.equal(load({ ...oauth, deviceUrl: 'https://id.x.test/device' }).length, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('IMAP accounts accept a trusted receiving server', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-cfg-'));
  const file = path.join(dir, 'accounts.json');
  const load = (trustedAuthservId?: string) => {
    const account = { alias: 'a', email: 'me@x.test', displayName: 'a', provider: 'imap_password', imapHost: 'i', smtpHost: 's', credentialKey: 'a', trustedAuthservId };
    fs.writeFileSync(file, JSON.stringify({ accounts: [account] }));
    return readAccountsFile(file)[0]!;
  };
  assert.equal((load('mail.test') as { trustedAuthservId?: string }).trustedAuthservId, 'mail.test');
  assert.equal((load('localhost') as { trustedAuthservId?: string }).trustedAuthservId, 'localhost');
  assert.equal((load() as { trustedAuthservId?: string }).trustedAuthservId, undefined);
  for (const bad of ['', '*.mail.test', 'mail..test', 'mail.test; x']) assert.throws(() => load(bad), bad);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a trusted certificate is checked and never quoted', () => {
  const { certificate, privateKey } = createCertificate('mail', 2);
  const parse = (tlsCertificate: string) =>
    parseAccount({ alias: 'a', email: 'me@x.test', displayName: 'a', provider: 'imap_password', imapHost: 'i', smtpHost: 's', credentialKey: 'a', tlsCertificate });
  const { tlsCertificate } = parse(`Bridge\r\n${certificate.replaceAll('\n', '\r\n')}\r\n${certificate}`) as { tlsCertificate?: string };
  assert.equal(tlsCertificate, `${certificate.trim()}\n${certificate.trim()}`);
  for (const bad of ['', 'cert.pem', privateKey, `${certificate}${privateKey}`, certificate.replace(/M/g, 'A')]) {
    assert.throws(() => parse(bad), (err: Error) => /tlsCertificate: must be the public/.test(err.message) && !err.message.includes(privateKey.slice(40, 80)));
  }
});

test('a malformed (non-placeholder) token hash is still rejected', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-cfg-'));
  const file = path.join(dir, 'clients.json');
  fs.writeFileSync(
    file,
    JSON.stringify({ clients: [{ clientId: 'a', tokenSha256: 'abc', accounts: ['*'], scopes: ['mail:read'] }] })
  );
  assert.throws(
    () => loadConfig({ CLIENTS_CONFIG_PATH: file }),
    /64-char hex/
  );
  fs.rmSync(dir, { recursive: true, force: true });
});

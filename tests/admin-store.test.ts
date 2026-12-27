import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { hashPassword, isIpAllowed } from '../src/auth/password.js';
import { AdminStore, syncEnvFile } from '../src/db/admin-store.js';
import { openDatabase } from '../src/db/database.js';

test('bootstrap admin forces password change, verifies scrypt hash, and revokes sessions on change', () => {
  const db = openDatabase(':memory:');
  const store = new AdminStore(db);

  assert.equal(store.ensureBootstrapAdmin('admin', 'Bootstrap#1'), 'created');
  assert.equal(store.ensureBootstrapAdmin('admin', 'Bootstrap#2'), 'exists');

  const login = store.verifyAdminCredentials('admin', 'Bootstrap#1');
  assert.ok(login);
  assert.equal(login.mustChangePassword, true);
  assert.equal(store.verifyAdminCredentials('admin', 'wrong'), null);

  const s1 = store.createSession({ username: 'admin', ipAddress: '127.0.0.1' });
  const s2 = store.createSession({ username: 'admin', ipAddress: '127.0.0.2' });

  const updated = store.setAdminPassword('admin', 'StrongPass#2026', {
    mustChangePassword: false,
    revokeSessions: true,
    keepSessionHash: s1.session.tokenSha256,
  });
  assert.equal(updated.mustChangePassword, false);
  assert.equal(store.verifyAdminCredentials('admin', 'Bootstrap#1'), null);
  assert.ok(store.verifyAdminCredentials('admin', 'StrongPass#2026'));

  assert.ok(store.getSessionByRawToken(s1.rawToken));
  assert.equal(store.getSessionByRawToken(s2.rawToken), null);
  db.close();
});

test('manages API key CRUD, rotate, enable/disable, IP allowlist, and network settings sync', () => {
  const db = openDatabase(':memory:');
  const store = new AdminStore(db);

  const created = store.createApiKey({
    clientId: 'bot-a',
    description: 'Triage bot',
    accounts: ['work', 'hotmail'],
    scopes: ['mail:read', 'mail:move'],
    allowedIps: ['127.0.0.1', '100.64.*'],
    rateLimitPerMin: 30,
    createdBy: 'cli:local',
  });
  assert.ok(created.rawToken.startsWith('emcp_'));
  assert.equal(created.record.tokenPrefix, created.rawToken.slice(0, 12));

  // Rejects duplicate clientId
  assert.throws(() =>
    store.createApiKey({
      clientId: 'bot-a',
      accounts: ['work'],
      scopes: ['mail:read'],
      createdBy: 'cli:local',
    })
  );

  // Update scopes + disable
  const updated = store.updateApiKey('bot-a', {
    scopes: ['mail:read', 'mail:analyze', 'mail:move'],
    enabled: false,
  });
  assert.equal(updated.enabled, false);
  assert.ok(updated.scopes.includes('mail:analyze'));

  // Rotate re-enables and replaces token
  const rotated = store.rotateApiKey('bot-a');
  assert.notEqual(rotated.rawToken, created.rawToken);
  assert.equal(rotated.record.enabled, true);

  // IP matching helper
  assert.equal(isIpAllowed('127.0.0.1', updated.allowedIps), true);
  assert.equal(isIpAllowed('100.64.9.10', updated.allowedIps), true);
  assert.equal(isIpAllowed('192.168.1.50', updated.allowedIps), false);
  assert.equal(isIpAllowed('::ffff:127.0.0.1', updated.allowedIps), true);

  // Delete
  assert.equal(store.deleteApiKey('bot-a'), true);
  assert.equal(store.getApiKeyByClientId('bot-a'), null);

  // Network settings + .env sync
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-env-'));
  const envFile = path.join(tmpDir, '.env');
  fs.writeFileSync(envFile, 'BIND_IP=127.0.0.1\nPORT=3840\nOTHER_VAR=keep\n', 'utf8');

  const netRes = store.setNetworkSettings({ bindIp: '100.64.0.10', port: 4444 }, 'cli:local', envFile);
  assert.equal(netRes.settings.bindIp, '100.64.0.10');
  assert.equal(netRes.settings.port, 4444);
  assert.equal(netRes.envSync?.updated, true);

  const envText = fs.readFileSync(envFile, 'utf8');
  assert.ok(envText.includes('BIND_IP=100.64.0.10'));
  assert.ok(envText.includes('PORT=4444'));
  assert.ok(envText.includes('OTHER_VAR=keep'));

  // The last of several lines counts when the file is read
  const twice = path.join(tmpDir, 'twice.env');
  fs.writeFileSync(twice, 'PORT=1\nPORT=2\n');
  syncEnvFile(twice, { PORT: '3' });
  assert.equal(fs.readFileSync(twice, 'utf8'), 'PORT=3\nPORT=3\n');
  if (process.platform !== 'win32') {
    const pipe = path.join(tmpDir, 'pipe.env');
    execFileSync('mkfifo', [pipe]);
    assert.equal(syncEnvFile(pipe, { PORT: '3' }).updated, false);
  }

  // Direct syncEnvFile handles missing file gracefully
  const missing = syncEnvFile(path.join(tmpDir, 'nope.env'), { PORT: '9999' });
  assert.equal(missing.updated, false);

  fs.rmSync(tmpDir, { recursive: true, force: true });
  db.close();
});

test('closing the server in .env or with the bind IP alone wins over what was saved before', () => {
  const db = openDatabase(':memory:');
  const store = new AdminStore(db);
  const defaults = { bindIp: '127.0.0.1', port: 3840 };
  const open = () => store.setNetworkSettings({ bindIp: '0.0.0.0', listenHost: '0.0.0.0', port: 4000 }, 'test', undefined, defaults);
  open();
  assert.deepEqual(store.dropOverriddenNetworkSettings({ bindIp: '0.0.0.0', port: '4000' }), []);
  assert.deepEqual(store.dropOverriddenNetworkSettings({ bindIp: '127.0.0.1', port: '4000' }), ['bind_ip', 'listen_host']);
  assert.equal(store.getNetworkSettings(defaults).listenHost, '127.0.0.1');
  assert.equal(store.getNetworkSettings(defaults).port, 4000);

  open();
  assert.equal(store.setNetworkSettings({ bindIp: '100.64.0.1' }, 'test', undefined, defaults).settings.listenHost, '100.64.0.1');
  // An address that was chosen on purpose stays
  store.setNetworkSettings({ listenHost: '127.0.0.1' }, 'test', undefined, defaults);
  assert.equal(store.setNetworkSettings({ bindIp: '0.0.0.0' }, 'test', undefined, defaults).settings.listenHost, '127.0.0.1');
  db.close();
});

test('never creates a guessable admin and removes an unchanged legacy admin/admin account', () => {
  const db = openDatabase(':memory:');
  const store = new AdminStore(db);
  assert.equal(store.ensureBootstrapAdmin('admin', undefined), 'setup_required');
  assert.equal(store.ensureBootstrapAdmin('admin', 'admin'), 'setup_required');
  assert.equal(store.hasAdminUser(), false);

  db.prepare("INSERT INTO admin_users VALUES ('admin', ?, 1, 'now', 'now', 'now')").run(hashPassword('admin'));
  assert.equal(store.ensureBootstrapAdmin('admin', undefined), 'setup_required');
  assert.equal(store.hasAdminUser(), false);

  store.setAdminPassword('admin', 'OperatorChosen#1');
  assert.equal(store.ensureBootstrapAdmin('admin', undefined), 'exists');
  db.close();
});

test('revoking every API key does not re-import clients.json on restart', () => {
  const db = openDatabase(':memory:');
  const store = new AdminStore(db);
  const clients = [{ clientId: 'legacy', tokenSha256: 'a'.repeat(64), accounts: ['*'], scopes: ['mail:read' as const] }];
  assert.equal(store.seedApiKeysOnce(clients), 1);
  assert.equal(store.deleteApiKey('legacy'), true);
  assert.equal(new AdminStore(db).seedApiKeysOnce(clients), 0);
  assert.equal(store.listApiKeys().length, 0);
  db.close();
});

test('env sync writes in place when the directory is read-only', { skip: process.getuid?.() === 0 }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-ro-'));
  const envFile = path.join(dir, '.env');
  fs.writeFileSync(envFile, 'PORT=3840\n');
  fs.chmodSync(dir, 0o500);
  try {
    assert.equal(syncEnvFile(envFile, { PORT: '4444' }).updated, true);
    assert.equal(fs.readFileSync(envFile, 'utf8'), 'PORT=4444\n');
  } finally {
    fs.chmodSync(dir, 0o700);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('env sync keeps a symlink and updates its target', { skip: process.platform === 'win32' }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-link-'));
  const target = path.join(dir, 'real.env');
  const link = path.join(dir, '.env');
  fs.writeFileSync(target, 'PORT=3840\n');
  fs.symlinkSync('real.env', link);
  assert.equal(syncEnvFile(link, { PORT: '4444' }).updated, true);
  assert.equal(fs.lstatSync(link).isSymbolicLink(), true);
  assert.equal(fs.readFileSync(target, 'utf8'), 'PORT=4444\n');
  // `..` after a linked folder leads out of the folder it points to
  fs.mkdirSync(path.join(dir, 'releases/v2'), { recursive: true });
  fs.symlinkSync('releases/v2', path.join(dir, 'current'));
  fs.writeFileSync(path.join(dir, 'releases/shared.env'), 'PORT=3840\n');
  fs.writeFileSync(path.join(dir, 'shared.env'), 'PORT=1\n');
  fs.rmSync(link);
  fs.symlinkSync('current/../shared.env', link);
  syncEnvFile(link, { PORT: '4444' });
  assert.equal(fs.readFileSync(path.join(dir, 'releases/shared.env'), 'utf8'), 'PORT=4444\n');
  assert.equal(fs.readFileSync(path.join(dir, 'shared.env'), 'utf8'), 'PORT=1\n');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('listen host follows the bind IP unless set explicitly', () => {
  const db = openDatabase(':memory:');
  const store = new AdminStore(db);
  const defaults = { bindIp: '127.0.0.1', port: 3840 };
  assert.equal(store.getNetworkSettings(defaults).listenHost, '127.0.0.1');
  store.setNetworkSettings({ bindIp: '100.64.0.10' }, 'test');
  assert.equal(store.getNetworkSettings(defaults).listenHost, '100.64.0.10');
  assert.equal(store.getNetworkSettings({ ...defaults, listenHost: '0.0.0.0' }).listenHost, '0.0.0.0');
  db.close();
});

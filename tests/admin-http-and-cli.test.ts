import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { RateLimiter } from '../src/auth/rate-limiter.js';
import { RbacAuthenticator } from '../src/auth/rbac.js';
import { AccountStore } from '../src/db/account-store.js';
import { AdminStore } from '../src/db/admin-store.js';
import { AuditStore } from '../src/db/audit-store.js';
import { openDatabase } from '../src/db/database.js';
import { DraftStore } from '../src/db/draft-store.js';
import { PolicyStore } from '../src/db/policy-store.js';
import { createHttpApp } from '../src/http/app.js';
import type { MailProvider } from '../src/providers/mail-provider.js';
import { AccountRegistry } from '../src/services/account-registry.js';
import { MailService } from '../src/services/mail-service.js';

test('Web admin forces password change on first login, manages live keys, and enforces rate limit on /mcp', async () => {
  const db = openDatabase(':memory:');
  const adminStore = new AdminStore(db);
  const auditStore = new AuditStore(db);
  const accountStore = new AccountStore(db);
  accountStore.add({ alias: 'work', email: 'owner@work.example', displayName: 'Owner', provider: 'gmail_oauth', credentialKey: 'work' });

  const authenticator = new RbacAuthenticator([], {
    adminStore,
    rateLimiter: new RateLimiter(60_000),
  });

  const mailService = new MailService({
    accounts: { list: () => [], provider: () => undefined },
    policyStore: new PolicyStore(db),
    auditStore,
    draftStore: new DraftStore(db),
    maxBatchSize: 10,
    maxAttachmentBytes: 1024,
    defaultDailySendLimit: 10,
  });

  const app = createHttpApp({
    authenticator,
    mailService,
    allowedCorsOrigins: [],
    readinessCheck: () => ({ ok: true, accounts: [] }),
    admin: {
      enabled: true,
      adminStore,
      auditStore,
      accounts: new AccountRegistry(accountStore, () => ({ provider: {} as MailProvider, checkReadiness: () => ({ ok: true, detail: '' }) })),
      signIns: null as never,
      accountAdmin: () => assert.fail(),
      defaultBindIp: '127.0.0.1',
      defaultPort: 3840,
      defaultListenHost: '0.0.0.0',
      sessionTtlHours: 24,
    },
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    // Web UI serves HTML
    const htmlRes = await fetch(`${baseUrl}/admin/`);
    assert.equal(htmlRes.status, 200);
    assert.ok((await htmlRes.text()).includes('Email MCP 管理控制台'));

    // Nobody can log in until the operator has set a password
    const setupRes = await fetch(`${baseUrl}/admin/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'admin' }),
    });
    assert.equal(setupRes.status, 503);
    adminStore.ensureBootstrapAdmin('admin', 'Bootstrap#1');

    // Login with the bootstrap password
    const loginRes = await fetch(`${baseUrl}/admin/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'Bootstrap#1' }),
    });
    assert.equal(loginRes.status, 200);
    const cookie = loginRes.headers.get('set-cookie')?.split(';')[0] ?? '';
    const loginBody = (await loginRes.json()) as { mustChangePassword: boolean; csrfToken: string };
    assert.equal(loginBody.mustChangePassword, true);

    // Accessing /api/keys MUST be blocked until password is changed
    const blockedRes = await fetch(`${baseUrl}/admin/api/keys`, {
      // Other programs on this host may set cookies too
      headers: { Cookie: `other=100%; ${cookie}` },
    });
    assert.equal(blockedRes.status, 403);
    assert.equal(((await blockedRes.json()) as { code: string }).code, 'PASSWORD_CHANGE_REQUIRED');

    // CSRF missing is rejected
    const csrfFail = await fetch(`${baseUrl}/admin/api/auth/change-password`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'Bootstrap#1', newPassword: 'NewStrongPassword!1' }),
    });
    assert.equal(csrfFail.status, 403);

    // Change password with valid CSRF succeeds
    const chRes = await fetch(`${baseUrl}/admin/api/auth/change-password`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json', 'X-CSRF-Token': loginBody.csrfToken },
      body: JSON.stringify({ currentPassword: 'Bootstrap#1', newPassword: 'NewStrongPassword!1' }),
    });
    assert.equal(chRes.status, 200);

    // Create a rate-limited API key via Web API
    const createRes = await fetch(`${baseUrl}/admin/api/keys`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json', 'X-CSRF-Token': loginBody.csrfToken },
      body: JSON.stringify({
        clientId: 'live-bot',
        accounts: ['work'],
        scopes: ['mail:read'],
        rateLimitPerMin: 2,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as { rawToken: string };

    // Live /mcp accepts the new key immediately (no restart!)
    const callMcp = () =>
      fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${created.rawToken}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });

    assert.equal((await callMcp()).status, 200);
    assert.equal((await callMcp()).status, 200);
    // 3rd call hits rate limit (429)
    assert.equal((await callMcp()).status, 429);

    // Disabling the key immediately revokes /mcp access (403)
    // As from a form that was opened before the account was removed
    for (const [body, status] of [
      [{ accounts: ['work', 'gone'] }, 400],
      [{ accounts: ['work'], expectedAccounts: ['work', 'gone'] }, 409],
      [{ accounts: ['work'], expectedAccounts: ['work'] }, 200],
    ] as const) {
      const res = await fetch(`${baseUrl}/admin/api/keys/live-bot`, {
        method: 'PATCH',
        headers: { Cookie: cookie, 'Content-Type': 'application/json', 'X-CSRF-Token': loginBody.csrfToken },
        body: JSON.stringify(body),
      });
      assert.equal(res.status, status);
    }

    const disableRes = await fetch(`${baseUrl}/admin/api/keys/live-bot`, {
      method: 'PATCH',
      headers: { Cookie: cookie, 'Content-Type': 'application/json', 'X-CSRF-Token': loginBody.csrfToken },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(disableRes.status, 200);
    assert.equal((await callMcp()).status, 403);

    // Delete key
    const delRes = await fetch(`${baseUrl}/admin/api/keys/live-bot`, {
      method: 'DELETE',
      headers: { Cookie: cookie, 'X-CSRF-Token': loginBody.csrfToken },
    });
    assert.equal(delRes.status, 200);
    assert.equal((await callMcp()).status, 401);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    db.close();
  }
});

test('CLI manages API keys, permissions, password reset, and bind IP/port without password', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-cli-'));
  const dbPath = path.join(tmpDir, 'test.db');
  const envPath = path.join(tmpDir, '.env');
  fs.writeFileSync(envPath, 'BIND_IP=127.0.0.1\nPORT=3840\n', 'utf8');

  const cliPath = path.resolve('dist-test/src/cli/admin.js');
  const env = { ...process.env, SQLITE_DB_PATH: dbPath, ENV_FILE_PATH: envPath };
  const run = (args: string[]) => execFileSync(process.execPath, [cliPath, ...args], { env, encoding: 'utf8' });

  const missing = spawnSync(process.execPath, [cliPath, 'key', 'add', 'cli-bot', '--preset', 'triage-bot'], { env, encoding: 'utf8' });
  assert.notEqual(missing.status, 0);
  assert.match(missing.stderr, /--accounts/);

  const addOut = JSON.parse(run(['key', 'add', 'cli-bot', '--preset', 'triage-bot', '--accounts', 'work,hotmail']));
  assert.ok(addOut.rawToken.startsWith('emcp_'));

  const updOut = JSON.parse(run(['key', 'update', 'cli-bot', '--add-scope', 'mail:trash', '--rate-limit', '45']));
  assert.ok(updOut.scopes.includes('mail:trash'));
  assert.equal(updOut.rateLimitPerMin, 45);

  const rotOut = JSON.parse(run(['key', 'rotate', 'cli-bot']));
  assert.notEqual(rotOut.rawToken, addOut.rawToken);

  assert.match(spawnSync(process.execPath, [cliPath, 'password', 'set', '--password', 'CliResetPass#2026'], { env, encoding: 'utf8' }).stderr, /command lines/);
  const passOut = JSON.parse(execFileSync(process.execPath, [cliPath, 'password', 'set'], { env, encoding: 'utf8', input: 'CliResetPass#2026\n' }));
  assert.equal(passOut.ok, true);
  assert.equal(passOut.mustChangePassword, false);

  const netOut = JSON.parse(run(['network', 'set', '--bind-ip', '100.64.0.22', '--port', '4800']));
  assert.equal(netOut.settings.bindIp, '100.64.0.22');
  assert.equal(netOut.settings.port, 4800);
  assert.ok(fs.readFileSync(envPath, 'utf8').includes('BIND_IP=100.64.0.22'));

  const delOut = JSON.parse(run(['key', 'delete', 'cli-bot']));
  assert.equal(delOut.ok, true);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

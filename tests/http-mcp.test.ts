import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { RbacAuthenticator, sha256Hex } from '../src/auth/rbac.js';
import { AuditStore } from '../src/db/audit-store.js';
import { openDatabase } from '../src/db/database.js';
import { DraftStore } from '../src/db/draft-store.js';
import { PolicyStore } from '../src/db/policy-store.js';
import { createHttpApp } from '../src/http/app.js';
import { MailService } from '../src/services/mail-service.js';

test('HTTP /mcp enforces Bearer token RBAC and never exposes direct send_message tool', async () => {
  const db = openDatabase(':memory:');
  const triageToken = 'emcp_test_triage_secret';
  const authenticator = new RbacAuthenticator([
    {
      clientId: 'triage-bot',
      tokenSha256: sha256Hex(triageToken),
      accounts: ['work'],
      scopes: ['mail:read', 'mail:analyze', 'mail:move'],
    },
  ]);

  const mailService = new MailService({
    accounts: { list: () => [], provider: () => undefined },
    policyStore: new PolicyStore(db),
    auditStore: new AuditStore(db),
    draftStore: new DraftStore(db),
    maxBatchSize: 10,
    maxAttachmentBytes: 1024,
    defaultDailySendLimit: 10,
  });

  const app = createHttpApp({
    authenticator,
    mailService,
    allowedCorsOrigins: [],
    allowedHosts: ['mail.example.test'],
    readinessCheck: () => ({ ok: true, accounts: [] }),
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    // Health endpoint works without auth
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);

    // Other names may be those of a page that resolves its own name to this computer
    const status = (host: string) =>
      new Promise<number>((resolve, reject) => {
        http.get(`${baseUrl}/health`, { headers: { Host: host } }, (res) => resolve(res.resume().statusCode!)).on('error', reject);
      });
    for (const host of ['localhost:3840', '100.64.0.1:3840', '[::1]:3840', 'mail-server:3840', 'Mail.example.test']) {
      assert.equal(await status(host), 200, host);
    }
    for (const host of ['evil.example', 'localhost.evil.example:3840', '127.0.0.1.evil.example', 'x@evil.example']) {
      assert.equal(await status(host), 403, host);
    }

    // A batch would count as one call
    const batchRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${triageToken}` },
      body: JSON.stringify([1, 2].map((id) => ({ jsonrpc: '2.0', id, method: 'tools/list' }))),
    });
    assert.equal(batchRes.status, 400);

    // Unauthenticated /mcp returns 401
    const unauthRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(unauthRes.status, 401);

    // Authenticated tools/list exposes ONLY allowed tools and never send_message / send_draft
    const listRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${triageToken}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert.equal(listRes.status, 200);
    const bodyText = await listRes.text();
    const jsonLine = bodyText.startsWith('{')
      ? bodyText
      : bodyText
          .split('\n')
          .find((l) => l.startsWith('data: '))
          ?.slice('data: '.length) ?? '';
    const parsed = JSON.parse(jsonLine) as { result: { tools: Array<{ name: string }> } };
    const names = parsed.result.tools.map((t) => t.name);

    assert.ok(names.includes('list_accounts'));
    assert.ok(names.includes('list_messages'));
    assert.ok(names.includes('move_message'));
    assert.ok(names.includes('analyze_message_security'));
    assert.ok(!names.includes('send_message'));
    assert.ok(!names.includes('send_draft'));
    assert.ok(!names.includes('create_draft'));
    assert.ok(!names.includes('delete_message'));
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    db.close();
  }
});

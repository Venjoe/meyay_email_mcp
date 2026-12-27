import { AppError } from '../src/types.js';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { AuditStore } from '../src/db/audit-store.js';
import { openDatabase } from '../src/db/database.js';
import { DraftStore } from '../src/db/draft-store.js';
import { PolicyStore } from '../src/db/policy-store.js';
import { classifyFolderAlias, type MailProvider } from '../src/providers/mail-provider.js';
import { computeDraftSha256, computeSendFingerprint } from '../src/security/draft-hash.js';
import { MailService } from '../src/services/mail-service.js';
import type { AccountConfig, ClientPrincipal, DraftSnapshot, MessageDetail, PermissionScope } from '../src/types.js';

function createFakeProvider(messages: Map<string, MessageDetail>): MailProvider & {
  sentDraftIds: string[];
  movedCalls: Array<{ messageId: string; destination: string }>;
} {
  const drafts = new Map<string, DraftSnapshot>();
  const sentDraftIds: string[] = [];
  const movedCalls: Array<{ messageId: string; destination: string }> = [];
  let seq = 1;

  return {
    accountAlias: 'work',
    email: 'owner@work.example',
    providerType: 'graph_app_cert',
    sentDraftIds,
    movedCalls,
    async healthCheck() {
      return { ok: true, detail: 'ok' };
    },
    async listFolders() {
      return [];
    },
    async listMessages() {
      return { messages: [], nextCursor: null };
    },
    async getMessage(id) {
      const m = messages.get(id);
      if (!m) throw new Error(`Missing message ${id}`);
      return m;
    },
    async getAttachment() {
      throw new Error('not implemented');
    },
    async classifyDestination(folder) {
      if (folder === 'JUNK-ID') return 'junk';
      if (folder === 'TRASH-ID') return 'trash';
      return classifyFolderAlias(folder) ?? 'other';
    },
    async moveMessage(messageId, destination) {
      const newId = `${messageId}-moved-${seq++}`;
      movedCalls.push({ messageId, destination });
      const existing = messages.get(messageId);
      const fromFolderId = existing?.parentFolderId ?? 'inbox';
      if (existing) {
        messages.set(newId, { ...existing, id: newId, parentFolderId: destination });
      }
      return {
        oldMessageId: messageId,
        newMessageId: newId,
        fromFolderId,
        toFolderId: destination,
        destination,
      };
    },
    async updateMessage() {},
    async createDraft(input, autoCcSelf) {
      const draftId = `draft-${crypto.randomUUID()}`;
      const cc = [...(input.cc ?? [])];
      let autoCcApplied = false;
      if (autoCcSelf && !cc.includes('owner@work.example')) {
        cc.push('owner@work.example');
        autoCcApplied = true;
      }
      const snap: DraftSnapshot = {
        draftId,
        account: 'work',
        from: 'owner@work.example',
        to: input.to,
        cc,
        bcc: input.bcc ?? [],
        subject: input.subject,
        body: input.body,
        bodyType: input.bodyType ?? 'text',
        attachments: [],
        autoCcApplied,
        contentSha256: computeDraftSha256({
          account: 'work',
          to: input.to,
          cc,
          bcc: input.bcc ?? [],
          subject: input.subject,
          bodyType: input.bodyType ?? 'text',
          body: input.body,
          attachments: [],
        }),
      };
      drafts.set(draftId, snap);
      return snap;
    },
    async createReplyDraft() {
      throw new Error('not implemented');
    },
    async createForwardDraft() {
      throw new Error('not implemented');
    },
    async getDraft(id) {
      const d = drafts.get(id);
      if (!d) throw new Error(`Missing draft ${id}`);
      return d;
    },
    async updateDraft(id, input) {
      const existing = drafts.get(id)!;
      const updated = {
        ...existing,
        ...input,
      };
      updated.contentSha256 = computeDraftSha256({
        account: 'work',
        to: updated.to,
        cc: updated.cc,
        bcc: updated.bcc,
        subject: updated.subject,
        bodyType: updated.bodyType,
        body: updated.body,
        attachments: updated.attachments,
      });
      drafts.set(id, updated);
      return updated;
    },
    async deleteDraft(id) {
      drafts.delete(id);
    },
    async sendDraft(id) {
      sentDraftIds.push(id);
    },
  };
}

function setup(authResults = 'spf=pass; dkim=pass; dmarc=pass', accountOverride: object = {}, dbPath = ':memory:') {
  const db = openDatabase(dbPath);
  const policyStore = new PolicyStore(db);
  const auditStore = new AuditStore(db);
  const draftStore = new DraftStore(db);

  const messages = new Map<string, MessageDetail>([
    [
      'm-safe',
      {
        id: 'm-safe',
        subject: 'Invoice',
        from: { address: 'accounts@trusted.com' },
        to: [{ address: 'owner@work.example' }],
        cc: [],
        bcc: [],
        replyTo: [],
        receivedAt: '2026-12-21T00:00:00Z',
        isRead: false,
        isDraft: false,
        hasAttachments: false,
        flagStatus: 'notFlagged',
        categories: [],
        parentFolderId: 'inbox',
        bodyPreview: '',
        bodyFormat: 'text',
        body: 'Invoice body',
        bodyTruncated: false,
        attachments: [],
        internetMessageHeaders: [{ name: 'Authentication-Results', value: authResults }],
        untrustedContentNotice: 'notice',
      },
    ],
    [
      'm-spoof',
      {
        id: 'm-spoof',
        subject: 'Urgent wire',
        from: { address: 'accounts@trusted.com' },
        to: [{ address: 'owner@work.example' }],
        cc: [],
        bcc: [],
        replyTo: [],
        receivedAt: '2026-12-21T00:00:00Z',
        isRead: false,
        isDraft: false,
        hasAttachments: false,
        flagStatus: 'notFlagged',
        categories: [],
        parentFolderId: 'inbox',
        bodyPreview: '',
        bodyFormat: 'text',
        body: 'Wire body',
        bodyTruncated: false,
        attachments: [],
        internetMessageHeaders: [{ name: 'Authentication-Results', value: 'spf=fail; dkim=fail; dmarc=fail' }],
        untrustedContentNotice: 'notice',
      },
    ],
  ]);

  const provider = createFakeProvider(messages);
  const accounts: AccountConfig[] = [
    {
      alias: 'work',
      email: 'owner@work.example',
      displayName: 'Owner',
      provider: 'graph_app_cert',
      tenantId: 't',
      clientId: 'c',
      certThumbprint: 'th',
      privateKeyPath: '/dev/null',
      autoCcSelf: true,
      dailySendLimit: 5,
      enabled: true,
      ...accountOverride,
    } as AccountConfig,
  ];

  const service = new MailService({
    accounts: { list: () => accounts, provider: (alias) => (alias === 'work' ? provider : undefined) },
    policyStore,
    auditStore,
    draftStore,
    lockPath: dbPath === ':memory:' ? undefined : dbPath,
    maxBatchSize: 10,
    maxAttachmentBytes: 1024,
    defaultDailySendLimit: 5,
  });

  return { db, policyStore, auditStore, provider, service };
}

test('protects verified allowlisted sender on move to junk, allows moving spoofed sender, and supports undo', async () => {
  const { db, policyStore, provider, service } = setup();
  policyStore.addRule({
    listType: 'allowlist',
    accountScope: 'global',
    matchField: 'domain',
    pattern: 'trusted.com',
    createdBy: 'admin',
  });

  const bot: ClientPrincipal = {
    clientId: 'triage-bot',
    accounts: ['work'],
    scopes: new Set(['mail:read', 'mail:move', 'audit:undo']),
  };

  // Verified allowlisted message MUST be blocked from moving to junk
  await assert.rejects(
    () => service.moveMessage(bot, 'work', 'm-safe', 'junk'),
    (err: unknown) => (err as { code?: string }).code === 'ALLOWLIST_PROTECTED'
  );

  // Spoofed allowlisted message (SPF/DKIM/DMARC fail) MUST be allowed to move to junk
  const movedSpoof = await service.moveMessage(bot, 'work', 'm-spoof', 'junk');
  assert.equal(movedSpoof.destination, 'junk');

  // Undo restores it back to inbox
  const undone = await service.undoMove(bot, movedSpoof.auditId);
  assert.equal(undone.toFolderId, 'inbox');
  assert.equal(provider.movedCalls.length, 2);

  db.close();
});

test('enforces draft-then-send separation, auto-CC self, and SHA-256 verification', async () => {
  const { db, provider, service } = setup();

  const writer: ClientPrincipal = {
    clientId: 'assistant-agent',
    accounts: ['work'],
    scopes: new Set(['mail:read', 'draft:write']),
  };
  const sender: ClientPrincipal = {
    clientId: 'approved-sender',
    accounts: ['work'],
    scopes: new Set(['mail:read', 'draft:send']),
  };

  const draft = await service.createDraft(writer, 'work', {
    to: ['client@example.org'],
    subject: 'Status Update',
    body: 'Everything is ready.',
  });
  assert.equal(draft.autoCcApplied, true);
  assert.ok(draft.cc.includes('owner@work.example'));

  // Writer lacks draft:send
  await assert.rejects(
    () => service.sendDraft(writer, 'work', draft.draftId, draft.contentSha256),
    (err: unknown) => (err as { code?: string }).code === 'FORBIDDEN_SCOPE'
  );

  // Tampered hash rejected
  await assert.rejects(
    () => service.sendDraft(sender, 'work', draft.draftId, '0'.repeat(64)),
    (err: unknown) => (err as { code?: string }).code === 'DRAFT_HASH_MISMATCH'
  );

  // Exact hash succeeds
  const sent = await service.sendDraft(sender, 'work', draft.draftId, draft.contentSha256);
  assert.equal(sent.ok, true);
  assert.deepEqual(provider.sentDraftIds, [draft.draftId]);

  db.close();
});

function principal(scopes: PermissionScope[], accounts = ['work']): ClientPrincipal {
  return { clientId: 'tester', accounts, scopes: new Set(scopes) };
}

function rejectsWith(code: string) {
  return (err: unknown) => (err as { code?: string }).code === code;
}

function allowTrusted(policyStore: PolicyStore) {
  policyStore.addRule({
    listType: 'allowlist',
    accountScope: 'global',
    matchField: 'domain',
    pattern: 'trusted.com',
    createdBy: 'admin',
  });
}

test('allowlist protection also covers raw folder IDs and undo', async () => {
  const { db, policyStore, auditStore, provider, service } = setup();
  allowTrusted(policyStore);
  const bot = principal(['mail:move', 'audit:undo']);

  await assert.rejects(() => service.moveMessage(bot, 'work', 'm-safe', 'JUNK-ID'), rejectsWith('ALLOWLIST_PROTECTED'));
  const batch = await service.batchMoveMessages(bot, 'work', ['m-safe'], 'JUNK-ID');
  assert.deepEqual(batch.failed.map((f) => f.code), ['ALLOWLIST_PROTECTED']);

  const rescued = auditStore.record({
    clientId: 'x', account: 'work', action: 'move_message', status: 'ok',
    oldMessageId: 'old', newMessageId: 'm-safe', fromFolder: 'JUNK-ID', toFolder: 'inbox',
  });
  await assert.rejects(() => service.undoMove(bot, rescued.id), rejectsWith('ALLOWLIST_PROTECTED'));
  assert.equal(provider.movedCalls.length, 0);

  const admin = principal(['mail:move', 'audit:undo', 'mail:move:override_whitelist']);
  await service.undoMove(admin, rescued.id, { overrideWhitelist: true });
  assert.equal(provider.movedCalls.length, 1);
  db.close();
});

test('moving to trash by alias or ID requires mail:trash', async () => {
  const { db, provider, service } = setup();
  for (const dest of ['trash', 'Deleted Items', 'TRASH-ID']) {
    await assert.rejects(
      () => service.moveMessage(principal(['mail:move']), 'work', 'm-safe', dest),
      rejectsWith('FORBIDDEN_SCOPE')
    );
  }
  assert.equal(provider.movedCalls.length, 0);
  await service.moveMessage(principal(['mail:move', 'mail:trash']), 'work', 'm-safe', 'TRASH-ID');
  assert.equal(provider.movedCalls.length, 1);
  db.close();
});

test('allowlist does not protect senders whose From domain was not authenticated', async () => {
  for (const auth of ['', 'spf=softfail dkim=none dmarc=none', 'spf=pass dkim=pass dmarc=none']) {
    const { db, policyStore, service } = setup(auth);
    allowTrusted(policyStore);
    const moved = await service.moveMessage(principal(['mail:move']), 'work', 'm-safe', 'junk');
    assert.equal(moved.destination, 'junk');
    db.close();
  }
});

test('concurrent sends cannot exceed the daily limit', async () => {
  const { db, provider, service } = setup();
  const user = principal(['draft:write', 'draft:send']);
  const drafts = await Promise.all(
    Array.from({ length: 7 }, (_, i) =>
      service.createDraft(user, 'work', { to: ['a@example.org'], subject: `S${i}`, body: 'x' })
    )
  );
  const results = await Promise.allSettled(
    drafts.map((d) => service.sendDraft(user, 'work', d.draftId, d.contentSha256))
  );
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 5);
  assert.equal(provider.sentDraftIds.length, 5);
  db.close();
});

test('an update cannot slip between hash verification and send', async () => {
  const { db, provider, service } = setup();
  const user = principal(['draft:write', 'draft:send']);
  const draft = await service.createDraft(user, 'work', { to: ['a@example.org'], subject: 'S', body: 'approved' });

  const events: string[] = [];
  const { sendDraft, updateDraft } = provider;
  provider.sendDraft = async (id) => {
    await new Promise((r) => setTimeout(r, 20));
    events.push('sent');
    return sendDraft(id);
  };
  provider.updateDraft = async (...args) => {
    events.push('updated');
    return updateDraft(...args);
  };
  await Promise.all([
    service.sendDraft(user, 'work', draft.draftId, draft.contentSha256),
    service.updateDraft(user, 'work', draft.draftId, { body: 'tampered' }),
  ]);
  assert.deepEqual(events, ['sent', 'updated']);
  db.close();
});

test('uncertain and partly refused sends are reported and audited', async () => {
  const { db, provider, service } = setup();
  const user = principal(['draft:write', 'draft:send']);
  const draft = await service.createDraft(user, 'work', { to: ['a@example.org'], subject: 'S', body: 'x' });
  const send = () => service.sendDraft(user, 'work', draft.draftId, draft.contentSha256);
  const statuses = () =>
    db.prepare("SELECT status FROM audit_logs WHERE action = 'send_draft' ORDER BY id").all().map((r) => r.status);

  provider.sendDraft = async () => {
    throw new AppError('SMTP_ERROR', 'refused', 502);
  };
  await assert.rejects(send, rejectsWith('SMTP_ERROR'));
  assert.deepEqual(statuses(), []);
  provider.sendDraft = async () => {
    throw new AppError('SEND_RESULT_UNKNOWN', 'lost', 502);
  };
  await assert.rejects(send, rejectsWith('SEND_RESULT_UNKNOWN'));
  assert.deepEqual(statuses(), ['error']);

  // The same content is not sent again: not on a retry, after an edit that changes nothing, or
  // under the new ID that the draft gets when it is moved. That costs none of the daily limit.
  let sends = 0;
  provider.sendDraft = async () => {
    sends += 1;
    return { rejectedRecipients: ['a@example.org'] };
  };
  await assert.rejects(send, rejectsWith('SEND_BLOCKED'));
  await service.updateDraft(user, 'work', draft.draftId, { subject: 'S' });
  await assert.rejects(send, rejectsWith('SEND_BLOCKED'));
  const moved = await provider.createDraft({ to: draft.to, cc: draft.cc, subject: 'S', body: 'x' }, false);
  await assert.rejects(() => service.sendDraft(user, 'work', moved.draftId, moved.contentSha256), rejectsWith('SEND_BLOCKED'));
  for (let i = 0; i < 5; i += 1) await assert.rejects(send, rejectsWith('SEND_BLOCKED'));
  assert.equal(sends, 0);
  assert.deepEqual(statuses(), ['error', ...Array(8).fill('blocked')]);

  // Providers with revisions give the same content a new approval hash
  const { getDraft } = provider;
  provider.getDraft = async (id) => ({ ...(await getDraft(id)), contentSha256: 'f'.repeat(64) });
  await assert.rejects(() => service.sendDraft(user, 'work', draft.draftId, 'f'.repeat(64)), rejectsWith('SEND_BLOCKED'));
  provider.getDraft = getDraft;

  // An edit made anywhere, such as in Outlook, makes it a new decision
  const edited = await provider.updateDraft(draft.draftId, { body: 'y' }, false);
  const sendEdited = () => service.sendDraft(user, 'work', draft.draftId, edited.contentSha256);
  assert.deepEqual((await sendEdited()).rejectedRecipients, ['a@example.org']);
  assert.equal(statuses().at(-1), 'ok');

  // The uncertain one counts towards the daily limit of 5, as it may have been delivered
  await assert.rejects(sendEdited, rejectsWith('ALREADY_SENT'));
  const sendNew = async () => {
    const next = await service.createDraft(user, 'work', { to: ['a@example.org'], subject: 'S', body: 'y' });
    return service.sendDraft(user, 'work', next.draftId, next.contentSha256);
  };
  for (let i = 0; i < 3; i += 1) await sendNew();
  await assert.rejects(sendNew, rejectsWith('DAILY_SEND_LIMIT_REACHED'));
  db.close();
});

test('restricted principals only see and manage policy for their own accounts', () => {
  const { db, policyStore, auditStore, service } = setup();
  allowTrusted(policyStore);
  for (const accountScope of ['work', 'hotmail']) {
    policyStore.addRule({ listType: 'blocklist', accountScope, matchField: 'domain', pattern: 'spam.test', createdBy: 'a' });
    auditStore.record({ clientId: 'x', account: accountScope, action: 'move_message', status: 'ok' });
  }
  const limited = principal(['policy:read', 'policy:write', 'audit:read']);
  const admin = principal(['policy:read', 'policy:write', 'audit:read'], ['*']);

  assert.deepEqual(service.listPolicyRules(limited).map((r) => r.accountScope).sort(), ['global', 'work']);
  assert.equal(service.listPolicyRules(admin).length, 3);
  assert.deepEqual(service.listAuditLogs(limited).map((r) => r.account), ['work']);
  assert.equal(service.listAuditLogs(admin).length, 2);

  const rule = { listType: 'blocklist', matchField: 'domain', pattern: 'x.test' } as const;
  for (const accountScope of ['global', ' GLOBAL ']) {
    assert.throws(() => service.addPolicyRule(limited, { ...rule, accountScope }), rejectsWith('FORBIDDEN_ACCOUNT'));
  }
  const globalRule = service.addPolicyRule(admin, { ...rule, accountScope: 'global' });
  assert.throws(() => service.removePolicyRule(limited, globalRule.id), rejectsWith('FORBIDDEN_ACCOUNT'));
  assert.equal(service.removePolicyRule(admin, globalRule.id).ok, true);
  db.close();
});

test('IMAP allowlist protection needs the configured receiving server', async () => {
  const user = principal(['mail:analyze', 'mail:move', 'mail:trash']);
  const run = async (override: object) => {
    const { db, policyStore, service } = setup('mx.mail.test; dmarc=pass', { provider: 'imap_password', imapHost: 'i.test', ...override } as never);
    allowTrusted(policyStore);
    const { category } = await service.analyzeMessage(user, 'work', 'm-safe');
    const blocked = await service.moveMessage(user, 'work', 'm-safe', 'junk').then(() => false, rejectsWith('ALLOWLIST_PROTECTED'));
    db.close();
    return [category, blocked];
  };
  assert.deepEqual(await run({}), ['normal', false]);
  assert.deepEqual(await run({ trustedAuthservId: 'mail.test' }), ['trusted', true]);
});

test('an unconfirmed send that used up the daily limit is still reported as such', async () => {
  const { db, provider, service } = setup(undefined, { dailySendLimit: 1 });
  const user = principal(['draft:write', 'draft:send']);
  const draft = await service.createDraft(user, 'work', { to: ['a@example.org'], subject: 'S', body: 'x' });
  provider.sendDraft = async () => {
    throw new AppError('SEND_RESULT_UNKNOWN', 'lost', 502);
  };
  const send = (d = draft) => service.sendDraft(user, 'work', d.draftId, d.contentSha256);
  await assert.rejects(send, rejectsWith('SEND_RESULT_UNKNOWN'));
  await assert.rejects(send, rejectsWith('SEND_BLOCKED'));
  const other = await service.createDraft(user, 'work', { to: ['a@example.org'], subject: 'S', body: 'other' });
  await assert.rejects(() => send(other), rejectsWith('DAILY_SEND_LIMIT_REACHED'));
  db.close();
});

test('an edit that slips in while an unconfirmed send is under way is blocked too', async () => {
  const { db, provider, service } = setup();
  const user = principal(['draft:write', 'draft:send']);
  const { getDraft } = provider;
  for (const offline of [false, true]) {
    const draft = await service.createDraft(user, 'work', { to: ['a@example.org'], subject: `S ${offline}`, body: 'reviewed' });
    let sends = 0;
    provider.sendDraft = async (id) => {
      sends += 1;
      if (sends > 1) return;
      await provider.updateDraft(id, { body: 'slipped in' }, false);
      if (offline) {
        provider.getDraft = async () => {
          throw new Error('offline');
        };
      }
      throw new AppError('SEND_RESULT_UNKNOWN', 'lost', 502);
    };
    const send = async () => service.sendDraft(user, 'work', draft.draftId, (await getDraft(draft.draftId)).contentSha256);
    await assert.rejects(send, rejectsWith('SEND_RESULT_UNKNOWN'));
    provider.getDraft = getDraft;
    // Unless the draft could not be read again, which leaves only the approved content blocked
    if (!offline) await assert.rejects(send, rejectsWith('SEND_BLOCKED'));
    await provider.updateDraft(draft.draftId, { body: 'reviewed' }, false);
    await assert.rejects(send, rejectsWith('SEND_BLOCKED'));
    assert.equal(sends, 1);
    await provider.updateDraft(draft.draftId, { body: 'a new decision' }, false);
    await send();
    assert.equal(sends, 2);
  }
  db.close();
});

test('an address that differs only in case can be another mailbox', async () => {
  const { db, provider } = setup();
  const make = (to: string) => provider.createDraft({ to: [to], subject: 'S', body: 'x' }, false);
  const [upper, lower, domain] = [await make('Alice@example.org'), await make('alice@example.org'), await make('alice@Example.org')];
  assert.notEqual(upper.contentSha256, lower.contentSha256);
  assert.equal(domain.contentSha256, lower.contentSha256);
  assert.notEqual(computeSendFingerprint(upper), computeSendFingerprint(lower));
  assert.equal(computeSendFingerprint(domain), computeSendFingerprint(lower));
  // Approval hashes ignore the case of the account's own address, so this must stay the same mail
  assert.equal(computeSendFingerprint({ ...lower, from: lower.from.toUpperCase() }), computeSendFingerprint(lower));
  db.close();
});

test('servers that share a database send a draft once and keep one daily limit', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-shared-'));
  const file = path.join(dir, 'email-mcp.db');
  // Two processes in effect: they share nothing but the files
  const first = setup(undefined, { dailySendLimit: 1 }, file);
  const second = setup(undefined, { dailySendLimit: 1 }, file);
  t.after(() => {
    first.db.close();
    second.db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const user = principal(['draft:write', 'draft:send']);
  const input = { to: ['a@example.org'], subject: 'S', body: 'x' };
  let sends = 0;
  let running = 0;
  const attempts = await Promise.allSettled(
    [first, second].map(async ({ provider, service }) => {
      provider.sendDraft = async () => {
        running += 1;
        assert.equal(running, 1);
        await new Promise((resolve) => setTimeout(resolve, 100));
        running -= 1;
        sends += 1;
      };
      const draft = await service.createDraft(user, 'work', input);
      return service.sendDraft(user, 'work', draft.draftId, draft.contentSha256);
    })
  );
  assert.equal(sends, 1);
  assert.deepEqual(attempts.map((a) => (a.status === 'rejected' ? a.reason.code : 'sent')).sort(), ['DAILY_SEND_LIMIT_REACHED', 'sent']);
});

test('a send that was cut off with its process stays blocked, one that failed for certain does not', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-shared-'));
  const file = path.join(dir, 'email-mcp.db');
  const dying = setup(undefined, {}, file);
  const user = principal(['draft:write', 'draft:send']);
  const send = async ({ service }: typeof dying) => {
    const draft = await service.createDraft(user, 'work', { to: ['a@example.org'], subject: 'S', body: 'x' });
    return service.sendDraft(user, 'work', draft.draftId, draft.contentSha256);
  };
  dying.provider.sendDraft = async () => {
    throw new AppError('SMTP_ERROR', 'refused', 502);
  };
  await assert.rejects(send(dying), rejectsWith('SMTP_ERROR'));
  // What a killed process leaves behind is a copy of its files in the middle of the sending
  const copy = path.join(dir, 'copy.db');
  dying.provider.sendDraft = async () => {
    dying.db.exec(`VACUUM INTO '${copy.replaceAll("'", "''")}'`);
  };
  await send(dying);
  const restarted = setup(undefined, {}, copy);
  t.after(() => {
    dying.db.close();
    restarted.db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  await assert.rejects(send(restarted), rejectsWith('SEND_BLOCKED'));
  // It also counts towards the daily limit
  assert.equal(restarted.auditStore.countSentSince('work', '2000-01-01'), 1);
  // A confirmed one can be repeated on purpose, with a new draft
  dying.provider.sendDraft = async () => {};
  await send(dying);
  restarted.db.exec("UPDATE unconfirmed_sends SET created_at = '2020-01-01T00:00:00.000Z'");
  await send(restarted);
});

test('a sent or replaced draft is not sent by another server', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-shared-'));
  const file = path.join(dir, 'email-mcp.db');
  const first = setup(undefined, {}, file);
  const user = principal(['draft:write', 'draft:send']);
  const draft = await first.service.createDraft(user, 'work', { to: ['a@example.org'], subject: 'S', body: 'x' });
  await first.service.sendDraft(user, 'work', draft.draftId, draft.contentSha256);
  const second = setup(undefined, {}, file);
  t.after(() => {
    first.db.close();
    second.db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  // As when the mail server did not let the draft be moved out of the drafts folder
  second.provider.getDraft = async () => draft;
  await assert.rejects(() => second.service.sendDraft(user, 'work', draft.draftId, draft.contentSha256), rejectsWith('ALREADY_SENT'));
  const old = { ...draft, draftId: 'old' };
  first.provider.updateDraft = async () => ({ ...draft, draftId: 'new' });
  await first.service.updateDraft(user, 'work', 'old', { body: 'y' });
  second.provider.getDraft = async () => old;
  await assert.rejects(() => second.service.sendDraft(user, 'work', 'old', old.contentSha256), rejectsWith('DRAFT_REPLACED'));
});

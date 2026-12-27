import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { type TestContext } from 'node:test';
import { EncryptedCredentialStore } from '../src/auth/crypto-store.js';
import { GoogleOAuthTokenProvider } from '../src/auth/stored-tokens.js';
import { GmailProvider } from '../src/providers/gmail-provider.js';
import { computeSendFingerprint } from '../src/security/draft-hash.js';
import { buildMime, decodeHeaderWords, parseAddressList, readBody, type MailPart } from '../src/providers/mime.js';
import type { GmailOAuthAccountConfig } from '../src/types.js';

const SELF = 'me@gmail.test';
const account: GmailOAuthAccountConfig = {
  alias: 'gmail',
  email: SELF,
  displayName: 'Me',
  provider: 'gmail_oauth',
  credentialKey: 'gmail',
  autoCcSelf: true,
  dailySendLimit: 5,
  enabled: true,
};
const hasCode = (code: string) => (err: unknown) => (err as { code?: string }).code === code;
const b64 = (value: string | Buffer) => Buffer.from(value).toString('base64url');

interface Stored {
  id: string;
  threadId: string;
  labelIds: string[];
  internalDate: string;
  snippet: string;
  payload: MailPart;
}

/** Parses MIME the way Gmail presents it: decoded headers, part IDs, short-lived attachment IDs. */
function parseMime(raw: string, partId = ''): MailPart {
  const split = raw.indexOf('\r\n\r\n');
  const headers = raw
    .slice(0, split)
    .replace(/\r\n[ \t]+/g, ' ')
    .split('\r\n')
    .map((line) => ({ name: line.slice(0, line.indexOf(':')), value: decodeHeaderWords(line.slice(line.indexOf(':') + 2)) }));
  const header = (name: string) => headers.find((h) => h.name === name)?.value ?? '';
  const type = header('Content-Type');
  const content = raw.slice(split + 4);
  const boundary = type.match(/boundary="([^"]+)"/)?.[1];
  const filename = decodeURIComponent(header('Content-Disposition').match(/filename\*=UTF-8''(\S+)/)?.[1] ?? '');
  const part: MailPart = { partId, mimeType: type.split(';')[0]!, filename, headers };
  if (boundary) {
    part.parts = content
      .split(`--${boundary}`)
      .slice(1, -1)
      .map((p, i) => parseMime(p.replace(/^\r\n/, '').replace(/\r\n$/, ''), partId ? `${partId}.${i}` : String(i)));
  } else {
    const bytes = Buffer.from(content, 'base64');
    part.body = { size: bytes.length, data: b64(bytes) };
  }
  return part;
}

function fakeGmail(t: TestContext) {
  const messages = new Map<string, Stored>();
  const drafts = new Map<string, string>();
  const labels = [
    { id: 'INBOX', name: 'INBOX', type: 'system' },
    { id: 'Label_1', name: 'Work', type: 'user' },
    { id: 'Label_2', name: 'Work/Bills', type: 'user' },
  ];
  const files = new Map<string, string>();
  const calls: Array<{ method: string; path: string; url: URL; body: string }> = [];
  let next = 1;
  let onSend = (): Response => Response.json({});
  const add = (payload: MailPart, labelIds: string[], extra: Partial<Stored> = {}) => {
    const id = `m${next++}`;
    messages.set(id, { id, threadId: `t${id}`, labelIds, internalDate: '1766500000500', snippet: 'a &amp; b', payload, ...extra });
    return id;
  };
  /** Moves file contents out of the message, under IDs that differ on every read. */
  const present = (message: Stored) => {
    const copy = structuredClone(message);
    const visit = (part: MailPart) => {
      part.parts?.forEach(visit);
      if (part.filename && part.body?.data) {
        const id = `a${next++}`;
        files.set(id, part.body.data);
        part.body = { size: part.body.size, attachmentId: id };
      }
    };
    visit(copy.payload);
    return copy;
  };

  t.mock.method(console, 'error', () => {});
  t.mock.method(globalThis, 'fetch', async (input: string, init: RequestInit = {}) => {
    const url = new URL(input);
    const method = init.method ?? 'GET';
    const route = url.pathname.replace(/^\/upload/, '').replace('/gmail/v1/users/me', '');
    const body = String(init.body ?? '');
    calls.push({ method, path: route, url, body });
    const [, kind, id = '', action, file] = route.split('/');
    const notFound = () => Response.json({ error: { code: 404, status: 'NOT_FOUND' } }, { status: 404 });

    if (kind === 'profile') return Response.json({ emailAddress: SELF });
    if (kind === 'labels') {
      if (method === 'POST') {
        const label = { id: `Label_${next++}`, name: JSON.parse(body).name as string, type: 'user' };
        labels.push(label);
        return Response.json(label);
      }
      if (!id) return Response.json({ labels });
      return Response.json({ messagesTotal: 7, messagesUnread: 2, ...(labels.find((l) => l.id === id) ?? { id, name: id, type: 'system' }) });
    }
    if (kind === 'messages' && !id) {
      const label = url.searchParams.get('labelIds');
      const withFiles = url.searchParams.get('q')?.includes('has:attachment');
      const found = [...messages.values()].filter(
        (m) => (!label || m.labelIds.includes(label)) && (!withFiles || JSON.stringify(m.payload).includes('"filename":"f'))
      );
      return Response.json({ messages: found.map((m) => ({ id: m.id })), nextPageToken: url.searchParams.has('pageToken') ? undefined : 'p2' });
    }
    if (kind === 'messages') {
      const message = messages.get(id);
      if (!message) return notFound();
      if (action === 'attachments') return Response.json({ data: files.get(file!) });
      if (action === 'modify') {
        const { addLabelIds, removeLabelIds } = JSON.parse(body) as Record<string, string[]>;
        message.labelIds = [...message.labelIds.filter((l) => !removeLabelIds!.includes(l)), ...addLabelIds!];
      }
      if (action === 'trash') message.labelIds.push('TRASH');
      return Response.json(present(message));
    }
    if (kind === 'drafts' && id === 'send') return onSend();
    if (kind === 'drafts' && method === 'GET' && !id) {
      return Response.json({ drafts: [...drafts].map(([d, m]) => ({ id: d, message: { id: m } })) });
    }
    if (kind === 'drafts' && method === 'GET') {
      return drafts.has(id) ? Response.json({ id, message: present(messages.get(drafts.get(id)!)!) }) : notFound();
    }
    if (kind === 'drafts') {
      assert.equal(url.pathname.startsWith('/upload/'), true);
      const boundary = String((init.headers as Record<string, string>)['Content-Type']).split('boundary=')[1]!;
      const [, meta, mime] = body.split(`--${boundary}`);
      const { message } = JSON.parse(meta!.split('\r\n\r\n')[1]!) as { message: { threadId?: string } };
      const raw = mime!.slice(mime!.indexOf('\r\n\r\n') + 4).replace(/\r\n$/, '');
      const messageId = add(parseMime(raw), ['DRAFT'], message);
      const draftId = id || `r${next++}`;
      drafts.set(draftId, messageId);
      return Response.json({ id: draftId, message: { id: messageId } });
    }
    return notFound();
  });

  const provider = new GmailProvider(
    account,
    { getAccessToken: async () => 'token', checkReadiness: () => ({ ok: true, detail: 'ok' }) },
    { gmailBaseUrl: 'https://gmail.test', defaultMaxChars: 1000, retryBaseDelayMs: 1 }
  );
  return { provider, messages, drafts, labels, calls, add, onSend: (fn: typeof onSend) => (onSend = fn) };
}

const h = (headers: Record<string, string>) => Object.entries(headers).map(([name, value]) => ({ name, value }));
const textPart = (body: string, headers: Record<string, string> = {}): MailPart => ({
  partId: '',
  mimeType: 'text/plain',
  headers: h(headers),
  body: { size: body.length, data: b64(body) },
});

/** An HTML newsletter with an inline image, a PDF, and an attached email. */
const richMail = (): MailPart => ({
  partId: '',
  mimeType: 'multipart/mixed',
  headers: h({
    From: '"boss@trusted.test" <alice@evil.test>',
    To: `${SELF}, "Bob, B" <bob@x.test>`,
    Cc: 'carol@x.test',
    Subject: 'Größe',
    Date: 'Wed, 23 Dec 2026 10:00:00 +0000',
    'Message-ID': '<orig@x.test>',
    References: '<first@x.test>',
  }),
  parts: [
    {
      partId: '0',
      mimeType: 'multipart/related',
      parts: [
        {
          partId: '0.0',
          mimeType: 'multipart/alternative',
          parts: [
            { partId: '0.0.0', mimeType: 'text/plain', body: { data: b64('plain body') } },
            { partId: '0.0.2', mimeType: 'text/x-amp-html', body: { size: 3, data: b64('AMP') } },
            { partId: '0.0.1', mimeType: 'text/html', body: { data: b64('<html><body><b>html</b><img src="cid:img1"></body></html>') } },
          ],
        },
        {
          partId: '0.1',
          mimeType: 'image/png',
          filename: 'fimage.png',
          headers: h({ 'Content-ID': '<img1>', 'Content-Disposition': 'inline' }),
          body: { size: 3, data: b64('PNG') },
        },
      ],
    },
    { partId: '1', mimeType: 'application/pdf', filename: 'fÄ.pdf', body: { size: 3, data: b64('PDF') } },
    {
      partId: '2',
      mimeType: 'message/rfc822',
      filename: 'fmail.eml',
      body: { size: 4, data: b64('MAIL') },
      parts: [{ partId: '2.0', mimeType: 'text/plain', body: { data: b64('nested text') } }],
    },
  ],
});

test('address parsing never mistakes a display name for the address', () => {
  assert.deepEqual(parseAddressList('"boss@trusted.test" <a@evil.test>, b@x.test (note, c@x.test), "Q \\"q\\", R" <d@x.test>'), [
    { address: 'a@evil.test', name: 'boss@trusted.test' },
    { address: 'b@x.test' },
    { address: 'd@x.test', name: 'Q "q", R' },
  ]);
  assert.deepEqual(parseAddressList('undisclosed-recipients:;'), []);
  assert.deepEqual(parseAddressList('Team: a@x.test, b@x.test;'), [{ address: 'a@x.test' }, { address: 'b@x.test' }]);
  assert.deepEqual(parseAddressList('=?UTF-8?B?w4RyenRl?= <x@x.test>'), [{ address: 'x@x.test', name: 'Ärzte' }]);
});

test('text in legacy charsets is decoded', () => {
  const part = (type: string, bytes: Buffer): MailPart => ({
    mimeType: 'text/plain',
    headers: h({ 'Content-Type': type }),
    body: { data: b64(bytes) },
  });
  assert.equal(readBody(part('text/plain; charset="gb2312"', Buffer.from([0xc4, 0xe3, 0xba, 0xc3]))).text, '你好');
  assert.equal(readBody(part('text/plain; charset=gb2312', Buffer.from('你好'))).text, '你好');
  assert.equal(readBody(part('text/plain; charset=iso-2022-jp', Buffer.from('\x1b$B$3\x1b(B', 'latin1'))).text, 'こ');
});

test('header values cannot inject headers or recipients', () => {
  const base = { from: SELF, to: ['a@x.test'], cc: [], bcc: [], bodyType: 'text' as const, body: 'x' };
  const mime = buildMime({
    ...base,
    subject: 'Hi\r\nBcc: evil@x.test',
    files: [{ name: 'a"\r\nX: 1.txt', contentType: 'text/plain\r\nX: 1', content: Buffer.from('x') }],
    inReplyTo: '<a@x>\r\nBcc: evil@x.test',
  });
  assert.doesNotMatch(mime, /^(Bcc|X):/m);
  for (const to of ['a@x.test\r\nBcc: b@x.test', 'a@x.test, b@x.test', 'A <a@x.test>', 'ä@x.test']) {
    assert.throws(() => buildMime({ ...base, to: [to], subject: 's', files: [] }), hasCode('INVALID_RECIPIENT'));
  }
  assert.ok(buildMime({ ...base, subject: '长'.repeat(200), body: '长'.repeat(5000), files: [] }).split('\r\n').every((l) => l.length <= 998));
});

test('getMessage separates body, inline images and attached emails', async (t) => {
  const { provider, add } = fakeGmail(t);
  const id = add(richMail(), ['INBOX', 'UNREAD', 'STARRED', 'Label_1']);
  const text = await provider.getMessage(id, { includeHeaders: true });
  assert.equal(text.body, 'plain body');
  assert.deepEqual(text.from, { address: 'alice@evil.test', name: 'boss@trusted.test' });
  assert.deepEqual(text.to.map((a) => a.address), [SELF, 'bob@x.test']);
  assert.deepEqual([text.isRead, text.flagStatus, text.categories, text.parentFolderId], [false, 'flagged', ['Work'], 'INBOX']);
  assert.deepEqual(text.attachments.map((a) => [a.id, a.name, a.isInline]), [
    ['0.1', 'fimage.png', true],
    ['1', 'fÄ.pdf', false],
    ['2', 'fmail.eml', false],
  ]);
  assert.ok(text.internetMessageHeaders!.length > 5);
  assert.match((await provider.getMessage(id, { bodyFormat: 'html' })).body, /<b>html<\/b>/);

  const file = await provider.getAttachment(id, '1', 10);
  assert.equal(Buffer.from(file.contentBytesBase64, 'base64').toString(), 'PDF');
  await assert.rejects(() => provider.getAttachment(id, '1', 2), hasCode('ATTACHMENT_TOO_LARGE'));
  await assert.rejects(() => provider.getAttachment(id, '9', 10), hasCode('ATTACHMENT_NOT_FOUND'));
});

test('listMessages builds a safe search, cuts times exactly and binds cursors', async (t) => {
  const { provider, add, calls } = fakeGmail(t);
  const plain = add(textPart('x', { To: SELF }), ['INBOX']);
  const withFile = add(richMail(), ['INBOX']);
  add(textPart('late', { To: SELF }), ['INBOX'], { internalDate: '1766500000900' });
  const page = await provider.listMessages({
    folder: 'inbox',
    from: 'a") in:anywhere (b',
    unreadOnly: true,
    before: '2025-12-23T14:26:40.500Z',
  });
  const search = calls.find((c) => c.path === '/messages')!.url.searchParams;
  assert.equal(search.get('labelIds'), 'INBOX');
  assert.equal(search.get('q'), 'from:"a   in:anywhere  b" is:unread before:1766500002');
  assert.deepEqual(page.messages.map((m) => [m.id, m.hasAttachments]), [[plain, false], [withFile, true]]);
  assert.equal(page.messages[0]!.bodyPreview, 'a & b');

  const second = await provider.listMessages({ cursor: page.nextCursor! });
  assert.equal(second.messages.length, 2);
  assert.equal(second.nextCursor, null);
  await assert.rejects(() => provider.listMessages({ cursor: `${page.nextCursor}x` }), hasCode('INVALID_CURSOR'));
  await assert.rejects(() => provider.listMessages({ folder: 'nope' }), hasCode('FOLDER_NOT_FOUND'));

  await provider.listMessages({ folder: 'junk' });
  assert.equal(calls.findLast((c) => c.path === '/messages')!.url.searchParams.get('includeSpamTrash'), 'true');
  await provider.listMessages({ folder: 'archive' });
  const archive = calls.findLast((c) => c.path === '/messages')!.url.searchParams;
  assert.match(archive.get('q')!, /-in:inbox/);
  assert.equal(archive.get('labelIds'), null);
});

test('listFolders maps labels, aliases and nesting', async (t) => {
  const folders = await fakeGmail(t).provider.listFolders();
  assert.deepEqual(folders.map((f) => [f.id, f.alias]), [
    ['INBOX', 'inbox'], ['SPAM', 'junk'], ['TRASH', 'trash'], ['DRAFT', 'drafts'], ['SENT', 'sent'],
    ['Label_1', undefined], ['Label_2', undefined],
  ]);
  assert.equal(folders[5]!.childFolderCount, 1);
  assert.equal(folders[6]!.parentFolderId, 'Label_1');
  assert.equal(folders[0]!.unreadItemCount, 2);
});

test('moves keep user labels and undo restores the exact labels', async (t) => {
  const { provider, add, messages } = fakeGmail(t);
  const before = ['INBOX', 'UNREAD', 'Label_1'];
  for (const [destination, expected] of [
    ['trash', ['UNREAD', 'Label_1', 'TRASH']],
    ['junk', ['UNREAD', 'Label_1', 'SPAM']],
    ['archive', ['UNREAD', 'Label_1']],
    ['work/bills', ['UNREAD', 'Label_1', 'Label_2']],
    ['Label_1', ['UNREAD', 'Label_1']],
  ] as const) {
    const id = add(textPart('x'), [...before]);
    const moved = await provider.moveMessage(id, destination);
    assert.equal(moved.newMessageId, id);
    assert.deepEqual(messages.get(id)!.labelIds, expected, destination);
    await provider.moveMessage(id, moved.fromFolderId!);
    assert.deepEqual(messages.get(id)!.labelIds.toSorted(), before.toSorted(), `undo ${destination}`);
  }
});

test('classifyDestination covers undo targets and refuses unusable ones', async (t) => {
  const { provider } = fakeGmail(t);
  const expected = {
    trash: 'trash', TRASH: 'trash', 'labels:TRASH,Label_1': 'trash', junk: 'junk', SPAM: 'junk',
    'labels:SPAM': 'junk', inbox: 'other', archive: 'other', Label_1: 'other', Work: 'other', 'labels:': 'other',
  };
  for (const [folder, result] of Object.entries(expected)) {
    assert.equal(await provider.classifyDestination(folder), result, folder);
  }
  for (const folder of ['sent', 'drafts', 'labels:UNREAD', 'labels:Label_gone']) {
    await assert.rejects(() => provider.classifyDestination(folder), hasCode('INVALID_DESTINATION'), folder);
  }
});

test('updateMessage maps flags and categories in one change', async (t) => {
  const { provider, add, messages, labels, calls } = fakeGmail(t);
  const id = add(textPart('x'), ['INBOX', 'UNREAD', 'Label_1']);
  await provider.updateMessage(id, { isRead: true, flagStatus: 'flagged', categories: ['work/bills', 'New'] });
  const created = labels.find((l) => l.name === 'New')!.id;
  assert.deepEqual(messages.get(id)!.labelIds, ['INBOX', 'STARRED', 'Label_2', created]);
  assert.equal(calls.filter((c) => c.path.endsWith('/modify')).length, 1);
  await assert.rejects(() => provider.updateMessage(id, { flagStatus: 'complete' }), hasCode('UNSUPPORTED_FLAG'));
});

test('draft round trip: content, self-CC, revision-bound hash, send', async (t) => {
  const { provider, calls, drafts, add } = fakeGmail(t);
  const body = 'Hallo Größe 你好\nline 2\n';
  const draft = await provider.createDraft({ to: ['a@x.test'], bcc: ['b@x.test'], subject: '主题 ä', body }, true);
  assert.deepEqual(
    [draft.to, draft.cc, draft.bcc, draft.subject, draft.body, draft.bodyType, draft.autoCcApplied],
    [['a@x.test'], [SELF], ['b@x.test'], '主题 ä', body, 'text', true]
  );
  assert.equal((await provider.getDraft(draft.draftId)).contentSha256, draft.contentSha256);
  // The drafts folder lists message IDs; those work too
  assert.equal((await provider.getDraft(drafts.get(draft.draftId)!)).draftId, draft.draftId);

  // Saving identical content again is still an edit that has to be reviewed
  const saved = await provider.updateDraft(draft.draftId, {}, true);
  assert.equal(saved.draftId, draft.draftId);
  assert.equal(saved.body, body);
  assert.notEqual(saved.contentSha256, draft.contentSha256);
  // ... but the same mail, should an earlier attempt to send it have been unconfirmed
  assert.equal(computeSendFingerprint(saved), computeSendFingerprint(draft));

  await provider.sendDraft(draft.draftId);
  assert.deepEqual(JSON.parse(calls.at(-1)!.body), { id: draft.draftId });
  const inbox = add(textPart('x'), ['INBOX']);
  await assert.rejects(() => provider.sendDraft(inbox), hasCode('NOT_A_DRAFT'));
  await assert.rejects(() => provider.deleteDraft(inbox), hasCode('NOT_A_DRAFT'));
  await provider.deleteDraft(draft.draftId);
  assert.ok(!calls.some((c) => c.method === 'DELETE'));
});

test('replies keep the thread, pick the right recipients and quote', async (t) => {
  const { provider, add, messages, drafts } = fakeGmail(t);
  const id = add(richMail(), ['INBOX']);
  const reply = await provider.createReplyDraft({ messageId: id, comment: 'Thanks' }, true);
  assert.deepEqual([reply.to, reply.cc, reply.subject], [['alice@evil.test'], [SELF], 'Re: Größe']);
  assert.match(reply.body, /^Thanks\n\nOn .* wrote:\n> plain body$/);
  const stored = messages.get(drafts.get(reply.draftId)!)!;
  const header = (name: string) => stored.payload.headers!.find((x) => x.name === name)?.value;
  assert.equal(stored.threadId, `t${id}`);
  assert.equal(header('In-Reply-To'), '<orig@x.test>');
  assert.equal(header('References'), '<first@x.test> <orig@x.test>');

  const all = await provider.createReplyDraft({ messageId: id, comment: 'x', replyAll: true }, false);
  assert.deepEqual([all.to, all.cc], [['alice@evil.test', 'bob@x.test'], ['carol@x.test']]);

  // Editing must not take the reply out of its thread
  const edited = await provider.updateDraft(reply.draftId, { body: 'new' }, true);
  const after = messages.get(drafts.get(edited.draftId)!)!;
  assert.equal(after.threadId, `t${id}`);
  assert.equal(after.payload.headers!.find((x) => x.name === 'In-Reply-To')?.value, '<orig@x.test>');

  const own = add(textPart('x', { From: SELF, To: 'z@x.test', Subject: 'RE: y', 'Message-ID': '<o@x>' }), ['SENT']);
  const followUp = await provider.createReplyDraft({ messageId: own, comment: 'x' }, false);
  assert.deepEqual([followUp.to, followUp.subject], [['z@x.test'], 'RE: y']);
});

test('forwards and later edits carry every attachment', async (t) => {
  const { provider, add } = fakeGmail(t);
  const id = add(richMail(), ['INBOX']);
  const forward = await provider.createForwardDraft({ messageId: id, to: ['z@x.test'], comment: 'see <this>' }, true);
  const names = (d: typeof forward) => d.attachments.map((a) => [a.name, a.isInline]).sort();
  const expected = [['fimage.png', true], ['fmail.eml', false], ['fÄ.pdf', false]];
  assert.deepEqual(names(forward), expected);
  assert.equal(forward.bodyType, 'html');
  assert.match(forward.body, /see &lt;this&gt;[\s\S]*alice@evil\.test&gt;[\s\S]*<b>html<\/b><img src="cid:img1">/);
  assert.doesNotMatch(forward.body, /<body|<html/);

  const edited = await provider.updateDraft(forward.draftId, { subject: 'Other' }, true);
  assert.deepEqual(names(edited), expected);
  assert.deepEqual([edited.subject, edited.body], ['Other', forward.body]);
  const pdf = edited.attachments.find((a) => a.name === 'fÄ.pdf')!;
  assert.equal(pdf.size, 3);
  // Without HTML there is nothing to show an inline image in, but it must not get lost
  assert.equal((await provider.updateDraft(forward.draftId, { body: 'x', bodyType: 'text' }, true)).attachments.length, 3);
});

test('Google throttling is retried for reads only', async (t) => {
  t.mock.method(console, 'error', () => {});
  const methods: string[] = [];
  t.mock.method(globalThis, 'fetch', async (_input: string, init: RequestInit) => {
    methods.push(init.method!);
    if (init.method === 'GET' && methods.length > 1) return Response.json({ emailAddress: SELF, labelIds: [], labels: [] });
    return Response.json({ error: { code: 403, errors: [{ reason: 'rateLimitExceeded' }] } }, { status: 403 });
  });
  const provider = new GmailProvider(
    account,
    { getAccessToken: async () => 't', checkReadiness: () => ({ ok: true, detail: '' }) },
    { gmailBaseUrl: 'https://gmail.test', defaultMaxChars: 1000, retryBaseDelayMs: 1 }
  );
  assert.equal((await provider.healthCheck()).ok, true);
  await assert.rejects(() => provider.updateMessage('m', { isRead: false }), hasCode('GMAIL_API_ERROR'));
  assert.deepEqual(methods, ['GET', 'GET', 'GET', 'POST']);
});

test('token refresh needs a credential for the configured mailbox', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gmail-auth-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  const store = new EncryptedCredentialStore(path.join(dir, 'c.enc'), Buffer.alloc(32, 1).toString('base64'));
  let requests = 0;
  let status = 200;
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    requests += 1;
    assert.equal(url, 'https://oauth2.googleapis.com/token');
    assert.equal(new URLSearchParams(String(init.body)).get('client_secret'), 'cs');
    return status === 200
      ? Response.json({ access_token: 'at', expires_in: 3600 })
      : Response.json({ error: 'invalid_grant' }, { status });
  });
  const credential = { refreshToken: 'rt', clientId: 'ci', clientSecret: 'cs', accountHint: SELF, updatedAt: '' };
  assert.equal(new GoogleOAuthTokenProvider(account, store).checkReadiness().ok, false);
  await assert.rejects(() => new GoogleOAuthTokenProvider(account, store).getAccessToken(), hasCode('MISSING_REFRESH_TOKEN'));
  await store.set('gmail', { ...credential, accountHint: 'other@gmail.test' });
  await assert.rejects(() => new GoogleOAuthTokenProvider(account, store).getAccessToken(), hasCode('CREDENTIAL_ACCOUNT_MISMATCH'));
  assert.equal(requests, 0);

  await store.set('gmail', credential);
  const auth = new GoogleOAuthTokenProvider(account, store);
  assert.deepEqual(await Promise.all([auth.getAccessToken(), auth.getAccessToken()]), ['at', 'at']);
  assert.equal(requests, 1);
  assert.deepEqual(await store.get('gmail'), credential);
  status = 400;
  await assert.rejects(() => new GoogleOAuthTokenProvider(account, store).getAccessToken(), /expired or was revoked/);
  assert.equal(new GoogleOAuthTokenProvider(account, store).checkReadiness().expired, true);
  status = 200;
  assert.equal(await new GoogleOAuthTokenProvider(account, store).getAccessToken(), 'at');
  assert.equal(new GoogleOAuthTokenProvider(account, store).checkReadiness().ok, true);
});

test('a draft with alternatives the review does not show is sent as reviewed', async (t) => {
  const { provider, drafts, calls, add } = fakeGmail(t);
  const payload = richMail();
  payload.headers = h({ From: SELF, To: 'a@x.test', Bcc: 'b@x.test', 'Reply-To': 'Desk <desk@x.test>', Subject: 'S' });
  drafts.set('r1', add(payload, ['DRAFT']));
  const draft = await provider.getDraft('r1');
  assert.match(draft.body, /<b>html<\/b>/);
  assert.deepEqual(draft.replyTo, ['desk@x.test']);
  await provider.sendDraft('r1');

  const sent = calls.at(-1)!;
  assert.equal(sent.url.pathname, '/upload/gmail/v1/users/me/drafts/send');
  assert.match(sent.body, /"id":"r1"/);
  assert.match(sent.body, new RegExp(`"threadId":"t${drafts.get('r1')}"`));
  const mime = sent.body.slice(sent.body.indexOf('message/rfc822\r\n\r\n') + 18);
  const parts: MailPart[] = [];
  const visit = (part: MailPart) => (part.parts ? part.parts.forEach(visit) : parts.push(part));
  const root = parseMime(mime);
  visit(root);
  assert.deepEqual(parts.map((p) => p.mimeType), ['text/html', 'image/png', 'application/pdf', 'application/octet-stream']);
  assert.equal(Buffer.from(parts[0]!.body!.data!, 'base64url').toString().replace(/\r\n/g, '\n'), draft.body);
  assert.equal(root.headers!.find((x) => x.name === 'Bcc')?.value, 'b@x.test');
  assert.equal(root.headers!.find((x) => x.name === 'Reply-To')?.value, 'desk@x.test');
  assert.deepEqual((await provider.updateDraft('r1', { subject: 'T' }, false)).replyTo, ['desk@x.test']);
});

test('an unconfirmed Gmail send is reported as unknown', async (t) => {
  const { provider, calls, onSend } = fakeGmail(t);
  const sends = () => calls.filter((c) => c.path === '/drafts/send').length;
  const { draftId } = await provider.createDraft({ to: ['a@x.test'], subject: 'S', body: 'x' }, false);
  onSend(() => {
    throw new TypeError('fetch failed', { cause: { code: 'ECONNRESET' } });
  });
  await assert.rejects(() => provider.sendDraft(draftId), hasCode('SEND_RESULT_UNKNOWN'));
  // Accepted, then the connection broke while the answer was read: that is a success
  onSend(() => new Response(new ReadableStream({ start: (c) => c.error(new TypeError('terminated')) })));
  await provider.sendDraft(draftId);
  assert.equal(sends(), 2);
});

test('text-only mail read as HTML is escaped', async (t) => {
  const { provider, add } = fakeGmail(t);
  const id = add(textPart('1 < 2 <script>x</script>\nend'), ['INBOX']);
  const { body } = await provider.getMessage(id, { bodyFormat: 'html' });
  assert.equal(body, '1 &lt; 2 &lt;script&gt;x&lt;/script&gt;<br>\nend');
});

test('a draft with an address that cannot be shown and kept is refused', async (t) => {
  const { provider, drafts, calls, add } = fakeGmail(t);
  const headers = { From: SELF, To: 'a@x.test', Subject: 'S' };
  for (const [name, value] of [
    ['Reply-To', '"reply box"@x.test'],
    ['Reply-To', 'ok@x.test, Desk <"reply box"@x.test>'],
    ['Bcc', '"hidden box"@x.test'],
    ['Reply-To', 'Desk <"a>b"@x.test>'],
    ['Reply-To', '"a,b"@x.test'],
    ['Cc', 'a@[192.0.2.1]'],
    ['Cc', 'a@[IPv6:2001:db8::1]'],
    ['Cc', 'ok@x.test, a@[IPv6:2001:db8::1], b@x.test'],
    ['Cc', 'hidden@x.test: ok@x.test;'],
    ['Cc', 'ok@x.test, (hidden@x.test'],
    ['Cc', '<hidden@x.test> <ok@x.test>'],
    ['Cc', '<ok@x.test> hidden@x.test'],
    ['Cc', 'hidden@x.test <ok@x.test>'],
    ['Cc', 'ok@x.test, "hidden, b@x.test'],
    ['Cc', '<a(note@x.test>, ok@x.test'],
    ['Cc', '"ok@x.test", "hidden box"@x.test'],
    ['Cc', '" ok"@x.test'],
    ['Cc', '"ok" (note) @x.test'],
    ['Bcc', 'j@bücher.test'],
  ] as const) {
    drafts.set('r1', add(textPart('x', { ...headers, [name]: value }), ['DRAFT']));
    await assert.rejects(() => provider.getDraft('r1'), hasCode('UNSUPPORTED_ADDRESS'), value);
  }
  // A repeated header is shown as a whole
  const twice = textPart('x', { ...headers, Cc: 'c@x.test' });
  twice.headers!.push({ name: 'CC', value: 'Desk <d@x.test>' });
  drafts.set('r1', add(twice, ['DRAFT']));
  assert.deepEqual((await provider.getDraft('r1')).cc, ['c@x.test', 'd@x.test']);
  // Unfinished input is no address, so it hides nothing
  drafts.set('r1', add(textPart('x', { ...headers, To: '"Team @ Work": a@x.test, bob;', Cc: 'Desk <c(note >)@x.test>, d@x.test (at @ work)', Bcc: '"Doe, <J>" <j@x.test>' }), ['DRAFT']));
  const draft = await provider.getDraft('r1');
  assert.deepEqual([draft.to, draft.cc, draft.bcc], [['a@x.test'], ['c@x.test', 'd@x.test'], ['j@x.test']]);
  assert.ok(!calls.some((c) => c.path === '/drafts/send'));
});

test('a message that is gone is reported as such, and does not break a list', async (t) => {
  const { provider, messages, drafts, add } = fakeGmail(t);
  const calls = [
    () => provider.getMessage('gone', {}),
    () => provider.getAttachment('gone', '1', 100),
    () => provider.updateMessage('gone', { isRead: true }),
    () => provider.moveMessage('gone', 'archive'),
    () => provider.createReplyDraft({ messageId: 'gone', comment: 'x' }, false),
    () => provider.createForwardDraft({ messageId: 'gone', to: ['a@x.test'] }, false),
  ];
  for (const call of calls) await assert.rejects(call, hasCode('MESSAGE_NOT_FOUND'), String(call));

  const kept = add(textPart('x'), ['INBOX']);
  const deleted = add(textPart('x'), ['INBOX']);
  drafts.set('r1', add(textPart('x'), ['DRAFT']));
  const { fetch } = globalThis;
  let answer = () => Response.json({ error: { code: 404, errors: [{ reason: 'notFound' }] } }, { status: 404 });
  let missing = `/messages/${deleted}`;
  t.mock.method(globalThis, 'fetch', (input: string, init?: RequestInit) =>
    new URL(input).pathname.endsWith(missing) ? Promise.resolve(answer()) : fetch(input, init)
  );
  assert.deepEqual((await provider.listMessages({ folder: 'inbox' })).messages.map((m) => m.id), [kept]);
  assert.equal(messages.size, 3);

  // Deleted by another program after the list of drafts was read
  for (missing of ['/drafts/r1', '/drafts/send']) {
    await assert.rejects(() => provider.sendDraft('r1'), hasCode('MESSAGE_NOT_FOUND'));
  }
  missing = '/labels';
  await assert.rejects(() => provider.listFolders(), hasCode('GMAIL_API_ERROR'));
  // Other failures still fail the whole list
  missing = `/messages/${deleted}`;
  answer = () => Response.json({ error: { code: 403, status: 'PERMISSION_DENIED' } }, { status: 403 });
  await assert.rejects(() => provider.listMessages({ folder: 'inbox' }), hasCode('GMAIL_API_ERROR'));
});

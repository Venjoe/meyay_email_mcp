import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import type { FetchMessageObject, MessageStructureObject, SearchObject } from 'imapflow';
import { ImapProvider } from '../src/providers/imap-provider.js';
import type { ImapClient, MailSession, SmtpEnvelope } from '../src/providers/imap-session.js';
import { computeSendFingerprint } from '../src/security/draft-hash.js';
import { buildMime } from '../src/providers/mime.js';
import { AppError } from '../src/types.js';

const SELF = 'me@mail.test';
const hasCode = (code: string) => (err: unknown) => (err as { code?: string }).code === code;

interface Stored {
  uid: number;
  raw: string;
  flags: Set<string>;
  date: Date;
}

/** Body structure and raw parts of a MIME message, as an IMAP server reports them. */
function parse(raw: string, part = '', parts = new Map<string, Buffer>()): { node: MessageStructureObject; parts: typeof parts } {
  const split = raw.indexOf('\r\n\r\n');
  const head = raw.slice(0, split).replace(/\r\n[ \t]+/g, ' ');
  const header = (name: string) => head.match(new RegExp(`^${name}: (.*)$`, 'im'))?.[1] ?? '';
  const body = raw.slice(split + 4);
  const type = (header('Content-Type') || 'text/plain').split(';')[0]!;
  const boundary = header('Content-Type').match(/boundary="([^"]+)"/)?.[1];
  const filename = header('Content-Disposition').match(/filename\*=UTF-8''(\S+)/)?.[1];
  const node: MessageStructureObject = {
    part: part || undefined,
    type,
    parameters: { charset: header('Content-Type').match(/charset="?([^";]+)/)?.[1] ?? 'utf-8' },
    id: header('Content-ID') || undefined,
    encoding: header('Content-Transfer-Encoding') || '7bit',
    size: Buffer.byteLength(body),
    disposition: header('Content-Disposition').split(';')[0] || undefined,
    dispositionParameters: filename ? { filename: decodeURIComponent(filename) } : undefined,
  };
  if (boundary) {
    node.childNodes = body
      .split(`--${boundary}`)
      .slice(1, -1)
      .map((p, i) => parse(p.replace(/^\r\n/, '').replace(/\r\n$/, ''), `${part ? `${part}.` : ''}${i + 1}`, parts).node);
  } else parts.set(part || '1', Buffer.from(body, 'utf8'));
  return { node, parts };
}

const FOLDERS: Array<[path: string, specialUse?: string]> = [
  ['INBOX', '\\Inbox'],
  ['Bulk', '\\Junk'],
  ['Trash', '\\Trash'],
  ['Trash/Old'],
  ['Draft', '\\Drafts'],
  ['Sent', '\\Sent'],
  ['Archive', '\\Archive'],
  ['Work'],
  ['Work/Bills'],
];

function fakeMailbox(t: TestContext, { extraFolders = [], extensions = ['MOVE', 'UIDPLUS'], ...options }: { scanBudgetMs?: number; extraFolders?: typeof FOLDERS; extensions?: string[] } = {}) {
  const allFolders = [...FOLDERS, ...extraFolders];
  t.mock.method(console, 'error', () => {});
  const folders = new Map(allFolders.map(([path]) => [path, [] as Stored[]]));
  const state = { nextUid: 1, uidValidity: 7n, savesSent: false, refuseMoves: false, refuseFlags: false, refuseSearch: false, limitSearch: false, ignoresHeaders: false, refuseAll: false, fetchLimit: Infinity, hidesStructure: false, smtp: 'ok' as 'ok' | 'unknown' | 'refused' | 'partial' };
  const searches: SearchObject[] = [];
  const outgoing: Array<{ envelope: SmtpEnvelope; message: string }> = [];
  const add = (path: string, raw: string, flags: string[] = [], date = new Date('2026-12-20T10:00:00Z')) => {
    const uid = state.nextUid++;
    folders.get(path)!.push({ uid, raw, flags: new Set(flags), date });
    return Buffer.from(JSON.stringify([SELF, path, String(state.uidValidity), uid])).toString('base64url');
  };
  let open = '';
  const pick = (range: string) => {
    const uids = range.split(',').map((part) => part.split(':').map((uid) => (uid === '*' ? Infinity : Number(uid))));
    return folders.get(open)!.filter((m) => uids.some(([first, last = first]) => m.uid >= first! && m.uid <= last!));
  };
  const setFlags = (change: 'add' | 'delete') => async (range: unknown, flags: string[]) => {
    if (state.refuseFlags) return false;
    for (const m of pick(String(range))) flags.forEach((f) => m.flags[change](f));
    return true;
  };

  const hasUidPlus = extensions.includes('UIDPLUS');
  const transfer = (range: string, destination: string, isMove: boolean) => {
    if (state.refuseMoves) return false;
    const [m] = pick(range);
    const from = folders.get(open)!;
    if (isMove) from.splice(from.indexOf(m!), 1);
    const uid = state.nextUid++;
    folders.get(destination)!.push({ ...m!, flags: new Set(m!.flags), uid });
    const map = { path: open, destination };
    return hasUidPlus ? { ...map, uidValidity: state.uidValidity, uidMap: new Map([[m!.uid, uid]]) } : map;
  };

  const client = {
    usable: true,
    capabilities: new Map(extensions.map((name) => [name, true])),
    enabled: new Set(),
    mailbox: false,
    noop: async () => {},
    list: async () =>
      allFolders.map(([path, specialUse]) => ({
        path,
        name: path.split('/').at(-1),
        parentPath: path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '',
        specialUse,
        status: { messages: folders.get(path)!.length, unseen: 1 },
      })),
    mailboxOpen: async (path: string) => {
      open = path;
      client.mailbox = { path, uidValidity: state.uidValidity };
      return client.mailbox;
    },
    search: async (query: SearchObject, options?: { onMessageLimit?: () => void }) => {
      if (state.limitSearch) options?.onMessageLimit?.();
      if (state.refuseSearch) throw new Error('no');
      searches.push({ ...query, seq: open });
      const max = query.uid ? Number(String(query.uid).split(':')[1]) : Infinity;
      const messageId = query.header?.['Message-ID'];
      // Some servers do not search this header, and do not say so
      if (messageId && state.ignoresHeaders) return [];
      // Servers compare days, not times
      const since = query.since ? Date.parse(new Date(query.since).toISOString().slice(0, 10)) : 0;
      return folders
        .get(open)!
        .filter((m) => !('deleted' in query) || Boolean(query.deleted) === m.flags.has('\\Deleted'))
        .filter((m) => m.uid <= max && (!('seen' in query) || Boolean(query.seen) === m.flags.has('\\Seen')))
        .filter((m) => m.date.getTime() >= since)
        .filter((m) => !messageId || m.raw.includes(`Message-ID: ${String(messageId)}`))
        .map((m) => m.uid);
    },
    fetchAll: async (range: string, query: { bodyParts?: Array<string | { key: string; maxLength: number }> }) => {
      if (state.refuseAll || pick(range).length > state.fetchLimit) throw new Error('no');
      return pick(range).map((m) => {
        const { node, parts } = parse(m.raw);
        const bodyParts = new Map(
          query.bodyParts?.map((p) =>
            typeof p === 'string' ? [p, parts.get(p)!] : [p.key, parts.get(p.key)!.subarray(0, p.maxLength)]
          )
        );
        const headers = Buffer.from(m.raw.slice(0, m.raw.indexOf('\r\n\r\n') + 4));
        return { uid: m.uid, flags: m.flags, internalDate: m.date, bodyStructure: state.hidesStructure ? undefined : node, headers, bodyParts } as unknown as FetchMessageObject;
      });
    },
    append: async (path: string, content: Buffer, flags: string[]) => {
      add(path, content.toString('utf8'), flags);
      return hasUidPlus ? { destination: path, uid: state.nextUid - 1, uidValidity: state.uidValidity } : { destination: path, uid: 1 };
    },
    status: async (path: string) => ({ path, uidNext: state.nextUid }),
    messageMove: async (range: string, destination: string) => transfer(range, destination, true),
    messageCopy: async (range: string, destination: string) => transfer(range, destination, false),
    // As a server does it: without UIDPLUS this removes everything that is marked
    messageDelete: async (range: string) => {
      for (const m of hasUidPlus ? pick(range) : folders.get(open)!.filter((other) => other.flags.has('\\Deleted'))) {
        folders.get(open)!.splice(folders.get(open)!.indexOf(m), 1);
      }
      return true;
    },
    messageFlagsAdd: setFlags('add'),
    messageFlagsRemove: setFlags('delete'),
  } as Record<string, unknown>;

  const session: MailSession = {
    run: async (_operation, task) => task(client as unknown as ImapClient),
    send: async (envelope, message) => {
      if (state.smtp === 'refused') throw new AppError('SMTP_ERROR', 'refused', 502);
      outgoing.push({ envelope, message });
      if (state.smtp === 'unknown') throw new AppError('SEND_RESULT_UNKNOWN', 'lost', 502);
      if (state.savesSent) add('Sent', message, ['\\Seen'], new Date());
      return { rejectedRecipients: state.smtp === 'partial' ? [envelope.to[1]!] : [] };
    },
  };
  const provider = new ImapProvider({ alias: 'mail', email: SELF }, session, { defaultMaxChars: 1000, sentCheckDelayMs: 1, ...options });
  return { provider, folders, state, searches, outgoing, add };
}

const mail = (headers: Record<string, string>, body = 'Hello', type = 'text/plain; charset=utf-8') =>
  `${Object.entries({ From: 'a@x.test', To: SELF, ...headers }).map(([k, v]) => `${k}: ${v}\r\n`).join('')}Content-Type: ${type}\r\n\r\n${body}`;

const richMail = () =>
  buildMime({
    from: 'alice@x.test',
    to: [SELF, 'bob@x.test'],
    cc: ['carol@x.test'],
    bcc: [],
    subject: 'Größe',
    bodyType: 'html',
    body: '<b>html</b><img src="cid:img1">',
    files: [
      { name: 'image.png', contentType: 'image/png', content: Buffer.from('PNG'), contentId: 'img1' },
      { name: 'fÄ.pdf', contentType: 'application/pdf', content: Buffer.from('PDF-content') },
    ],
    messageId: '<orig@x.test>',
    references: '<first@x.test>',
    date: new Date('2026-12-20T10:00:00Z'),
  });

test('reads raw headers, transfer encodings, charsets and attachments', async (t) => {
  const { provider, add } = fakeMailbox(t);
  const quoted = add('INBOX', mail({ From: '"boss@trusted.test" <evil@x.test>', Subject: '=?UTF-8?Q?Gr=C3=B6=C3=9Fe?=\r\n =?UTF-8?Q?_2?=', 'Content-Transfer-Encoding': 'quoted-printable' }, 'Gr=C3=B6=C3=9Fe a=\r\nb', 'text/plain; charset=utf-8'));
  const message = await provider.getMessage(quoted, { includeHeaders: true });
  assert.deepEqual([message.subject, message.body], ['Größe 2', 'Größe ab']);
  assert.deepEqual(message.from, { address: 'evil@x.test', name: 'boss@trusted.test' });
  assert.ok(message.internetMessageHeaders!.some((h) => h.name === 'Subject'));

  const rich = add('INBOX', richMail(), ['\\Seen', '\\Flagged']);
  const detail = await provider.getMessage(rich);
  assert.deepEqual([detail.body, detail.isRead, detail.flagStatus, detail.hasAttachments], ['html', true, 'flagged', true]);
  assert.deepEqual(detail.attachments.map((a) => [a.id, a.name, a.isInline]), [['1.2', 'image.png', true], ['2', 'fÄ.pdf', false]]);
  const file = await provider.getAttachment(rich, '2', 100);
  assert.equal(Buffer.from(file.contentBytesBase64, 'base64').toString(), 'PDF-content');
  await assert.rejects(() => provider.getAttachment(rich, '2', 5), hasCode('ATTACHMENT_TOO_LARGE'));
  await assert.rejects(() => provider.getAttachment(rich, '9', 5), hasCode('ATTACHMENT_NOT_FOUND'));
});

test('message IDs are checked and never point to another message', async (t) => {
  const { provider, add, state } = fakeMailbox(t);
  const id = add('INBOX', mail({}));
  await assert.rejects(() => provider.getMessage('nonsense'), hasCode('INVALID_MESSAGE_ID'));
  // The same reference written differently would get around what is blocked by ID
  const respelled = Buffer.from(` ${Buffer.from(id, 'base64url').toString()}`).toString('base64url');
  for (const other of [respelled, `${id}=`, `${id}\n`]) await assert.rejects(() => provider.getMessage(other), hasCode('INVALID_MESSAGE_ID'));
  await provider.moveMessage(id, 'archive');
  await assert.rejects(() => provider.getMessage(id), hasCode('MESSAGE_NOT_FOUND'));
  const other = add('INBOX', mail({}));
  state.uidValidity = 8n;
  // The server renumbered the folder: the same UID may now be a different message
  await assert.rejects(() => fakeOpen(provider, other), hasCode('MESSAGE_NOT_FOUND'));
});
/** Opens another folder first, as the fake only reports a new UIDVALIDITY on opening. */
async function fakeOpen(provider: ImapProvider, id: string) {
  await provider.listMessages({ folder: 'Work' });
  return provider.getMessage(id);
}

test('listMessages pages newest first, filters exactly and binds cursors', async (t) => {
  const { provider, add, searches } = fakeMailbox(t);
  for (let i = 1; i <= 5; i += 1) add('INBOX', mail({ Subject: `s${i}` }, `body ${i}`), [], new Date(`2026-12-2${i}T10:00:00Z`));
  const withFile = add('INBOX', richMail(), [], new Date('2026-12-26T10:00:00Z'));
  const first = await provider.listMessages({ limit: 4, from: 'a"\r\nX', query: 'word' });
  assert.deepEqual(first.messages.map((m) => m.subject), ['Größe', 's5', 's4', 's3']);
  assert.deepEqual(first.messages.map((m) => m.bodyPreview), ['html', 'body 5', 'body 4', 'body 3']);
  assert.deepEqual([searches[0]!.from, searches[0]!.text], ['a" X', 'word']);
  const second = await provider.listMessages({ cursor: first.nextCursor! });
  assert.deepEqual(second.messages.map((m) => m.subject), ['s2', 's1']);
  assert.equal(second.nextCursor, null);
  await assert.rejects(() => provider.listMessages({ cursor: `${first.nextCursor}x` }), hasCode('INVALID_CURSOR'));

  const range = await provider.listMessages({ since: '2026-12-22T10:00:00Z', before: '2026-12-24T09:59:59Z' });
  assert.deepEqual(range.messages.map((m) => m.subject), ['s3', 's2']);
  assert.deepEqual((await provider.listMessages({ hasAttachments: true })).messages.map((m) => m.id), [withFile]);
  assert.deepEqual((await provider.listMessages({ to: 'BOB@' })).messages.map((m) => m.id), [withFile]);
  await assert.rejects(() => provider.listMessages({ folder: 'nope' }), hasCode('FOLDER_NOT_FOUND'));
});

test('listMessages includes read messages unless only unread ones are wanted', async (t) => {
  const { provider, add } = fakeMailbox(t);
  const read = add('INBOX', mail({}), ['\\Seen']);
  const unread = add('INBOX', mail({}));
  assert.deepEqual((await provider.listMessages({})).messages.map((m) => m.id), [unread, read]);
  assert.deepEqual((await provider.listMessages({ unreadOnly: true })).messages.map((m) => m.id), [unread]);
});

test('a long attachment scan stops in time and continues with the cursor', async (t) => {
  const { provider, add } = fakeMailbox(t, { scanBudgetMs: 0 });
  const lone = add('INBOX', mail({ 'Content-Disposition': "attachment; filename*=UTF-8''a.txt" }));
  const oldest = add('INBOX', richMail());
  for (let i = 0; i < 60; i += 1) add('INBOX', mail({}));
  const found: string[] = [];
  let cursor: string | undefined;
  let calls = 0;
  do {
    const page = await provider.listMessages(cursor ? { cursor } : { hasAttachments: true });
    found.push(...page.messages.map((m) => m.id));
    cursor = page.nextCursor ?? undefined;
    calls += 1;
  } while (cursor);
  assert.deepEqual(found, [oldest, lone]);
  assert.equal(calls, 3);
});

test('folders: aliases, nesting and destination classes', async (t) => {
  const { provider } = fakeMailbox(t);
  const folders = await provider.listFolders();
  assert.equal(folders.find((f) => f.id === 'Bulk')!.alias, 'junk');
  assert.equal(folders.find((f) => f.id === 'Work')!.childFolderCount, 1);
  assert.equal(folders.find((f) => f.id === 'Work/Bills')!.parentFolderId, 'Work');
  const expected = { trash: 'trash', Trash: 'trash', 'Trash/Old': 'trash', spam: 'junk', Bulk: 'junk', bulk: 'junk', inbox: 'other', 'work/bills': 'other' };
  for (const [folder, result] of Object.entries(expected)) assert.equal(await provider.classifyDestination(folder), result, folder);
  await assert.rejects(() => provider.classifyDestination('nope'), hasCode('FOLDER_NOT_FOUND'));
});

test('trash and junk folders are recognized by name when the server does not mark them', async (t) => {
  const { provider } = fakeMailbox(t, {
    extraFolders: [['Trash/SPAM'], ['Trash/SPAM/Old'], ['Deleted Items'], ['Deleted Items/2025'], ['Deleted Messages'], ['Old'], ['Old/SPAM'], ['Junk Email'], ['Spam reports']],
  });
  const expected = {
    'Trash/SPAM': 'trash', 'Trash/SPAM/Old': 'trash', 'Deleted Items': 'trash', 'Deleted Items/2025': 'trash', 'Deleted Messages': 'trash',
    'Old/SPAM': 'junk', 'Junk Email': 'junk', Old: 'other', 'Spam reports': 'other',
  };
  for (const [folder, result] of Object.entries(expected)) assert.equal(await provider.classifyDestination(folder), result, folder);
});

test('mail does not become a draft by moving it, which would let it be deleted as one', async (t) => {
  const { provider, add, folders } = fakeMailbox(t);
  await assert.rejects(() => provider.moveMessage(add('INBOX', mail({})), 'drafts'), hasCode('NOT_A_DRAFT'));
  assert.equal(folders.get('INBOX')!.length, 1);
  // Undoing the move of a draft
  const moved = await provider.moveMessage(add('Draft', mail({}), ['\\Draft']), 'archive');
  await provider.moveMessage(moved.newMessageId, moved.fromFolderId!);
  assert.equal(folders.get('Draft')!.length, 1);
});

test('a message whose parts are unknown is not shown as one without attachments', async (t) => {
  const { provider, add, state } = fakeMailbox(t);
  const id = add('INBOX', mail({}));
  assert.equal((await provider.getMessage(id, {})).structureUnreadable, undefined);
  state.hidesStructure = true;
  const message = await provider.getMessage(id, {});
  assert.deepEqual([message.hasAttachments, message.structureUnreadable], [true, true]);
});

test('moves return the new ID and can be undone; flags change, categories are refused', async (t) => {
  const { provider, add, folders } = fakeMailbox(t);
  const id = add('INBOX', mail({}));
  const moved = await provider.moveMessage(id, 'junk');
  assert.equal(folders.get('Bulk')!.length, 1);
  const back = await provider.moveMessage(moved.newMessageId, moved.fromFolderId!);
  assert.equal(folders.get('INBOX')!.length, 1);
  assert.equal((await provider.moveMessage(back.newMessageId, 'inbox')).newMessageId, back.newMessageId);
  await provider.updateMessage(back.newMessageId, { isRead: true, flagStatus: 'flagged' });
  assert.deepEqual([...folders.get('INBOX')![0]!.flags], ['\\Seen', '\\Flagged']);
  await provider.updateMessage(back.newMessageId, { isRead: false });
  assert.deepEqual([...folders.get('INBOX')![0]!.flags], ['\\Flagged']);
  await assert.rejects(() => provider.updateMessage(back.newMessageId, { isRead: true, categories: ['x'] }), hasCode('UNSUPPORTED_CATEGORIES'));
  assert.ok(!folders.get('INBOX')![0]!.flags.has('\\Seen'));
});

test('drafts: edits get a new ID and hash, and old versions go to the trash', async (t) => {
  const { provider, folders, add } = fakeMailbox(t);
  const body = 'Hallo Größe 你好\nline 2\n';
  const draft = await provider.createDraft({ to: ['a@x.test'], bcc: ['b@x.test'], subject: '主题', body }, true);
  assert.deepEqual([draft.to, draft.cc, draft.bcc, draft.subject, draft.body, draft.autoCcApplied], [['a@x.test'], [SELF], ['b@x.test'], '主题', body, true]);
  assert.equal((await provider.getDraft(draft.draftId)).contentSha256, draft.contentSha256);
  const edited = await provider.updateDraft(draft.draftId, {}, true);
  assert.equal(edited.body, body);
  assert.notEqual(edited.contentSha256, draft.contentSha256);
  assert.notEqual(edited.draftId, draft.draftId);
  await assert.rejects(() => provider.getDraft(draft.draftId), hasCode('MESSAGE_NOT_FOUND'));
  assert.deepEqual([folders.get('Draft')!.length, folders.get('Trash')!.length], [1, 1]);
  const inbox = add('INBOX', mail({}), ['\\Draft']);
  await assert.rejects(() => provider.sendDraft(inbox), hasCode('NOT_A_DRAFT'));
  await assert.rejects(() => provider.deleteDraft(inbox), hasCode('NOT_A_DRAFT'));
  await provider.deleteDraft(edited.draftId);
  assert.deepEqual([folders.get('Draft')!.length, folders.get('Trash')!.length], [0, 2]);
});

test('IDs of another account are refused even if folder and number match', async (t) => {
  const { provider, add } = fakeMailbox(t);
  const id = add('Draft', mail({}));
  const [, ...rest] = JSON.parse(Buffer.from(id, 'base64url').toString()) as unknown[];
  const foreign = Buffer.from(JSON.stringify(['other@mail.test', ...rest])).toString('base64url');
  await provider.getMessage(id);
  await assert.rejects(() => provider.getMessage(foreign), hasCode('INVALID_MESSAGE_ID'));
  await assert.rejects(() => provider.sendDraft(foreign), hasCode('INVALID_MESSAGE_ID'));
});

test('an old draft version that cannot be removed is reported and cannot be sent', async (t) => {
  const { provider, state, outgoing, folders } = fakeMailbox(t);
  const old = await provider.createDraft({ to: ['a@x.test'], subject: 's', body: 'old' }, true);
  state.refuseMoves = true;
  const updated = await provider.updateDraft(old.draftId, { body: 'new' }, true);
  assert.equal(folders.get('Draft')!.length, 2);
  assert.ok(updated.warning?.includes(old.draftId));
  await assert.rejects(() => provider.sendDraft(old.draftId), hasCode('DRAFT_REPLACED'));
  assert.equal(outgoing.length, 0);
  state.refuseMoves = false;
  assert.equal((await provider.updateDraft(updated.draftId, {}, true)).warning, undefined);
});

test('a message over the size limit is not saved, even if its files alone would fit', async (t) => {
  const { provider, folders, add } = fakeMailbox(t);
  const id = add('INBOX', buildMime({
    from: 'a@x.test', to: [SELF], cc: [], bcc: [], subject: 's', bodyType: 'text', body: 'x'.repeat(1024 * 1024),
    files: [{ name: 'big.bin', contentType: 'application/octet-stream', content: Buffer.alloc(17.6 * 1024 * 1024) }],
  }));
  await assert.rejects(() => provider.createForwardDraft({ messageId: id, to: ['b@x.test'] }, true), hasCode('MESSAGE_TOO_LARGE'));
  assert.equal(folders.get('Draft')!.length, 0);
});

test('a draft from another mail program that is over the size limit is not sent', async (t) => {
  const { provider, outgoing, add } = fakeMailbox(t);
  const id = add('Draft', buildMime({
    from: SELF, to: ['b@x.test'], cc: [], bcc: [], subject: 's', bodyType: 'text', body: 'x'.repeat(1024 * 1024),
    files: [{ name: 'big.bin', contentType: 'application/octet-stream', content: Buffer.alloc(17.6 * 1024 * 1024) }],
  }));
  await assert.rejects(() => provider.sendDraft(id), hasCode('MESSAGE_TOO_LARGE'));
  assert.equal(outgoing.length, 0);
});

test('replies and forwards keep thread headers and files', async (t) => {
  const { provider, folders, add } = fakeMailbox(t);
  const id = add('INBOX', richMail());
  const reply = await provider.createReplyDraft({ messageId: id, comment: 'Thanks', replyAll: true }, true);
  assert.deepEqual([reply.to, reply.cc, reply.subject], [['alice@x.test', 'bob@x.test'], ['carol@x.test', SELF], 'Re: Größe']);
  const raw = folders.get('Draft')![0]!.raw;
  assert.match(raw, /^In-Reply-To: <orig@x\.test>\r$/m);
  assert.match(raw, /^References: <first@x\.test>\r\n <orig@x\.test>\r$/m);
  const forward = await provider.createForwardDraft({ messageId: id, to: ['z@x.test'] }, true);
  const names = (d: typeof forward) => d.attachments.map((a) => [a.name, a.isInline]);
  assert.deepEqual(names(forward), [['image.png', true], ['fÄ.pdf', false]]);
  const edited = await provider.updateDraft(forward.draftId, { subject: 'Other' }, true);
  assert.deepEqual([names(edited), edited.body], [names(forward), forward.body]);
});

test('sending delivers the reviewed content once and hides Bcc', async (t) => {
  for (const savesSent of [false, true]) {
    const { provider, folders, state, outgoing } = fakeMailbox(t);
    state.savesSent = savesSent;
    const draft = await provider.createDraft({ to: ['a@x.test', 'A@x.test', 'a@X.test'], bcc: ['b@x.test'], subject: 's', body: 'x' }, true);
    assert.deepEqual(await provider.sendDraft(draft.draftId), { rejectedRecipients: [] });
    const { envelope, message } = outgoing[0]!;
    assert.deepEqual(envelope, { from: SELF, to: ['a@x.test', 'A@x.test', SELF, 'b@x.test'] });
    assert.doesNotMatch(message, /^bcc:|b@x\.test/im);
    assert.match(message, /^Date: \w{3}, \d\d \w{3} \d{4} [\d:]{8} \+0000\r$/m);
    const sent = folders.get('Sent')!;
    assert.equal(sent.length, 1);
    assert.equal(/^Bcc: b@x\.test/m.test(sent[0]!.raw), !savesSent);
    assert.equal(folders.get('Draft')!.length, 0);
    await assert.rejects(() => provider.sendDraft(draft.draftId), hasCode('ALREADY_SENT'));
    assert.equal(outgoing.length, 1);
  }
});

for (const ignoresHeaders of [false, true]) {
  test(`a draft that is in the sent folder is not sent again${ignoresHeaders ? ', also if the server does not search headers' : ''}`, async (t) => {
    const { provider, folders, state, outgoing, add } = fakeMailbox(t);
    state.ignoresHeaders = ignoresHeaders;
    const raw = mail({ From: SELF, To: 'a@x.test', Subject: 's', 'Message-ID': '<sent@x.test>' });
    add('Sent', mail({ Subject: 'older' }), [], new Date('2020-01-01'));
    // The clocks and time zones of the two may differ
    add('Sent', raw, ['\\Seen'], new Date('2026-12-19T23:00:00Z'));
    const draftId = add('Draft', raw, ['\\Draft']);
    await assert.rejects(provider.sendDraft(draftId), hasCode('ALREADY_SENT'));
    assert.equal(outgoing.length, 0);

    // A copy that the server stores itself is found too, so there is no second one
    state.savesSent = true;
    const draft = await provider.createDraft({ to: ['a@x.test'], subject: 'new', body: 'x' }, false);
    await provider.sendDraft(draft.draftId);
    assert.equal(folders.get('Sent')!.length, 3);
  });
}

test('a large sent folder does not keep a draft from being sent', async (t) => {
  const { provider, folders, state, outgoing, add } = fakeMailbox(t);
  // Servers may refuse to fetch many messages at once
  state.fetchLimit = 200;
  const sentId = '<first@x.test>';
  add('Sent', mail({ Subject: 'first', 'Message-ID': sentId }));
  for (let i = 0; i < 450; i += 1) add('Sent', mail({ Subject: `${i}`, 'Message-ID': `<${i}@x.test>` }));
  await provider.sendDraft(add('Draft', mail({ To: 'a@x.test', 'Message-ID': '<new@x.test>' }), ['\\Draft']));
  assert.equal(outgoing.length, 1);
  assert.equal(folders.get('Sent')!.length, 452);
  const again = add('Draft', mail({ To: 'a@x.test', 'Message-ID': sentId }), ['\\Draft']);
  await assert.rejects(provider.sendDraft(again), hasCode('ALREADY_SENT'));
});

test('a stored draft is sent as reviewed, without parts the review does not show', async (t) => {
  const { provider, outgoing, add } = fakeMailbox(t);
  const raw = `From: ${SELF}\r\nTo: a@x.test\r\nSubject: s\r\nX-Hidden: secret\r\nContent-Type: multipart/alternative; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHIDDEN\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>shown</p>\r\n--b--`;
  const draft = await provider.getDraft(add('Draft', raw));
  assert.equal(draft.body, '<p>shown</p>');
  await provider.sendDraft(draft.draftId);
  assert.doesNotMatch(outgoing[0]!.message, /secret|HIDDEN|multipart/);
  assert.ok(outgoing[0]!.message.includes(Buffer.from('<p>shown</p>').toString('base64')));
});

test('an unknown result is told apart from a refusal', async (t) => {
  const { provider, state, outgoing, folders } = fakeMailbox(t);
  const draft = await provider.createDraft({ to: ['a@x.test'], subject: 's', body: 'x' }, true);
  state.smtp = 'refused';
  await assert.rejects(() => provider.sendDraft(draft.draftId), hasCode('SMTP_ERROR'));
  state.smtp = 'unknown';
  await assert.rejects(() => provider.sendDraft(draft.draftId), hasCode('SEND_RESULT_UNKNOWN'));
  state.smtp = 'partial';
  assert.equal(outgoing.length, 1);
  assert.equal(folders.get('Draft')!.length, 1);
  // A new version is a deliberate decision and can be sent
  const again = await provider.updateDraft(draft.draftId, {}, true);
  assert.notEqual(again.contentSha256, draft.contentSha256);
  assert.equal(computeSendFingerprint(again), computeSendFingerprint(draft));
  assert.deepEqual(await provider.sendDraft(again.draftId), { rejectedRecipients: [SELF] });
});

test('saving a foreign draft unchanged does not make it another mail', async (t) => {
  const { provider, outgoing, add } = fakeMailbox(t);
  const raw = `From: alias@x.test\r\nTo: a@x.test\r\nCc: ${SELF}\r\nSubject: folded\r\n\tsubject\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nbody\r\n--b\r\nContent-Type: message/x-odd; name="f"\r\nContent-Disposition: attachment; filename*=UTF-8''a%2Fb.txt\r\n\r\nx\r\n--b\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename*=UTF-8''%3D%3FUTF-8%3FQ%3F%3D3D%3D3FUTF-8%3D3FQ%3D3Fa%3D3F%3D3D%3F%3D\r\n\r\nx\r\n--b--`;
  const draft = await provider.getDraft(add('Draft', raw));
  // Mail always goes out under the account's own address, so that is what the review shows
  assert.equal(draft.from, SELF);
  const saved = await provider.updateDraft(draft.draftId, {}, true);
  assert.notDeepEqual(saved.attachments, draft.attachments);
  assert.equal(computeSendFingerprint(saved), computeSendFingerprint(draft));
  await provider.sendDraft(saved.draftId);
  assert.match(outgoing[0]!.message, /^From: me@mail\.test\r$/m);
});

test('the copy to oneself always goes to the address of the account', async (t) => {
  const { provider, outgoing } = fakeMailbox(t);
  const draft = await provider.createDraft({ to: ['a@x.test'], cc: ['ME@mail.test'], subject: 's', body: 'x' }, true);
  // The review shows it that way too, so another spelling does not make another mail
  assert.deepEqual(draft.cc, [SELF]);
  const respelled = await provider.updateDraft(draft.draftId, { cc: ['Me@mail.test'] }, true);
  assert.equal(computeSendFingerprint(respelled), computeSendFingerprint(draft));
  await provider.sendDraft(respelled.draftId);
  assert.deepEqual(outgoing[0]!.envelope.to, ['a@x.test', SELF]);
});

test('a file name encoded many times over is decoded only so far, and then stays the same', async (t) => {
  const { provider, add } = fakeMailbox(t);
  const name = `=?UTF-8?Q?=3D?=${'?UTF-8?Q?=3D?='.repeat(500)}`;
  const raw = `From: ${SELF}\r\nTo: a@x.test\r\nCc: ${SELF}\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nbody\r\n--b\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename*=UTF-8''${encodeURIComponent(name)}\r\n\r\nx\r\n--b--`;
  const plain = await provider.getDraft(add('Draft', raw.replace(encodeURIComponent(name), encodeURIComponent('1+1=?.txt'))));
  assert.equal(plain.attachments[0]!.name, '1+1=?.txt');
  const draft = await provider.getDraft(add('Draft', raw));
  assert.match(draft.attachments[0]!.name, /^=_UTF-8/);
  const saved = await provider.updateDraft(draft.draftId, {}, true);
  assert.equal(saved.attachments[0]!.name, draft.attachments[0]!.name);
});

for (const [extensions, ignoresHeaders] of [[['UIDPLUS'], false], [['MOVE'], false], [[], false], [[], true]] as const) {
  test(`moving and drafts work with only [${extensions}]${ignoresHeaders ? ' and no search for headers' : ''}`, async (t) => {
    const { provider, folders, state, add } = fakeMailbox(t, { extensions: [...extensions] });
    state.ignoresHeaders = ignoresHeaders;
    const id = add('INBOX', mail({ Subject: 'one', 'Message-ID': '<one@x.test>' }));
    // Another copy that was there before is not mistaken for the moved message
    add('Archive', mail({ Subject: 'one', 'Message-ID': '<one@x.test>' }));
    const moved = await provider.moveMessage(id, 'archive');
    assert.equal((await provider.getMessage(moved.newMessageId, {})).subject, 'one');
    assert.deepEqual([folders.get('INBOX')!.length, folders.get('Archive')!.length], [0, 2]);
    await assert.rejects(provider.getMessage(id, {}), hasCode('MESSAGE_NOT_FOUND'));
    const back = await provider.moveMessage(moved.newMessageId, 'INBOX');
    assert.equal((await provider.getMessage(back.newMessageId, {})).subject, 'one');

    const draft = await provider.createDraft({ to: ['a@x.test'], subject: 's', body: 'b', bodyType: 'text' }, false);
    const updated = await provider.updateDraft(draft.draftId, { body: 'c' }, false);
    assert.equal(folders.get('Draft')!.length, 1);
    await provider.sendDraft(updated.draftId);
    assert.deepEqual([folders.get('Draft')!.length, folders.get('Sent')!.length, folders.get('Trash')!.length], [0, 1, 2]);
    // Without a Message-ID the new ID is unknown, which is no failure
    const nameless = await provider.moveMessage(add('INBOX', mail({ Subject: 'two' })), 'archive');
    assert.equal(nameless.newMessageId === '', !extensions.some((name) => name === 'UIDPLUS'));
  });
}

test('without MOVE and UIDPLUS, messages that another program has marked as deleted stay', async (t) => {
  const { provider, folders, add } = fakeMailbox(t, { extensions: [] });
  add('INBOX', mail({ Subject: 'marked' }), ['\\Deleted']);
  const id = add('INBOX', mail({ Subject: 'one', 'Message-ID': '<one@x.test>' }));
  const moved = await provider.moveMessage(id, 'archive');
  assert.equal((await provider.getMessage(moved.newMessageId, {})).subject, 'one');
  assert.deepEqual(folders.get('INBOX')!.map((m) => m.flags.has('\\Deleted')), [true, true]);
  // What stays behind counts as gone
  await assert.rejects(provider.getMessage(id, {}), hasCode('MESSAGE_NOT_FOUND'));
});

test('a draft that was saved but not found is not reported as unsaved', async (t) => {
  const { provider, folders, state } = fakeMailbox(t, { extensions: [] });
  state.refuseAll = true;
  await assert.rejects(provider.createDraft({ to: ['a@x.test'], subject: 's', body: 'b', bodyType: 'text' }, false), hasCode('DRAFT_SAVED_UNREAD'));
  assert.equal(folders.get('Draft')!.length, 1);
});

test('a move whose cleaning up fails is still a move', async (t) => {
  const { provider, folders, state, add } = fakeMailbox(t, { extensions: [] });
  const id = add('INBOX', mail({ Subject: 'one', 'Message-ID': '<one@x.test>' }));
  state.refuseSearch = true;
  const moved = await provider.moveMessage(id, 'archive');
  assert.equal((await provider.getMessage(moved.newMessageId, {})).subject, 'one');
  await assert.rejects(provider.getMessage(id, {}), hasCode('MESSAGE_NOT_FOUND'));
});

test('nothing is expunged after an incomplete search', async (t) => {
  const { provider, folders, state, add } = fakeMailbox(t, { extensions: [] });
  const id = add('INBOX', mail({ Subject: 'one' }));
  state.limitSearch = true;
  await provider.moveMessage(id, 'archive');
  assert.deepEqual([folders.get('INBOX')!.length, folders.get('Archive')!.length], [1, 1]);
});

test('a server that only knows IMAP4rev2 moves by itself', async (t) => {
  const { provider, folders, state, add } = fakeMailbox(t, { extensions: ['IMAP4rev2'] });
  const id = add('INBOX', mail({ Subject: 'one' }));
  state.refuseFlags = true;
  await provider.moveMessage(id, 'archive');
  assert.deepEqual([folders.get('INBOX')!.length, folders.get('Archive')!.length], [0, 1]);
});

test('a copy whose original cannot be removed is reported', async (t) => {
  const { provider, folders, state, add } = fakeMailbox(t, { extensions: ['UIDPLUS'] });
  const id = add('INBOX', mail({ Subject: 'one' }));
  state.refuseFlags = true;
  await assert.rejects(provider.moveMessage(id, 'archive'), hasCode('MOVE_INCOMPLETE'));
  assert.equal(folders.get('INBOX')!.length, 1);
  // Nothing is removed if there is no copy
  Object.assign(state, { refuseFlags: false, refuseMoves: true });
  await assert.rejects(provider.moveMessage(id, 'archive'), hasCode('IMAP_ERROR'));
  assert.equal(folders.get('INBOX')![0]!.flags.has('\\Deleted'), false);
});

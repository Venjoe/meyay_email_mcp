import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { GraphMailProvider } from '../src/providers/graph-provider.js';
import type { AccountConfig } from '../src/types.js';

const BASE = 'https://graph.test/v1.0';

function makeProvider(alias = 'work') {
  const account: AccountConfig = {
    alias,
    email: `owner@${alias}.example`,
    displayName: 'Owner',
    provider: 'graph_app_cert',
    tenantId: 't',
    clientId: 'c',
    certThumbprint: 'th',
    privateKeyPath: '/dev/null',
    autoCcSelf: true,
    dailySendLimit: 5,
    enabled: true,
  };
  return new GraphMailProvider(
    account,
    { getAccessToken: async () => 'token', checkReadiness: () => ({ ok: true, detail: 'ok' }) },
    { graphBaseUrl: BASE, defaultMaxChars: 1000, retryBaseDelayMs: 1 }
  );
}

/** Stubs fetch; `route` receives "METHOD /path-after-mailbox" and the full URL. */
function stubGraph(t: TestContext, route: (key: string, url: URL) => unknown) {
  const calls: Array<{ key: string; url: URL }> = [];
  t.mock.method(globalThis, 'fetch', async (input: string, init?: RequestInit) => {
    const url = new URL(input);
    const key = `${init?.method ?? 'GET'} ${url.pathname.replace(/^\/v1\.0\/users\/[^/]+/, '')}`;
    calls.push({ key, url });
    const result = route(key, url);
    if (result instanceof Response) return result;
    if (result === undefined) return new Response('not found', { status: 404 });
    return Response.json(result);
  });
  return calls;
}

const hasCode = (code: string) => (err: unknown) => (err as { code?: string }).code === code;

test('pagination cursors are bound to the issuing mailbox and keep the recipient filter', async (t) => {
  const row = (id: string, to: string) => ({ id, toRecipients: [{ emailAddress: { address: to } }] });
  const calls = stubGraph(t, (_key, url) =>
    url.searchParams.has('$skip')
      ? { value: [row('3', 'other@x.com'), row('4', 'me@x.com')] }
      : {
          value: [row('1', 'me@x.com'), row('2', 'other@x.com')],
          '@odata.nextLink': `${BASE}/users/owner%40work.example/mailFolders/inbox/messages?$skip=2`,
        }
  );
  const provider = makeProvider();
  const first = await provider.listMessages({ to: 'me@' });
  assert.deepEqual(first.messages.map((m) => m.id), ['1']);
  const second = await provider.listMessages({ cursor: first.nextCursor! });
  assert.deepEqual(second.messages.map((m) => m.id), ['4']);
  assert.equal(second.nextCursor, null);

  const before = calls.length;
  const tampered = `${Buffer.from(JSON.stringify({ account: 'work', url: `${BASE}/users/ceo/messages` })).toString('base64url')}.${first.nextCursor!.split('.')[1]}`;
  for (const cursor of [`${BASE}/users/ceo%40work.example/messages`, tampered, 'garbage']) {
    await assert.rejects(() => provider.listMessages({ cursor }), hasCode('INVALID_CURSOR'));
  }
  await assert.rejects(() => makeProvider('hotmail').listMessages({ cursor: first.nextCursor! }), hasCode('INVALID_CURSOR'));
  assert.equal(calls.length, before);
});

test('filters are normalized and lead with receivedDateTime', async (t) => {
  const calls = stubGraph(t, () => ({ value: [] }));
  const provider = makeProvider();
  const filterOf = async (filter: Parameters<typeof provider.listMessages>[0]) => {
    await provider.listMessages(filter);
    return calls.at(-1)!.url.searchParams.get('$filter');
  };
  assert.equal(await filterOf({}), null);
  assert.equal(await filterOf({ unreadOnly: true }), 'receivedDateTime ge 1900-01-01T00:00:00Z and isRead eq false');
  assert.equal(
    await filterOf({ since: '2026-12-01T00:00:00+08:00', before: '2026-12-02', from: "o'x" }),
    "receivedDateTime ge 2026-11-30T16:00:00.000Z and receivedDateTime le 2026-12-02T00:00:00.000Z and contains(from/emailAddress/address,'o''x')"
  );
  assert.match((await filterOf({ since: '2026-12-01T08:00' }))!, /2026-12-01T08:00:00\.000Z$/);
  for (const since of ['2026-12-01T00:00:00Z or isRead eq false', 'yesterday', '2026-13-01']) {
    await assert.rejects(() => provider.listMessages({ since }), hasCode('INVALID_TIMESTAMP'));
  }
});

test('listFolders follows pages and child folders', async (t) => {
  stubGraph(t, (key, url) => {
    if (key === 'GET /mailFolders') {
      return url.searchParams.has('$skip')
        ? { value: [{ id: 'b' }] }
        : {
            value: [{ id: 'a', childFolderCount: 1 }],
            '@odata.nextLink': `${BASE}/users/owner%40work.example/mailFolders?$skip=1`,
          };
    }
    if (key === 'GET /mailFolders/a/childFolders') return { value: [{ id: 'a1', parentFolderId: 'a', childFolderCount: 1 }] };
    if (key === 'GET /mailFolders/a1/childFolders') return { value: [{ id: 'a2', parentFolderId: 'a1' }] };
    if (key === 'GET /mailFolders/junkemail') return { id: 'b' };
    return undefined;
  });
  const folders = await makeProvider().listFolders();
  assert.deepEqual(folders.map((f) => f.id), ['a', 'b', 'a1', 'a2']);
  assert.equal(folders[1]!.alias, 'junk');
});

test('classifyDestination resolves IDs and nesting, and fails closed', async (t) => {
  const tree: Record<string, { id: string; parentFolderId?: string }> = {
    junkemail: { id: 'J', parentFolderId: 'R' },
    deleteditems: { id: 'D', parentFolderId: 'R' },
    msgfolderroot: { id: 'R', parentFolderId: 'STORE' },
    J: { id: 'J', parentFolderId: 'R' },
    'J=': { id: 'J', parentFolderId: 'R' },
    D: { id: 'D', parentFolderId: 'R' },
    D1: { id: 'D1', parentFolderId: 'D' },
    D2: { id: 'D2', parentFolderId: 'D1' },
    P: { id: 'P', parentFolderId: 'R' },
    P1: { id: 'P1', parentFolderId: 'P' },
    recoverableitemsdeletions: { id: 'X', parentFolderId: 'STORE' },
    STORE: { id: 'STORE' },
  };
  let down = false;
  stubGraph(t, (key) => (down ? undefined : tree[decodeURIComponent(key.split('/').at(-1)!)]));
  const provider = makeProvider();
  const expected = { junk: 'junk', trash: 'trash', archive: 'other', J: 'junk', 'J=': 'junk', D: 'trash', D2: 'trash', P: 'other', P1: 'other' };
  for (const [folder, cls] of Object.entries(expected)) {
    assert.equal(await provider.classifyDestination(folder), cls, folder);
  }
  await assert.rejects(() => provider.classifyDestination('recoverableitemsdeletions'), hasCode('INVALID_DESTINATION'));
  down = true;
  await assert.rejects(() => makeProvider().classifyDestination('J'), hasCode('GRAPH_API_ERROR'));
});

test('getAttachment checks size before download, supports items, and rejects links', async (t) => {
  const meta: Record<string, object> = {
    big: { id: 'big', name: 'big.bin', size: 5000 },
    liar: { id: 'liar', name: 'liar.bin', size: 1 },
    file: { '@odata.type': '#microsoft.graph.fileAttachment', id: 'file', name: 'a.txt', contentType: 'text/plain', size: 5 },
    item: { '@odata.type': '#microsoft.graph.itemAttachment', id: 'item', name: 'Fwd', contentType: null, size: 9 },
    link: { '@odata.type': '#microsoft.graph.referenceAttachment', id: 'link', name: 'Doc', size: 1 },
  };
  const calls = stubGraph(t, (key) => {
    const [id, tail] = key.split('/attachments/')[1]!.split('/');
    if (tail === '$value') return new Response(id === 'liar' ? 'x'.repeat(500) : 'hello');
    return meta[id!];
  });
  const provider = makeProvider();
  await assert.rejects(() => provider.getAttachment('m', 'big', 100), hasCode('ATTACHMENT_TOO_LARGE'));
  await assert.rejects(() => provider.getAttachment('m', 'link', 100), hasCode('ATTACHMENT_TYPE_UNSUPPORTED'));
  assert.ok(!calls.some((c) => c.key.endsWith('$value')));
  await assert.rejects(() => provider.getAttachment('m', 'liar', 100), hasCode('ATTACHMENT_TOO_LARGE'));

  const file = await provider.getAttachment('m', 'file', 100);
  assert.equal(Buffer.from(file.contentBytesBase64, 'base64').toString(), 'hello');
  const item = await provider.getAttachment('m', 'item', 100);
  assert.equal(item.contentType, 'message/rfc822');
  assert.notEqual(item.contentBytesBase64, '');
});

test('created draft hash matches getDraft and changes with attachments', async (t) => {
  // POST echoes text, GET returns Exchange's HTML rendition
  let attachments: object[] = [];
  stubGraph(t, (key) =>
    key.startsWith('POST')
      ? { id: 'd1', isDraft: true, subject: 'S', body: { contentType: 'text', content: 'hi' } }
      : { id: 'd1', isDraft: true, subject: 'S', body: { contentType: 'html', content: '<p>hi</p>' }, attachments }
  );
  const provider = makeProvider();
  const created = await provider.createDraft({ to: ['a@x.com'], subject: 'S', body: 'hi' }, true);
  assert.equal(created.autoCcApplied, true);
  assert.equal(created.contentSha256, (await provider.getDraft('d1')).contentSha256);

  attachments = [{ id: 'a1', name: 'secret.pdf', contentType: 'application/pdf', size: 10 }];
  const withFile = await provider.getDraft('d1');
  assert.equal(withFile.attachments[0]!.name, 'secret.pdf');
  assert.notEqual(withFile.contentSha256, created.contentSha256);

  attachments = [{ id: 'a2', name: 'secret.pdf', contentType: 'application/pdf', size: 10 }];
  assert.notEqual((await provider.getDraft('d1')).contentSha256, withFile.contentSha256);
});

function captureLogs(t: TestContext) {
  const lines: string[] = [];
  t.mock.method(console, 'error', (line: string) => void lines.push(line));
  return lines;
}

const graphError = (status: number, headers: Record<string, string> = {}) =>
  Response.json({ error: { code: 'SomeGraphCode', message: 'secret detail' } }, { status, headers });

test('reads retry transient failures and log them without mailbox data', async (t) => {
  const logs = captureLogs(t);
  let n = 0;
  const calls = stubGraph(t, () => {
    n += 1;
    if (n === 1) return graphError(503, { 'request-id': 'req-1' });
    if (n === 2) throw new TypeError('fetch failed', { cause: { code: 'ECONNRESET' } });
    return { value: [] };
  });
  await makeProvider().listMessages({ folder: 'AAMkPrivateFolderId', query: 'private words' });
  assert.equal(calls.length, 3);
  const [first, second] = logs.map((l) => JSON.parse(l));
  assert.deepEqual(first, {
    event: 'graph_request_failed',
    account: 'work',
    method: 'GET',
    path: '/mailFolders/:id/messages',
    status: 503,
    graphCode: 'SomeGraphCode',
    requestId: 'req-1',
    attempt: 1,
    willRetry: true,
  });
  assert.equal(second.networkError, 'ECONNRESET');
  assert.equal(second.attempt, 2);
  assert.doesNotMatch(logs.join(), /AAMk|private|secret|owner/i);
});

test('read retries are limited and skip permanent errors and long Retry-After', async (t) => {
  const logs = captureLogs(t);
  let respond = () => graphError(503);
  const calls = stubGraph(t, () => respond());
  const attempts = async () => {
    const before = calls.length;
    await assert.rejects(() => makeProvider().listMessages({}), hasCode('GRAPH_API_ERROR'));
    return calls.length - before;
  };
  assert.equal(await attempts(), 3);
  assert.equal(JSON.parse(logs.at(-1)!).willRetry, false);
  respond = () => graphError(403);
  assert.equal(await attempts(), 1);
  respond = () => graphError(429, { 'retry-after': '60' });
  assert.equal(await attempts(), 1);
  respond = () => graphError(429, { 'retry-after': '0' });
  assert.equal(await attempts(), 3);
});

test('writes and sends are never retried', async (t) => {
  const logs = captureLogs(t);
  let fail = (): Response => graphError(503);
  const calls = stubGraph(t, (key) => (key.startsWith('GET') ? { id: 'm', parentFolderId: 'f', isDraft: true } : fail()));
  const provider = makeProvider();
  const writes = () => calls.filter((c) => !c.key.startsWith('GET')).length;
  const run = async () => {
    await assert.rejects(() => provider.sendDraft('d'));
    await assert.rejects(() => provider.moveMessage('m', 'archive'));
    await assert.rejects(() => provider.deleteDraft('d'));
  };
  await run();
  assert.equal(writes(), 3);
  fail = () => {
    throw new TypeError('fetch failed');
  };
  await run();
  assert.equal(writes(), 6);
  assert.ok(logs.every((l) => JSON.parse(l).willRetry === false));
});

test('attachment downloads retry transient failures', async (t) => {
  captureLogs(t);
  let n = 0;
  stubGraph(t, (key) => {
    if (!key.endsWith('/$value')) return { id: 'a', name: 'a.txt', size: 2 };
    n += 1;
    return n === 1 ? graphError(502) : new Response('hi');
  });
  assert.equal((await makeProvider().getAttachment('m', 'a', 10)).size, 2);
  assert.equal(n, 2);
});

/** A response whose body breaks off after the headers and some data arrived. */
const brokenBody = () =>
  new Response(
    new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"val'));
        controller.error(Object.assign(new TypeError('terminated'), { cause: { code: 'UND_ERR_SOCKET' } }));
      },
    })
  );

test('a connection lost while a body is read is logged and retried for reads only', async (t) => {
  const logs = captureLogs(t);
  let n = 0;
  const calls = stubGraph(t, (key) => {
    n += 1;
    if (key.startsWith('POST') || n === 1) return brokenBody();
    return key.endsWith('$value') ? (n === 3 ? brokenBody() : new Response('abc')) : { id: 'a', name: 'f', size: 3, value: [] };
  });
  await makeProvider().listMessages({});
  assert.equal(calls.length, 2);
  assert.equal(JSON.parse(logs[0]!).networkError, 'UND_ERR_SOCKET');
  n = 1;
  const file = await makeProvider().getAttachment('m', 'a', 100);
  assert.equal(Buffer.from(file.contentBytesBase64, 'base64').toString(), 'abc');
  const before = calls.length;
  await assert.rejects(() => makeProvider().createDraft({ to: ['a@x.com'], subject: 's', body: 'b' }, true));
  assert.equal(calls.length, before + 1);
});

test('a connection lost while an error body is read keeps the status and is retried for reads only', async (t) => {
  const logs = captureLogs(t);
  let n = 0;
  const broken = () => new Response(brokenBody().body, { status: 400 });
  const calls = stubGraph(t, () => (++n === 1 ? broken() : { value: [] }));
  await makeProvider().listMessages({});
  assert.equal(calls.length, 2);
  const entry = JSON.parse(logs[0]!);
  assert.deepEqual([entry.status, entry.networkError, entry.willRetry], [400, 'UND_ERR_SOCKET', true]);
  n = 0;
  await assert.rejects(
    () => makeProvider().sendDraft('d'),
    (err: { code?: string; statusCode?: number }) => err.code === 'GRAPH_API_ERROR' && err.statusCode === 400
  );
  assert.equal(calls.length, 3);
});

test('a finished send holds its slot until the response is read, and a broken body does not undo it', async (t) => {
  captureLogs(t);
  let consumed = false;
  stubGraph(t, () =>
    new Response(
      new ReadableStream({
        async pull(controller) {
          await new Promise((r) => setTimeout(r, 10));
          consumed = true;
          controller.close();
        },
      }, { highWaterMark: 0 }),
      { status: 202 }
    )
  );
  await makeProvider().sendDraft('d');
  assert.equal(consumed, true);
  t.mock.restoreAll();
  captureLogs(t);
  const calls = stubGraph(t, brokenBody);
  await makeProvider().sendDraft('d');
  assert.equal(calls.length, 1);
});

test('each mailbox has at most 4 Graph requests open, including while bodies are read', async (t) => {
  captureLogs(t);
  const open = new Map<string, number>();
  const peak = new Map<string, number>();
  let failures = 6;
  t.mock.method(globalThis, 'fetch', async (input: string) => {
    const mailbox = new URL(input).pathname.split('/')[3]!;
    open.set(mailbox, (open.get(mailbox) ?? 0) + 1);
    peak.set(mailbox, Math.max(peak.get(mailbox) ?? 0, open.get(mailbox)!));
    const close = () => open.set(mailbox, open.get(mailbox)! - 1);
    await new Promise((resolve) => setTimeout(resolve, 2));
    if (failures > 0) {
      failures -= 1;
      close();
      if (failures % 2) throw new TypeError('fetch failed');
      return graphError(404);
    }
    const body = new ReadableStream({
      async start(controller) {
        await new Promise((resolve) => setTimeout(resolve, 2));
        controller.enqueue(new TextEncoder().encode('{"id":"x","size":1,"value":[]}'));
        close();
        controller.close();
      },
    });
    return new Response(body);
  });
  const load = (provider: ReturnType<typeof makeProvider>) =>
    Promise.allSettled([
      provider.listFolders(),
      provider.listMessages({}),
      ...Array.from({ length: 6 }, (_, i) => provider.getAttachment('m', String(i), 100)),
    ]);
  const [work, other] = [makeProvider(), makeProvider('hotmail')];
  await Promise.all([load(work), load(other)]);
  assert.deepEqual([...peak.values()], [4, 4]);
  // Failed requests must give their slot back
  assert.ok((await load(work)).every((r) => r.status === 'fulfilled'));
});

test('getMessage lists attachments from every page', async (t) => {
  const file = (id: string) => ({ id, name: id, contentType: 'text/plain', size: 1 });
  stubGraph(t, (_key, url) =>
    url.searchParams.has('$skiptoken')
      ? { value: [file('a2')] }
      : { id: 'm', attachments: [file('a1')], 'attachments@odata.nextLink': `${BASE}/users/x/messages/m/attachments?$skiptoken=2` }
  );
  assert.deepEqual((await makeProvider().getMessage('m')).attachments.map((a) => a.id), ['a1', 'a2']);
});

test('a draft shows its real sender, and a different sender changes the hash', async (t) => {
  let from: object | undefined;
  const calls = stubGraph(t, () => ({ id: 'd', isDraft: true, subject: 'S', body: { contentType: 'text', content: 'x' }, from }));
  const provider = makeProvider();
  const plain = await provider.getDraft('d');
  assert.equal(plain.from, 'owner@work.example');
  assert.match(calls[0]!.url.searchParams.get('$select')!, /(^|,)from(,|$)/);
  from = { emailAddress: { address: 'Owner@Work.example' } };
  assert.equal((await provider.getDraft('d')).contentSha256, plain.contentSha256);
  from = { emailAddress: { address: 'boss@work.example' } };
  const other = await provider.getDraft('d');
  assert.equal(other.from, 'boss@work.example');
  assert.notEqual(other.contentSha256, plain.contentSha256);
});

test('an unconfirmed send is reported as unknown, a certain failure is not', async (t) => {
  captureLogs(t);
  const lost = (code: string) => (): Response => {
    throw new TypeError('fetch failed', { cause: { code } });
  };
  let answer = lost('UND_ERR_SOCKET');
  stubGraph(t, () => answer());
  const provider = makeProvider();
  await assert.rejects(() => provider.sendDraft('d'), hasCode('SEND_RESULT_UNKNOWN'));
  // The server may have acted before it, or a gateway in front of it, reported an error
  answer = () => graphError(504);
  await assert.rejects(() => provider.sendDraft('d'), hasCode('SEND_RESULT_UNKNOWN'));

  // Refused, or never connected: certainly not sent
  const notConnected = ['ECONNREFUSED', 'ENOTFOUND', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'CERT_HAS_EXPIRED', 'INVALID_CA', 'CERT_SIGNATURE_FAILURE', 'HOSTNAME_MISMATCH', 'ERR_TLS_CERT_ALTNAME_INVALID'];
  for (const failure of [() => graphError(403), () => graphError(429), ...notConnected.map(lost)]) {
    answer = failure;
    await assert.rejects(() => provider.sendDraft('d'), hasCode('GRAPH_API_ERROR'));
  }
});

test('a draft shows where replies go, and that is part of the hash', async (t) => {
  let replyTo: object[] = [];
  stubGraph(t, () => ({ id: 'd', isDraft: true, body: { contentType: 'text', content: 'x' }, replyTo }));
  const plain = await makeProvider().getDraft('d');
  assert.equal(plain.replyTo, undefined);
  replyTo = [{ emailAddress: { address: 'other@x.test' } }];
  const redirected = await makeProvider().getDraft('d');
  assert.deepEqual(redirected.replyTo, ['other@x.test']);
  assert.notEqual(redirected.contentSha256, plain.contentSha256);
  // Only the domain is certain to ignore case
  replyTo = [{ emailAddress: { address: 'Other@x.test' } }];
  assert.notEqual((await makeProvider().getDraft('d')).contentSha256, redirected.contentSha256);
  replyTo = [{ emailAddress: { address: 'other@X.test' } }];
  assert.equal((await makeProvider().getDraft('d')).contentSha256, redirected.contentSha256);
});

test('a message that is gone is reported as on IMAP accounts, other 404 errors are not', async (t) => {
  const logs = captureLogs(t);
  let code = 'ErrorItemNotFound';
  stubGraph(t, () => Response.json({ error: { code, message: 'gone' } }, { status: 404 }));
  const provider = makeProvider();
  const calls = [
    () => provider.getMessage('m', {}),
    () => provider.updateMessage('m', { isRead: true }),
    () => provider.moveMessage('m', 'archive'),
    () => provider.createReplyDraft({ messageId: 'm', comment: 'x' }, false),
    () => provider.createForwardDraft({ messageId: 'm', to: ['a@x.test'] }, false),
    () => provider.getDraft('m'),
    () => provider.deleteDraft('m'),
    () => provider.sendDraft('m'),
  ];
  for (const call of calls) {
    await assert.rejects(call, (err: { code?: string; statusCode?: number }) => {
      assert.deepEqual([err.code, err.statusCode], ['MESSAGE_NOT_FOUND', 404], String(call));
      return true;
    });
  }
  assert.ok(logs.length >= calls.length);
  // The attachment may be what is missing
  await assert.rejects(() => provider.getAttachment('m', 'a', 100), hasCode('GRAPH_API_ERROR'));
  code = 'MailboxNotEnabledForRESTAPI';
  await assert.rejects(() => provider.getDraft('m'), hasCode('GRAPH_API_ERROR'));
});

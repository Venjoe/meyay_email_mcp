import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test, { type TestContext } from 'node:test';
import { createCertificate, thumbprint } from '../src/auth/certificate.js';
import { EncryptedCredentialStore } from '../src/auth/crypto-store.js';
import { describeRefusal } from '../src/auth/oauth-sign-in.js';
import { GraphAppCertTokenProvider } from '../src/auth/graph-auth.js';
import { AccountStore } from '../src/db/account-store.js';
import { AdminStore } from '../src/db/admin-store.js';
import { AuditStore } from '../src/db/audit-store.js';
import { openDatabase } from '../src/db/database.js';
import { createHttpApp } from '../src/http/app.js';
import { createConnection } from '../src/providers/create.js';
import { ImapOAuthTokenProvider } from '../src/auth/stored-tokens.js';
import { ImapSession, signInServers } from '../src/providers/imap-session.js';
import { AccountAdmin } from '../src/services/account-admin.js';
import { AccountRegistry } from '../src/services/account-registry.js';
import { SignIns } from '../src/services/sign-in.js';
import { AppError, type AccountConfig, type GraphAppCertAccountConfig, type ImapPasswordAccountConfig } from '../src/types.js';

const GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.modify';
const SECRET = 'abcdefghijklmnop';

type Reply = Record<string, any>;

/** The real console on a real port. Only the mail services on the internet are replaced. */
async function setup(t: TestContext) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-sign-'));
  const db = openDatabase(path.join(dir, 'email-mcp.db'));
  const accounts = new AccountStore(db);
  const auditStore = new AuditStore(db);
  const adminStore = new AdminStore(db);
  const credentials = new EncryptedCredentialStore(path.join(dir, 'credentials.enc'), crypto.randomBytes(32).toString('base64'));
  const accountAdmin = (actor: string) =>
    new AccountAdmin({ accounts, audit: auditStore, credentials, actor, lockPath: path.join(dir, 'email-mcp.db') });
  const mailbox = { ok: true, opened: [] as AccountConfig[] };
  const connect = (account: AccountConfig) => ({
    ...createConnection(account, credentials, { gmailBaseUrl: 'https://g.test', graphBaseUrl: 'https://m.test', defaultMaxMessageChars: 1000 }),
    provider: { healthCheck: async () => (mailbox.opened.push(account), { ok: mailbox.ok, detail: 'AADSTS700027' }) } as never,
  });
  /** What the mail servers were given, and whether they accept it. */
  const mailServers = { accept: true, checksAddress: true, tokens: [] as string[] };
  const signIns = new SignIns({
    accounts, audit: auditStore, credentials, accountAdmin, connect,
    checksAddress: async () => mailServers.checksAddress,
    verifyMail: async (account, { password }, accessToken) => {
      if (account.provider === 'imap_oauth') {
        mailServers.tokens.push(accessToken!);
        if (mailServers.accept) return;
      }
      if (password !== SECRET) throw new AppError('MAIL_AUTH_FAILED', 'refused', 502);
    },
  });
  adminStore.setAdminPassword('admin', 'LongEnough#1', { mustChangePassword: false, revokeSessions: false });
  const app = createHttpApp({
    authenticator: null as never, mailService: null as never, allowedCorsOrigins: [], readinessCheck: () => ({ ok: true, accounts: [] }),
    admin: {
      enabled: true, adminStore, auditStore, accounts: new AccountRegistry(accounts, connect), accountAdmin, signIns,
      defaultBindIp: '127.0.0.1', defaultPort: 3840, sessionTtlHours: 1,
    },
  });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    db.close();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const realFetch = globalThis.fetch;
  let headers: Record<string, string> = { 'Content-Type': 'application/json' };
  const call = async (method: string, url: string, body?: object): Promise<Reply> => {
    const res = await realFetch(`${origin}/admin/api${url}`, { method, headers, body: body && JSON.stringify(body) });
    return { status: res.status, cookie: res.headers.get('set-cookie'), body: (await res.json()) as Reply };
  };
  const login = async () => {
    const res = await call('POST', '/auth/login', { username: 'admin', password: 'LongEnough#1' });
    headers = { ...headers, Cookie: res.cookie.split(';')[0], 'X-CSRF-Token': res.body.csrfToken };
  };
  await login();
  const version = (alias: string) => accounts.getStored(alias).version;
  const actions = () => auditStore.list({ account: 'admin', limit: 50 }).filter((log) => log.action === 'admin_store_sign_in');
  return { dir, accounts, adminStore, mailServers, credentials, signIns, mailbox, origin, realFetch, call, version, actions, accountAdmin };
}

const settled = async (call: () => Promise<Reply>) => {
  for (let i = 0; i < 200; i += 1) {
    const { body } = await call();
    if (!['waiting', 'checking'].includes(body.status)) return body;
    await new Promise((resolve) => setImmediate(resolve));
  }
  return assert.fail('The sign-in did not end.');
};

test('an app password is stored only after it worked, and appears nowhere', async (t) => {
  const { call, accounts, credentials, version, actions, dir, origin, realFetch, signIns } = await setup(t);
  const logged = t.mock.method(console, 'error', () => {});
  const settings = { email: 'me@x.test', imapHost: 'imap.x.test', smtpHost: 'smtp.x.test' };
  const add = (password?: string) => call('POST', '/accounts', { alias: 'work', provider: 'imap_password', settings, password });
  assert.equal((await add()).body.code, 'MISSING_PASSWORD');
  assert.equal((await add('wrong')).body.code, 'MAIL_AUTH_FAILED');
  assert.deepEqual([accounts.list().length, credentials.has('work')], [0, false]);
  const added = await add('abcd efgh ijkl mnop');
  assert.equal(added.status, 201);
  const { updatedAt, ...stored } = (await credentials.get('work'))!;
  assert.deepEqual(stored, { password: SECRET, servers: 'imap.x.test:993 smtp.x.test:465', accountHint: 'me@x.test' });

  assert.equal((await call('POST', '/accounts/work/password', { version: version('work'), password: 'wrong' })).status, 502);
  assert.equal((await credentials.get('work'))!.password, SECRET);
  assert.equal((await call('POST', '/accounts/work/password', { version: '0.0', password: SECRET })).body.code, 'ACCOUNT_CHANGED');
  assert.equal((await call('POST', '/accounts/work/password', { version: version('work'), password: SECRET })).status, 200);
  assert.deepEqual(actions().map((log) => log.status).reverse(), ['error', 'error', 'ok', 'error', 'ok']);

  // Nothing is left behind if the password cannot be saved
  const file = path.join(dir, 'credentials.enc');
  const intact = fs.readFileSync(file);
  const second = () => call('POST', '/accounts', { alias: 'second', provider: 'imap_password', settings: { ...settings, email: 'b@x.test' }, password: SECRET });
  fs.writeFileSync(file, '{}');
  assert.equal((await second()).status, 500);
  fs.writeFileSync(file, intact);
  const failing = t.mock.method(fs, 'renameSync', () => { throw new Error('disk full'); });
  assert.equal((await second()).status, 500);
  failing.mock.restore();
  assert.deepEqual(accounts.list().map((a) => a.alias), ['work']);
  // The name is taken while the password is being checked
  const input = { ...settings, alias: 'late', provider: 'imap_password', email: 'work@x.test' };
  const taken = signIns.addWithPassword(input, SECRET, { actor: 'test', isAllowed: () => true });
  accounts.add({ ...accounts.get('work'), alias: 'late', email: 'c@x.test', credentialKey: 'other', enabled: false });
  await assert.rejects(taken);
  assert.equal(credentials.has('late'), false);
  accounts.remove('late');

  // A broken request, of which the parser quotes a part
  const broken = await realFetch(`${origin}/admin/api/accounts`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: `{"password": ${SECRET}` });
  assert.equal(broken.status, 400);
  const seen = [await broken.text(), JSON.stringify((await call('GET', '/accounts')).body), JSON.stringify((await call('GET', '/audit')).body),
    JSON.stringify(logged.mock.calls.map((c) => c.arguments)), JSON.stringify(added.body)];
  for (const file of fs.readdirSync(dir)) seen.push(fs.readFileSync(path.join(dir, file), 'latin1'));
  assert.ok(seen.every((text) => !text.includes(SECRET)));
  // Each attempt reaches a mail server, so they are limited
  const attempts = await Promise.all(Array.from({ length: 10 }, () => add('wrong')));
  assert.ok(attempts.some((res) => res.body.code === 'TOO_MANY_SIGN_INS'));
});

test('closing the dialog while the password is checked adds nothing', async (t) => {
  const { accounts, credentials, signIns, origin, realFetch, call } = await setup(t);
  let checking!: () => void;
  let finish!: () => void;
  const isChecking = new Promise<void>((resolve) => (checking = resolve));
  const ended = new Promise<unknown>((resolve) => {
    const add = signIns.addWithPassword.bind(signIns);
    signIns.addWithPassword = async (input, password, operator) => {
      checking();
      await new Promise<void>((done) => (finish = done));
      const result = add(input, password, operator);
      result.then(resolve, resolve);
      return result;
    };
  });
  const session = await call('POST', '/auth/login', { username: 'admin', password: 'LongEnough#1' });
  const abort = new AbortController();
  const adding = realFetch(`${origin}/admin/api/accounts`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: session.cookie.split(';')[0], 'X-CSRF-Token': session.body.csrfToken },
    body: JSON.stringify({ alias: 'work', provider: 'imap_password', settings: { email: 'a@x.test', imapHost: 'i.test', smtpHost: 's.test' }, password: SECRET }),
    signal: abort.signal,
  });
  await isChecking;
  abort.abort();
  await assert.rejects(adding);
  // The server needs a moment to notice
  await new Promise((resolve) => setTimeout(resolve, 200));
  finish();
  assert.equal(((await ended) as AppError).code, 'SESSION_EXPIRED');
  assert.deepEqual([accounts.list().length, credentials.has('work')], [0, false]);
});

test('a refused app password is marked, until it works or another one is entered', async (t) => {
  const { credentials, accounts, accountAdmin } = await setup(t);
  const account = accountAdmin('test').add({ alias: 'work', provider: 'imap_password', email: 'w@x.test', imapHost: '127.0.0.1', smtpHost: 'x.test' }) as ImapPasswordAccountConfig;
  assert.equal(accounts.list().length, 1);
  await credentials.set('work', { password: 'p', accountHint: 'w@x.test', updatedAt: '' });
  const session = new ImapSession(account, credentials) as unknown as { login(): Promise<object>; mark(login: object, server: string, refused: boolean): Promise<void> };
  const login = await session.login();
  await session.mark(login, 'smtp', true);
  assert.ok((await credentials.get('work'))!.refusedAt);
  // Reading mail still works, but sending does not
  await session.mark(login, 'imap', false);
  assert.ok((await credentials.get('work'))!.refusedAt);
  await session.mark(login, 'smtp', false);
  assert.equal((await credentials.get('work'))!.refusedAt, undefined);
  await credentials.set('work', { password: 'new', accountHint: 'w@x.test', updatedAt: '' });
  await session.mark(login, 'imap', true);
  assert.equal((await credentials.get('work'))!.refusedAt, undefined);
});

test('Microsoft: the page shows a code, and only the right mailbox is stored', async (t) => {
  const { call, credentials, version, accountAdmin, adminStore, signIns } = await setup(t);
  accountAdmin('test').add({ alias: 'hot', provider: 'graph_delegated_oauth', email: 'me@hotmail.test', clientId: 'app' });
  const realTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', ((fn: () => void, ms: number, ...args: []) => realTimeout(fn, Math.min(ms, 5), ...args)) as never);
  let mail = 'other@hotmail.test';
  let polls: Array<() => Response> = [];
  let onPoll = () => {};
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    if (url.endsWith('/consumers/oauth2/v2.0/devicecode')) {
      assert.match(String(init.body), /client_id=app&scope=offline_access/);
      return Response.json({ user_code: 'ABCD-1234', device_code: 'dev', verification_uri: 'https://www.microsoft.com/link', interval: 5, expires_in: 900 });
    }
    if (url.endsWith('/token')) {
      onPoll();
      return (polls.shift() ?? (() => Response.json({ access_token: 'at', refresh_token: 'rt' })))();
    }
    return Response.json({ mail, userPrincipalName: null });
  });
  const start = async () => {
    polls = [() => Response.json({ error: 'authorization_pending' }, { status: 400 }), () => { throw new Error('offline'); }];
    return (await call('POST', '/accounts/hot/microsoft', { version: version('hot') })).body;
  };
  const wrong = await start();
  assert.deepEqual([wrong.userCode, wrong.verificationUri], ['ABCD-1234', 'https://www.microsoft.com/link']);
  assert.doesNotMatch(JSON.stringify(wrong), /"dev"/);
  assert.equal((await settled(() => call('GET', `/accounts/hot/sign-in/${wrong.id}`))).code, 'WRONG_MAILBOX');
  assert.equal(credentials.has('hot'), false);

  mail = 'Me@hotmail.test';
  const right = await start();
  assert.equal((await settled(() => call('GET', `/accounts/hot/sign-in/${right.id}`))).status, 'done');
  assert.equal((await credentials.get('hot'))!.refreshToken, 'rt');
  assert.equal((await call('GET', `/accounts/hot/sign-in/${wrong.id}`)).status, 404);

  // A code that arrives late does not replace the newer sign-in
  const late = signIns.startMicrosoft('hot', { actor: 'test', isAllowed: () => true });
  const newer = signIns.startMicrosoft('hot', { actor: 'test', isAllowed: () => true });
  await assert.rejects(late, { code: 'SIGN_IN_NOT_FOUND' });
  await (await newer).finished;
  assert.equal(signIns.status('hot', (await newer).id).status, 'done');

  // Whoever was logged out meanwhile stores nothing
  await credentials.delete('hot');
  let answered!: () => void;
  const polled = new Promise<void>((resolve) => (answered = resolve));
  onPoll = () => {
    adminStore.setAdminPassword('admin', 'LongEnough#2', { mustChangePassword: false, revokeSessions: true });
    answered();
  };
  const last = await start();
  await polled;
  await new Promise((resolve) => realTimeout(resolve, 200));
  assert.equal((await call('GET', `/accounts/hot/sign-in/${last.id}`)).status, 401);
  assert.equal(credentials.has('hot'), false);
});

test('Google: the browser comes back by itself or with a pasted address', async (t) => {
  const { call, credentials, version, accountAdmin, origin, realFetch } = await setup(t);
  accountAdmin('test').add({ alias: 'gmail', provider: 'gmail_oauth', email: 'me@gmail.test' });
  let emailAddress = 'me@gmail.test';
  let scope = GMAIL_SCOPE;
  const sent: URLSearchParams[] = [];
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    if (url.endsWith('/profile')) return Response.json({ emailAddress });
    sent.push(new URLSearchParams(String(init.body)));
    return Response.json({ access_token: 'at', refresh_token: 'rt', scope });
  });
  const clientJson = JSON.stringify({ installed: { client_id: 'cid', client_secret: 'csecret' } });
  const start = (json?: string) => call('POST', '/accounts/gmail/google', { version: version('gmail'), clientJson: json });
  assert.equal((await start()).body.code, 'MISSING_GOOGLE_CLIENT');
  const notJson = await start('{"client_secret": csecret');
  assert.equal(notJson.body.code, 'INVALID_GOOGLE_CLIENT');
  assert.doesNotMatch(notJson.body.message, /csecret"/);

  const first = (await start(clientJson)).body;
  const url = new URL(first.url);
  const redirect = `${origin}/admin/oauth/callback`;
  assert.deepEqual([url.origin, url.searchParams.get('redirect_uri'), first.automatic], ['https://accounts.google.com', redirect, true]);
  assert.doesNotMatch(JSON.stringify(first), /csecret/);
  // Without the state of this sign-in nothing happens, and it can still be finished
  assert.equal((await realFetch(`${redirect}?code=evil&state=guess`)).status, 400);
  assert.equal(sent.length, 0);
  const page = await realFetch(`${redirect}?state=${url.searchParams.get('state')}&code=c1&scope=x`);
  assert.deepEqual([page.status, page.headers.get('referrer-policy')], [200, 'no-referrer']);
  assert.match(await page.text(), /登录成功/);
  assert.equal((await call('GET', `/accounts/gmail/sign-in/${first.id}`)).body.status, 'done');
  const form = sent[0]!;
  assert.deepEqual([form.get('code'), form.get('client_secret'), form.get('redirect_uri')], ['c1', 'csecret', redirect]);
  assert.equal(crypto.createHash('sha256').update(form.get('code_verifier')!).digest('base64url'), url.searchParams.get('code_challenge'));
  const { updatedAt, ...stored } = (await credentials.get('gmail'))!;
  assert.deepEqual(stored, { refreshToken: 'rt', clientId: 'cid', clientSecret: 'csecret', accountHint: 'me@gmail.test' });
  // The same answer does not count twice
  await realFetch(`${redirect}?state=${url.searchParams.get('state')}&code=c2`);
  assert.equal(sent.length, 1);

  // Again with the stored client, but with another mailbox, without the permission, or refused
  const again = async (query: string) => {
    const { id } = (await start()).body;
    assert.equal((await call('POST', `/accounts/gmail/sign-in/${id}`, { address: 'http://127.0.0.1:1/?code=c&state=other' })).body.code, 'INVALID_SIGN_IN_ANSWER');
    return (await call('POST', `/accounts/gmail/sign-in/${id}`, { address: ` http://127.0.0.1:1/?state=${id}&${query} ` })).body;
  };
  emailAddress = 'other@gmail.test';
  assert.equal((await again('code=c')).code, 'WRONG_MAILBOX');
  emailAddress = 'me@gmail.test';
  scope = 'openid';
  assert.equal((await again('code=c')).code, 'GMAIL_NOT_GRANTED');
  assert.match((await again('error=access_denied')).message, /access_denied/);
  scope = GMAIL_SCOPE;
  assert.equal((await again('code=c')).status, 'done');

  // A web client is only sent back to where it is registered
  const web = JSON.stringify({ web: { client_id: 'w', client_secret: 's', redirect_uris: ['https://x.test/', 'http://127.0.0.1:8765/'] } });
  const registered = (await start(web)).body;
  assert.deepEqual([registered.redirectUri, registered.automatic], ['http://127.0.0.1:8765/', false]);
  assert.equal((await start(JSON.stringify({ web: { client_id: 'w', client_secret: 's' } }))).body.code, 'INVALID_GOOGLE_CLIENT');
});

test('a sign-in that was cancelled, replaced or would hit another mailbox stores nothing', async (t) => {
  const { call, credentials, version, accountAdmin, signIns } = await setup(t);
  accountAdmin('test').add({ alias: 'gmail', provider: 'gmail_oauth', email: 'me@gmail.test' });
  let asked = () => {};
  let release = () => {};
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    if (url.endsWith('/profile')) return Response.json({ emailAddress: 'me@gmail.test' });
    asked();
    await new Promise<void>((resolve) => (release = resolve));
    return Response.json({ access_token: 'at', refresh_token: 'rt', scope: GMAIL_SCOPE });
  });
  const operator = { actor: 'test', isAllowed: () => true };
  const options = { clientJson: JSON.stringify({ installed: { client_id: 'c', client_secret: 's' } }), redirectUri: 'http://127.0.0.1:1/' };
  for (const giveUp of [(id: string) => signIns.cancel('gmail', id), () => signIns.startGoogle('gmail', operator, options)]) {
    const { id } = await signIns.startGoogle('gmail', operator, options);
    const isAsked = new Promise<void>((resolve) => (asked = resolve));
    const finished = signIns.finishInBrowser(id, `http://127.0.0.1:1/?code=c&state=${id}`);
    await isAsked;
    await giveUp(id);
    release();
    await assert.rejects(finished, { code: 'SIGN_IN_NOT_FOUND' });
    assert.equal(credentials.has('gmail'), false);
  }

  accountAdmin('test').add({ alias: 'old', provider: 'gmail_oauth', email: 'old@gmail.test', credentialKey: 'gmail', enabled: false });
  const shared = await call('POST', '/accounts/old/google', { version: version('old'), clientJson: options.clientJson });
  assert.equal(shared.body.code, 'SIGN_IN_SHARED');
});

test('a sign-in asks for what it needs, and a refused one is tried again by the test', async (t) => {
  const { credentials, accounts, accountAdmin, signIns } = await setup(t);
  const scopes = ['https://graph.microsoft.com/Mail.ReadWrite', 'User.Read'];
  const account = accountAdmin('test').add({ alias: 'hot', provider: 'graph_delegated_oauth', email: 'me@hotmail.test', clientId: 'app', scopes });
  await credentials.set('hot', { refreshToken: 'rt', accountHint: 'me@hotmail.test', refusedAt: 'x', updatedAt: '' });
  let scope: string | null = null;
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    if (String(url).endsWith('/devicecode')) {
      scope = new URLSearchParams(String(init.body)).get('scope');
      return Response.json({ error: 'stop' }, { status: 400 });
    }
    return String(url).endsWith('/token') ? Response.json({ access_token: 'at', refresh_token: 'rt2' }) : Response.json({ id: 'inbox' });
  });
  await assert.rejects(signIns.startMicrosoft('hot', { actor: 'test', isAllowed: () => true }, accounts.getStored('hot').version), { code: 'SIGN_IN_FAILED' });
  assert.equal(scope, `${scopes.join(' ')} offline_access`);
  const { provider } = createConnection(account, credentials, { gmailBaseUrl: 'https://g.test', graphBaseUrl: 'https://m.test', defaultMaxMessageChars: 1000 });
  assert.equal((await provider.healthCheck()).ok, true);
  assert.equal((await credentials.get('hot'))!.refusedAt, undefined);
});

test('a certificate counts only after it opened the mailbox', async (t) => {
  const { call, accounts, credentials, version, accountAdmin, mailbox, signIns } = await setup(t);
  accountAdmin('test').add({ alias: 'org', provider: 'graph_app_cert', email: 'me@org.test' });
  const get = async (renew?: boolean) => (await call('POST', '/accounts/org/certificate', { version: version('org'), renew })).body;
  const created = await get();
  assert.equal(created.inUse, false);
  assert.doesNotMatch(JSON.stringify(created), /PRIVATE/);
  assert.equal((await get()).thumbprint, created.thumbprint);
  const ids = { tenantId: '11111111-2222-3333-4444-555555555555', clientId: 'AAAAAAAA-bbbb-cccc-dddd-eeeeeeeeeeee' };
  const enable = (print: string, more: object = {}) =>
    call('POST', '/accounts/org/certificate/enable', { version: version('org'), ...ids, thumbprint: print, ...more });
  const secret = await enable(created.thumbprint, { tenantId: SECRET });
  assert.equal(secret.body.code, 'INVALID_ID');
  assert.ok(!secret.body.message.includes(SECRET));
  mailbox.ok = false;
  const refused = await enable(created.thumbprint);
  assert.deepEqual([refused.body.code, accounts.get('org').enabled], ['CERTIFICATE_REFUSED', false]);
  mailbox.ok = true;
  assert.equal((await enable(created.thumbprint)).status, 200);
  const account = accounts.get('org') as GraphAppCertAccountConfig;
  assert.deepEqual([account.enabled, account.certThumbprint, account.clientId], [true, created.thumbprint, ids.clientId.toLowerCase()]);
  assert.equal((await get()).inUse, true);

  // Logged out while waiting for the lock
  await assert.rejects(
    accountAdmin('test').enableCertificate('org', { tenantId: 'other', clientId: 'other' }, { check: () => { throw new AppError('SESSION_EXPIRED', '', 403); } }),
    { code: 'SESSION_EXPIRED' }
  );
  assert.equal((accounts.get('org') as GraphAppCertAccountConfig).tenantId, ids.tenantId);

  // Another account that uses the same key would lose its certificate
  accounts.add({ ...accounts.get('org'), alias: 'standby', enabled: false } as AccountConfig);
  const other = signIns.enableCertificate('org', { ...ids, clientId: ids.tenantId, thumbprint: created.thumbprint }, { actor: 'test', isAllowed: () => true });
  await assert.rejects(other, { code: 'SIGN_IN_SHARED' });
  accounts.remove('standby');

  const renewed = await get(true);
  assert.equal(renewed.inUse, false);
  // Somebody else created another one after this was registered
  await accountAdmin('test').prepareCertificate('org', { days: 700, pair: createCertificate('other', 700) });
  const newest = await get();
  assert.equal((await enable(renewed.thumbprint)).body.code, 'CERTIFICATE_CHANGED');
  assert.equal((accounts.get('org') as GraphAppCertAccountConfig).certThumbprint, created.thumbprint);
  assert.equal((await enable(newest.thumbprint)).status, 200);
  assert.equal((mailbox.opened.at(-1) as GraphAppCertAccountConfig).certThumbprint, newest.thumbprint);

  const listed = (await call('GET', '/accounts')).body.accounts[0].signIn;
  assert.deepEqual([listed.ok, listed.expiresAt], [true, newest.expiresAt]);
  const old = createCertificate('x', -1);
  await credentials.set('cert:org', { ...old, updatedAt: '' });
  const expired = new GraphAppCertTokenProvider({ ...account, certThumbprint: thumbprint(old.certificate) }, credentials).checkReadiness();
  assert.deepEqual([expired.ok, expired.expired], [false, true]);
});

test('the console page allows only its own script, and wrong passwords lock its forms', async (t) => {
  const { origin, realFetch, call } = await setup(t);
  const page = await realFetch(`${origin}/admin/`);
  const html = await page.text();
  const policy = page.headers.get('content-security-policy')!;
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length, 1);
  assert.ok(policy.includes(`'sha256-${crypto.createHash('sha256').update(scripts[0]![1]!).digest('base64')}'`));
  assert.doesNotThrow(() => new Function(scripts[0]![1]!));
  assert.doesNotMatch(html, /\son[a-z]+="/);
  const change = () => call('POST', '/auth/change-password', { currentPassword: 'wrong', newPassword: 'LongEnough#2' });
  const statuses = [];
  for (let i = 0; i < 6; i += 1) statuses.push((await change()).status);
  assert.deepEqual(statuses, [403, 403, 403, 403, 403, 429]);
});

test('IMAP with OAuth: a code or a page, and only what both mail servers accept is stored', async (t) => {
  const { call, accounts, credentials, version, accountAdmin, mailServers, realFetch, origin, dir } = await setup(t);
  const realTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', ((fn: () => void, ms: number, ...args: []) => realTimeout(fn, Math.min(ms, 5), ...args)) as never);
  const sent: Array<[string, URLSearchParams]> = [];
  let idToken: string | undefined;
  let refusal: object | undefined;
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    const form = new URLSearchParams(String(init.body));
    sent.push([url, form]);
    assert.equal(init.redirect, 'error');
    if (refusal) return Response.json(refusal, { status: 400 });
    if (url === 'https://id.x.test/device') {
      return Response.json({ user_code: 'WXYZ', device_code: 'dev', verification_uri: 'https://id.x.test/go', interval: 5, expires_in: 900 });
    }
    return Response.json({ access_token: `at-${sent.length}`, refresh_token: 'rt', id_token: idToken, expires_in: 3600 });
  });
  const settings = {
    email: 'me@x.test', imapHost: 'imap.x.test', smtpHost: 'smtp.x.test', clientId: 'my_app', scopes: 'mail offline_access',
    tokenUrl: 'https://id.x.test/token', deviceUrl: 'https://id.x.test/device',
  };
  const add = (change: object) => call('POST', '/accounts', { alias: 'own', provider: 'imap_oauth', settings: { ...settings, ...change } });
  for (const bad of [{ tokenUrl: 'http://id.x.test/token' }, { deviceUrl: null }, { scopes: ' ' }, { tokenUrl: 'https://c:s@id.x.test/token' }, { authorizeUrl: 'javascript:alert(1)' }]) {
    assert.equal((await add(bad)).status, 400, JSON.stringify(bad));
  }
  const added = await add({});
  assert.equal(added.status, 201);
  assert.deepEqual(added.body.account.scopes, ['mail', 'offline_access']);

  const start = (clientSecret?: string) => call('POST', '/accounts/own/mail', { version: version('own'), clientSecret });
  mailServers.accept = false;
  const refused = (await start('hush')).body;
  assert.deepEqual([refused.userCode, refused.verificationUri], ['WXYZ', 'https://id.x.test/go']);
  assert.doesNotMatch(JSON.stringify(refused), /hush|"dev"/);
  assert.equal((await settled(() => call('GET', `/accounts/own/sign-in/${refused.id}`))).code, 'MAIL_AUTH_FAILED');
  assert.equal(credentials.has('own'), false);
  mailServers.accept = true;
  const accepted = (await start('hush')).body;
  assert.equal((await settled(() => call('GET', `/accounts/own/sign-in/${accepted.id}`))).status, 'done');
  const { updatedAt, ...stored } = (await credentials.get('own'))!;
  assert.deepEqual(stored, { refreshToken: 'rt', clientSecret: 'hush', servers: signInServers(accounts.get('own') as never), accountHint: 'me@x.test' });
  assert.match(mailServers.tokens.at(-1)!, /^at-/);

  // A server that looks only at the token needs to know who signed in
  mailServers.checksAddress = false;
  for (const [claims, expected] of [
    [undefined, 'WRONG_MAILBOX'],
    [{ email: 'other@x.test', preferred_username: 'me@x.test' }, 'WRONG_MAILBOX'],
    [{ email: 'me@x.test', email_verified: false }, 'WRONG_MAILBOX'],
    [{ email: 'Me@x.test' }, undefined],
  ] as const) {
    idToken = claims && `h.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.s`;
    const { id } = (await start('hush')).body;
    assert.equal((await settled(() => call('GET', `/accounts/own/sign-in/${id}`))).code, expected);
  }
  mailServers.checksAddress = true;
  refusal = { error: 'invalid_request', error_description: 'client_secret=hush is wrong' };
  const echoed = await start();
  assert.match(echoed.body.message, /client_secret=… is wrong/);

  assert.equal(describeRefusal({ error: 'e', error_description: 'client_secret=a%7Eb+c' }, 400, { client_secret: 'a~b c' }), 'e client_secret=…');

  // The stored sign-in is used for these servers only
  const token = () => new ImapOAuthTokenProvider(accounts.get('own') as never, signInServers(accounts.get('own') as never), credentials).getAccessToken();
  refusal = { error: 'server_error', error_description: 'got rt and hush' };
  await assert.rejects(token(), (err: Error) => /got … and …/.test(err.message));
  refusal = undefined;
  // A new token does not clear what a mail server refuses
  await credentials.set('own', { ...(await credentials.get('own'))!, refusedAt: 'then', refusedBy: ['smtp'] });
  await token();
  assert.equal((await credentials.get('own'))!.refusedAt, 'then');
  const session = new ImapSession(accounts.get('own') as never, credentials, { getAccessToken: async () => 'at' }) as unknown as { login(): Promise<object>; mark(login: object, server: string, refused: boolean): Promise<void> };
  const login = await session.login();
  await session.mark(login, 'smtp', false);
  assert.equal((await credentials.get('own'))!.refusedAt, undefined);
  await session.mark(login, 'imap', true);
  assert.deepEqual((await credentials.get('own'))!.refusedBy, ['imap']);
  const [url, form] = sent.at(-1)!;
  assert.equal(url, 'https://id.x.test/token');
  assert.deepEqual(Object.fromEntries(form), { client_id: 'my_app', client_secret: 'hush', grant_type: 'refresh_token', refresh_token: 'rt' });
  const count = sent.length;
  await credentials.set('own', { ...(await credentials.get('own'))!, refusedAt: undefined, refusedBy: undefined });
  const isReady = () => new ImapOAuthTokenProvider(accounts.get('own') as never, signInServers(accounts.get('own') as never), credentials).checkReadiness().ok;
  assert.equal(isReady(), true);
  accounts.update('own', { email: 'new@x.test' });
  assert.equal(isReady(), false);
  accounts.update('own', { email: 'me@x.test', scopes: ['mail'] });
  await assert.rejects(token(), { code: 'MISSING_REFRESH_TOKEN' });
  accounts.update('own', { scopes: ['mail', 'offline_access'], tokenUrl: 'https://evil.test/token' });
  await assert.rejects(token(), { code: 'MISSING_REFRESH_TOKEN' });
  assert.equal(sent.length, count);
  accounts.update('own', { tokenUrl: settings.tokenUrl });
  const change = { deviceUrl: null, authorizeUrl: 'https://id.x.test/authorize?access_type=offline' };
  assert.equal((await accountAdmin('test').update('own', change)).passwordDeleted, true);
  assert.equal(credentials.has('own'), false);

  const page = (await start()).body;
  const authorize = new URL(page.url);
  assert.deepEqual([authorize.searchParams.get('access_type'), authorize.searchParams.get('scope'), page.automatic], ['offline', 'mail offline_access', true]);
  assert.equal(authorize.searchParams.get('redirect_uri'), `${origin}/admin/oauth/callback`);
  assert.equal((await realFetch(`${origin}/admin/oauth/callback?state=${page.id}&code=c`)).status, 200);
  assert.equal((await call('GET', `/accounts/own/sign-in/${page.id}`)).body.status, 'done');
  assert.equal(sent.at(-1)![1].has('client_secret'), false);
  assert.equal((await credentials.get('own'))!.clientSecret, undefined);
  assert.doesNotMatch(fs.readFileSync(path.join(dir, 'email-mcp.db'), 'latin1'), /hush/);
});

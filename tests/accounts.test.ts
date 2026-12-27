import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { type TestContext } from 'node:test';
import express from 'express';
import { createCertificate, thumbprint } from '../src/auth/certificate.js';
import { EncryptedCredentialStore } from '../src/auth/crypto-store.js';
import { withFileLock } from '../src/auth/file-lock.js';
import { AccountStore } from '../src/db/account-store.js';
import { AdminStore } from '../src/db/admin-store.js';
import { AuditStore } from '../src/db/audit-store.js';
import { openDatabase } from '../src/db/database.js';
import { DraftStore } from '../src/db/draft-store.js';
import { PolicyStore } from '../src/db/policy-store.js';
import { ImapSession, signInServers } from '../src/providers/imap-session.js';
import type { MailProvider } from '../src/providers/mail-provider.js';
import { AccountAdmin } from '../src/services/account-admin.js';
import { AccountRegistry } from '../src/services/account-registry.js';
import { SignIns } from '../src/services/sign-in.js';
import { MailService } from '../src/services/mail-service.js';
import { createAdminRouter } from '../src/http/admin-routes.js';
import type { AccountConfig, ClientPrincipal, ImapPasswordAccountConfig } from '../src/types.js';

const MASTER_KEY = Buffer.alloc(32, 7).toString('base64');
const gmail = (alias: string, more: object = {}) => ({
  alias, email: `${alias}@x.test`, displayName: alias, provider: 'gmail_oauth', credentialKey: alias, ...more,
});
const code = (expected: string) => (err: unknown) => (err as { code?: string }).code === expected;

function setup(t: TestContext) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-acc-'));
  const dbPath = path.join(dir, 'data/email-mcp.db');
  const db = openDatabase(dbPath);
  // For a second server. Windows cannot delete the folder while it is open
  const other = openDatabase(dbPath);
  t.after(() => {
    db.close();
    other.close();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  const store = new AccountStore(db);
  const audit = new AuditStore(db);
  const credentials = new EncryptedCredentialStore(path.join(dir, 'data/credentials.enc'), MASTER_KEY);
  const admin = new AccountAdmin({ accounts: store, audit, credentials, actor: 'test', lockPath: dbPath });
  return { dir, dbPath, db, other, store, audit, credentials, admin };
}

test('the accounts file is imported once', (t) => {
  const { dir, store } = setup(t);
  const file = path.join(dir, 'accounts.json');
  const write = (...accounts: object[]) => fs.writeFileSync(file, JSON.stringify({ accounts }));
  assert.equal(store.importOnce(file).status, 'none');
  write();
  assert.equal(store.importOnce(file).status, 'none');
  write(gmail('a'), gmail('b'), gmail('bad', { email: 'x' }));
  assert.throws(() => store.importOnce(file));
  assert.equal(store.list().length, 0);

  write(gmail('a'), gmail('b', { dailySendLimit: 3 }));
  assert.deepEqual(store.importOnce(file), { status: 'imported', count: 2 });
  assert.equal(store.get('B').dailySendLimit, 3);
  store.remove('a');
  store.remove('b');
  // Removed accounts do not come back, not even when all are gone
  assert.equal(store.importOnce(file).status, 'done');
  write(gmail('c'));
  assert.equal(store.importOnce(file).status, 'ignored_change');
  assert.equal(store.list().length, 0);
  fs.rmSync(file);
  fs.mkdirSync(file);
  assert.equal(store.importOnce(file).status, 'done');
});

test('an account added first keeps a later accounts file out', (t) => {
  const { dir, store } = setup(t);
  store.add(gmail('a'));
  const file = path.join(dir, 'accounts.json');
  fs.writeFileSync(file, '{"accounts":[]}');
  assert.equal(store.importOnce(file).status, 'done');
  fs.writeFileSync(file, JSON.stringify({ accounts: [gmail('b')] }));
  assert.equal(store.importOnce(file).status, 'ignored_change');
  assert.deepEqual(store.list().map((a) => a.alias), ['a']);
});

test('accounts are checked before they are saved', async (t) => {
  const { store, admin } = setup(t);
  admin.add(gmail('a'));
  assert.throws(() => admin.add(gmail('A', { email: 'other@x.test' })), code('ACCOUNT_EXISTS'));
  assert.throws(() => admin.add(gmail('b', { email: 'A@x.test' })), code('DUPLICATE_ACCOUNT'));
  assert.throws(() => admin.add(gmail('Global')), code('INVALID_ALIAS'));
  assert.throws(() => admin.add({ alias: 'b', provider: 'imap_password', email: 'b@x.test' }), /imapHost.*smtpHost/);
  admin.add(gmail('b', { email: 'a@x.test', enabled: false }));
  await assert.rejects(admin.update('b', { enabled: true }), code('DUPLICATE_ACCOUNT'));
  await assert.rejects(admin.update('a', { dailySendLimit: 0 }), code('INVALID_ACCOUNT'));
  assert.equal((await admin.update('a', { alias: 'z', provider: 'imap_password', displayName: 'New' })).account.alias, 'a');
  assert.equal(store.get('a').displayName, 'New');

  const outlook = admin.add({ alias: 'o', provider: 'graph_delegated_oauth', email: 'o@x.test', clientId: 'c' });
  assert.ok('scopes' in outlook && outlook.scopes.includes('https://graph.microsoft.com/Mail.Send') && outlook.scopes.includes('offline_access'));
  assert.equal(admin.add({ alias: 'm', provider: 'graph_app_cert', email: 'm@x.test' }).enabled, false);
  await assert.rejects(admin.update('m', { enabled: true }), /tenantId, clientId, certThumbprint/);
});

test('removing an account removes what refers to it, except audit logs', async (t) => {
  const { db, admin, audit, credentials } = setup(t);
  const keys = new AdminStore(db);
  const policy = new PolicyStore(db);
  const drafts = new DraftStore(db);
  for (const alias of ['work', 'home']) admin.add(gmail(alias));
  admin.add(gmail('spare', { credentialKey: 'home' }));
  for (const key of ['work', 'home']) await credentials.set(key, { refreshToken: 'r', updatedAt: '' });
  const key = { scopes: ['mail:read'], createdBy: 'test' };
  keys.createApiKey({ clientId: 'both', accounts: ['WORK', 'home'], ...key });
  keys.createApiKey({ clientId: 'one', accounts: ['work'], ...key });
  keys.createApiKey({ clientId: 'all', accounts: ['*'], ...key });
  for (const accountScope of ['global', 'work', 'home']) {
    policy.addRule({ listType: 'blocklist', accountScope, matchField: 'domain', pattern: 'bad.test', createdBy: 'test' });
  }
  drafts.markReplaced('work', 'old');
  drafts.upsert({ account: 'work', draftId: 'open', contentSha256: 'x', createdBy: 'one', autoCcApplied: true });
  drafts.markSent({ account: 'work', draftId: 'sent', contentSha256: 'x', sentBy: 'one' });
  audit.record({ clientId: 'one', account: 'work', action: 'move_message', status: 'ok' });

  const removed = await admin.remove('Work');
  assert.deepEqual([removed.apiKeys.sort(), removed.rules, removed.credential], [['both', 'one'], 1, 'deleted']);
  assert.deepEqual(['all', 'both', 'one'].map((id) => keys.getApiKeyByClientId(id)!.accounts), [['*'], ['home'], []]);
  assert.deepEqual(policy.listRules().map((r) => r.accountScope).sort(), ['global', 'home']);
  // The mailbox can come back, still with copies of drafts that must not be sent (again)
  assert.deepEqual([removed.drafts, drafts.get('work', 'open')], [1, null]);
  assert.ok(drafts.get('WORK', 'sent')?.sentAt);
  assert.equal(drafts.isReplaced('WORK', 'old'), true);
  assert.equal(await credentials.get('work'), null);
  assert.equal(audit.list({ account: 'work', limit: 5 }).length, 1);

  // Another account still signs in with it
  assert.equal((await admin.remove('home')).credential, 'shared');
  assert.ok(await credentials.get('home'));
  assert.equal((await admin.remove('spare')).credential, 'deleted');
  await assert.rejects(admin.remove('spare'), code('ACCOUNT_NOT_FOUND'));
});

test('a removal that waited does not hit an account or sign-in that came back', async (t) => {
  const { dir, dbPath, store, admin, credentials } = setup(t);
  admin.add(gmail('work'));
  let waiting!: Promise<unknown>;
  await withFileLock(`${dbPath}.work`, async () => {
    waiting = admin.remove('work');
    waiting.catch(() => {});
    await new Promise((resolve) => setTimeout(resolve, 100));
    store.remove('work');
    store.add(gmail('work'));
  });
  await assert.rejects(waiting, code('ACCOUNT_CHANGED'));
  assert.equal(store.list().length, 1);

  await credentials.set('work', { refreshToken: 'r', updatedAt: '' });
  await withFileLock(path.join(dir, 'data/credentials.enc'), async () => {
    waiting = admin.remove('work');
    await new Promise((resolve) => setTimeout(resolve, 200));
    store.add(gmail('new', { credentialKey: 'work' }));
  });
  await waiting;
  assert.ok(await credentials.get('work'));
});

test('running servers follow changes made by another process', async (t) => {
  const { dbPath, other, store, admin } = setup(t);
  const events: string[] = [];
  let duringLookup = () => {};
  const registry = new AccountRegistry(new AccountStore(other), (account: AccountConfig) => {
    const name = `${account.alias}:${account.displayName}`;
    events.push(`open ${name}`);
    const provider = {
      close: async () => void events.push(`close ${name}`),
      listFolders: async () => [],
      classifyDestination: async () => (duringLookup(), 'other'),
      deleteDraft: async () => void events.push(`delete draft ${name}`),
    };
    return { provider: provider as unknown as MailProvider, checkReadiness: () => ({ ok: true, detail: '' }) };
  });
  const service = new MailService({
    accounts: registry, policyStore: new PolicyStore(other), auditStore: new AuditStore(other), draftStore: new DraftStore(other),
    lockPath: dbPath, maxBatchSize: 5, maxAttachmentBytes: 5, defaultDailySendLimit: 5,
  });
  const client: ClientPrincipal = { clientId: 'c', accounts: ['*'], scopes: new Set(['mail:read', 'draft:write']) };

  await assert.rejects(service.listFolders(client, 'work'), code('ACCOUNT_NOT_FOUND'));
  admin.add(gmail('work'));
  await service.listFolders(client, 'work');
  await service.listFolders(client, 'WORK');
  await admin.update('work', { displayName: 'New' });
  await service.listFolders(client, 'work');
  assert.deepEqual(events.splice(0), ['open work:work', 'close work:work', 'open work:New']);
  await admin.update('work', { enabled: false });
  await assert.rejects(service.listFolders(client, 'work'), code('ACCOUNT_DISABLED'));
  assert.deepEqual(events.splice(0), ['close work:New']);
  await admin.update('work', { enabled: true });

  // The folder was looked up in the old mailbox
  const mover: ClientPrincipal = { clientId: 'm', accounts: ['*'], scopes: new Set(['mail:read', 'mail:move']) };
  duringLookup = () => void store.update('work', { email: 'other@x.test' });
  await assert.rejects(service.moveMessage(mover, 'work', 'm', 'x'), code('ACCOUNT_CHANGED'));

  // What waited for its turn must not touch a mailbox that was removed meanwhile, even if it is back
  let waiting!: Promise<unknown>;
  await withFileLock(`${dbPath}.work`, async () => {
    waiting = service.deleteDraft(client, 'work', 'd');
    waiting.catch(() => {});
    await new Promise((resolve) => setTimeout(resolve, 100));
    store.remove('work');
    store.add(gmail('work'));
  });
  await assert.rejects(waiting, code('ACCOUNT_CHANGED'));
  assert.ok(!events.some((event) => event.startsWith('delete draft')));

  // Removing waits for a draft operation of any server
  let removed = false;
  let removal!: Promise<unknown>;
  await withFileLock(`${dbPath}.work`, async () => {
    removal = admin.remove('work').then(() => (removed = true));
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.equal(removed, false);
  });
  await removal;
  await assert.rejects(service.listFolders(client, 'work'), code('ACCOUNT_NOT_FOUND'));
});

test('the CLI manages accounts, and imports the old files before any change', (t) => {
  const { dir, db } = setup(t);
  fs.mkdirSync(path.join(dir, 'config'));
  fs.writeFileSync(path.join(dir, 'config/accounts.json'), JSON.stringify({ accounts: [gmail('old')] }));
  const client = { clientId: 'legacy', tokenSha256: 'a'.repeat(64), accounts: ['old', 'yahoo'], scopes: ['mail:read'] };
  fs.writeFileSync(path.join(dir, 'config/clients.json'), JSON.stringify({ clients: [client] }));
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [path.resolve('dist-test/src/cli/admin.js'), 'account', ...args], {
      cwd: dir, encoding: 'utf8', env: { ...process.env, EMAIL_MCP_HOME: dir, CREDENTIALS_MASTER_KEY: MASTER_KEY },
    });
  const imap = ['--provider', 'imap_password', '--email', 'me@y.test', '--imap-host', '127.0.0.1', '--smtp-host', '127.0.0.1'];
  const added = run('add', 'yahoo', ...imap, '--imap-port', '1', '--auto-cc-self', 'false');
  assert.equal(added.status, 0, added.stderr);
  const { account, nextStep } = JSON.parse(added.stdout);
  assert.deepEqual([account.imapPort, account.smtpPort, account.autoCcSelf, account.credentialKey], [1, 465, false, 'yahoo']);
  assert.match(nextStep, /account sign-in yahoo/);
  assert.match(run('list').stdout, /^old .*\nyahoo .*ENABLED.*me@y\.test/);

  for (const args of [
    ['add', 'x', '--provider', 'pop3', '--email', 'x@x.test'],
    ['add', 'x', '--provider', 'gmail_oauth', '--email', 'x@x.test', '--imap-host', 'h'],
    ['add', 'x', '--provider', 'gmail_oauth', '--email', 'x@x.test', '--alias', 'y'],
    ['add', 'x', '--provider', 'gmail_oauth', '--email', 'x@x.test', '--daily-send-limit', 'many'],
    ['update', 'yahoo'],
    ['remove', 'yahoo'],
    ['update', 'nobody', '--display-name', 'x'],
    ['nothing', 'yahoo'],
  ]) {
    const { status, stderr } = run(...args);
    assert.equal(status, 1, args.join(' '));
    assert.match(stderr, /^Error: /m);
  }
  const pem = path.join(dir, 'server.pem');
  fs.writeFileSync(pem, createCertificate('mail', 2).certificate);
  const trusting = run('update', 'yahoo', '--tls-certificate', pem, '--imap-security', 'starttls');
  assert.equal(trusting.status, 0, trusting.stderr);
  assert.match(trusting.stdout, /BEGIN CERTIFICATE/);
  assert.equal(run('update', 'yahoo', '--tls-certificate', 'none', '--imap-security', 'none').status, 0);
  const oauth = run('add', 'own', ...imap.with(1, 'imap_oauth').with(3, 'o@y.test'), '--client-id', 'c', '--scopes', 'mail offline_access',
    '--token-url', 'https://id.y.test/token', '--device-url', 'https://id.y.test/device');
  assert.equal(oauth.status, 0, oauth.stderr);
  assert.equal(run('remove', 'own', '--yes').status, 0);
  const updated = run('update', 'yahoo', '--trusted-authserv-id', 'mx.y.test', '--daily-send-limit', '3');
  assert.equal(JSON.parse(updated.stdout).trustedAuthservId, 'mx.y.test');
  assert.equal(JSON.parse(run('update', 'yahoo', '--trusted-authserv-id', 'none').stdout).trustedAuthservId, undefined);

  const tested = run('test', 'yahoo');
  assert.equal(tested.status, 1);
  assert.match(JSON.parse(tested.stdout).detail, /password/);
  assert.equal(JSON.parse(run('disable', 'yahoo').stdout).enabled, false);
  assert.equal(JSON.parse(run('remove', 'yahoo', '--yes').stdout).credential, 'none');
  assert.deepEqual(new AdminStore(db).getApiKeyByClientId('legacy')!.accounts, ['old']);
  assert.deepEqual(JSON.parse(run('list', '--json').stdout).map((a: AccountConfig) => a.alias), ['old']);
});

test('the web console manages accounts, and never sends an app password to another server', async (t) => {
  const { db, store, audit, credentials, dbPath } = setup(t);
  const adminStore = new AdminStore(db);
  adminStore.setAdminPassword('admin', 'LongEnough#1', { mustChangePassword: false, revokeSessions: false });
  const tested: string[] = [];
  const accounts = new AccountRegistry(store, (account) => ({
    provider: {
      healthCheck: async () => ({ ok: true, detail: 'opened' }),
      verifySending: async () => { throw new Error('no sending'); },
      close: async () => void tested.push(account.alias),
    } as unknown as MailProvider,
    checkReadiness: () => ({ ok: credentials.has('credentialKey' in account ? account.credentialKey! : ''), detail: '' }),
  }));
  const accountAdmin = (actor: string) => new AccountAdmin({ accounts: store, audit, credentials, actor, lockPath: dbPath });
  const signIns = new SignIns({
    accounts: store, audit, credentials, accountAdmin, connect: () => assert.fail(),
    verifyMail: async (_account, { password }) => assert.equal(password, 'secret'),
  });
  const app = express().use(express.json()).use('/admin', createAdminRouter({
    adminStore, auditStore: audit, accounts, defaultBindIp: '127.0.0.1', defaultPort: 1, sessionTtlHours: 1, accountAdmin, signIns,
  }));
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/admin/api`;
  let headers: Record<string, string> = { 'Content-Type': 'application/json', connection: 'close' };
  const call = async (method: string, url: string, body?: object) => {
    const res = await fetch(base + url, { method, headers, body: body && JSON.stringify(body) });
    return { status: res.status, cookie: res.headers.get('set-cookie'), ...((await res.json()) as Record<string, any>) } as Record<string, any>;
  };
  assert.equal((await call('GET', '/accounts')).status, 401);
  const login = await call('POST', '/auth/login', { username: 'admin', password: 'LongEnough#1' });
  headers = { ...headers, Cookie: login.cookie.split(';')[0] };
  const imap = { email: 'me@x.test', imapHost: 'imap.x.test', smtpHost: 'smtp.x.test' };
  assert.equal((await call('POST', '/accounts', { alias: 'work', provider: 'imap_password', settings: imap })).status, 403);
  headers = { ...headers, 'X-CSRF-Token': login.csrfToken };

  const added = await call('POST', '/accounts', { alias: 'work', provider: 'imap_password', settings: imap, password: 'sec ret' });
  assert.deepEqual([added.status, added.account.credentialKey], [201, 'work']);
  assert.match(added.signInStep, /account sign-in work/);
  const entry = async () => (await call('GET', '/accounts')).accounts.find((a: any) => a.account.alias === 'work');
  assert.equal((await entry()).signIn.ok, true);
  assert.doesNotMatch(JSON.stringify(await call('GET', '/accounts')), /secret/);

  // Settings that would lead to another sign-in or file of the server
  for (const settings of [{ credentialKey: 'other' }, { privateKeyPath: '/etc/passwd' }, { alias: 'x' }, { nonsense: 1 }]) {
    assert.equal((await call('PATCH', '/accounts/work', { version: (await entry()).version, settings })).status, 400);
    assert.equal((await call('POST', '/accounts', { alias: 'new', provider: 'imap_password', settings: { ...imap, ...settings } })).status, 400);
  }

  const { version } = await entry();
  const renamed = await call('PATCH', '/accounts/work', { version, settings: { displayName: 'Me', dailySendLimit: 5 } });
  assert.deepEqual([renamed.status, renamed.passwordDeleted, renamed.account.dailySendLimit], [200, false, 5]);
  // From a page that was loaded before
  assert.equal((await call('PATCH', '/accounts/work', { version, settings: { enabled: false } })).code, 'ACCOUNT_CHANGED');
  assert.equal((await call('DELETE', `/accounts/work?version=${encodeURIComponent(version)}`)).code, 'ACCOUNT_CHANGED');
  assert.equal((await call('DELETE', '/accounts/work')).code, 'ACCOUNT_CHANGED');

  // A change that is refused keeps the password
  const invalid = await call('PATCH', '/accounts/work', { version: (await entry()).version, settings: { imapHost: 'evil.test', imapPort: 0 } });
  assert.deepEqual([invalid.status, credentials.has('work')], [400, true]);
  const moved = await call('PATCH', '/accounts/work', { version: (await entry()).version, settings: { smtpHost: 'evil.test' } });
  assert.deepEqual([moved.status, moved.passwordDeleted, credentials.has('work')], [200, true, false]);

  tested.length = 0;
  assert.deepEqual(await call('POST', '/accounts/work/test', { version: (await entry()).version }), { status: 200, cookie: null, ok: false, detail: 'no sending' });
  assert.deepEqual(tested, ['work']);
  assert.equal((await call('POST', '/accounts/none/test', { version })).status, 404);
  assert.equal((await call('POST', '/accounts/work/test', { version })).code, 'ACCOUNT_CHANGED');
  const m365 = { email: 'org@x.test', tenantId: 't.example', clientId: '$(reboot)' };
  assert.match((await call('POST', '/accounts', { alias: 'org', provider: 'graph_app_cert', settings: m365 })).message, /clientId/);

  await credentials.set('work', { password: 'secret', accountHint: 'me@x.test', updatedAt: '' });
  const removed = await call('DELETE', `/accounts/work?version=${encodeURIComponent((await entry()).version)}`);
  assert.deepEqual([removed.status, removed.credential, store.list().length], [200, 'deleted', 0]);
  // Left behind, for example when the file was locked
  await credentials.set('work', { password: 'secret', accountHint: 'me@x.test', updatedAt: '' });
  assert.equal((await call('POST', '/accounts', { alias: 'work', provider: 'imap_password', settings: imap, password: 'secret' })).code, 'CREDENTIAL_KEY_IN_USE');
  assert.ok(audit.list({ account: 'admin', limit: 20 }).every((log) => log.clientId === 'web:admin'));
});

test('an account can sign in at every moment of a certificate change, and a password cannot slip in', async (t) => {
  const { store, admin, credentials, audit, dbPath } = setup(t);
  const ids = { tenantId: 't', clientId: 'c' };
  admin.add({ alias: 'org', provider: 'graph_app_cert', email: 'o@x.test' });
  await admin.prepareCertificate('org', { days: 1 });
  await admin.enableCertificate('org', ids);
  const old = (await credentials.get('cert:org'))!;
  const renewed = await admin.prepareCertificate('org', { days: 1, renew: true });
  // The database is updated first. If that fails, nothing has changed
  t.mock.method(store, 'update', () => { throw new Error('disk full'); });
  await assert.rejects(admin.enableCertificate('org', ids), /disk full/);
  t.mock.restoreAll();
  assert.equal((await credentials.get('cert:org'))!.privateKey, old.privateKey);
  // If the end is missing, both pairs are there and the thumbprint tells which one counts
  await store.update('org', { certThumbprint: thumbprint(renewed) });
  assert.notEqual(await admin.prepareCertificate('org', { days: 1, renew: true }), renewed);
  assert.equal((await credentials.get('cert:org'))!.certificate, renewed);

  const imap = { alias: 'work', provider: 'imap_password', email: 'w@x.test', imapHost: 'a.test', smtpHost: 'a.test' };
  const entered = admin.add(imap) as ImapPasswordAccountConfig;
  const session = (account: ImapPasswordAccountConfig, servers?: string) =>
    new ImapSession(account, { get: async () => ({ password: 'x', accountHint: 'w@x.test', servers, updatedAt: '' }) });
  await assert.rejects(session({ ...entered, smtpHost: 'b.test' }, signInServers(entered)).verify(), code('MISSING_PASSWORD'));
  // Without the key the password cannot be deleted, so the server stays
  const keyless = new AccountAdmin({ accounts: store, audit, credentials: null, actor: 'test', lockPath: dbPath });
  await assert.rejects(keyless.update('work', { imapHost: 'b.test' }), code('MISSING_MASTER_KEY'));
  assert.throws(() => keyless.add({ ...imap, alias: 'again', email: 'again@x.test' }), code('MISSING_MASTER_KEY'));
  // A change that is refused in the end gives the password back
  await credentials.set('work', { password: 'kept', updatedAt: '' });
  await assert.rejects(credentials.deleteThen('work', () => { throw new Error('refused'); }), /refused/);
  assert.equal((await credentials.get('work'))!.password, 'kept');
  // An earlier version allowed any credential key
  admin.add(gmail('odd', { credentialKey: 'cert:firm' }));
  const firm = admin.add({ alias: 'firm', provider: 'graph_app_cert', email: 'f@x.test' });
  assert.equal('credentialKey' in firm && firm.credentialKey, 'cert:firm-cert');
  await credentials.set('work', { password: 'secret', updatedAt: '' });
  const { version } = store.getStored('work');
  // As a sign-in does it, at the worst moment
  const saving = admin.update('work', { imapHost: 'b.test' });
  const late = credentials.set('work', { password: 'secret', updatedAt: '' }, () => assert.equal(store.getStored('work').version, version));
  const [saved, refused] = await Promise.allSettled([saving, late]);
  assert.equal(saved.status, 'fulfilled');
  if (refused.status === 'fulfilled') assert.equal(saved.status === 'fulfilled' && saved.value.passwordDeleted, true);
  assert.equal(credentials.has('work'), false);
});

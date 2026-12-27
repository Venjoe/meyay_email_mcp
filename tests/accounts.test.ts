import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { type TestContext } from 'node:test';
import { EncryptedCredentialStore } from '../src/auth/crypto-store.js';
import { withFileLock } from '../src/auth/file-lock.js';
import { AccountStore } from '../src/db/account-store.js';
import { AdminStore } from '../src/db/admin-store.js';
import { AuditStore } from '../src/db/audit-store.js';
import { openDatabase } from '../src/db/database.js';
import { DraftStore } from '../src/db/draft-store.js';
import { PolicyStore } from '../src/db/policy-store.js';
import type { MailProvider } from '../src/providers/mail-provider.js';
import { AccountAdmin } from '../src/services/account-admin.js';
import { AccountRegistry } from '../src/services/account-registry.js';
import { MailService } from '../src/services/mail-service.js';
import type { AccountConfig, ClientPrincipal } from '../src/types.js';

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
  assert.equal((await admin.update('a', { alias: 'z', provider: 'imap_password', displayName: 'New' })).alias, 'a');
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
  assert.ok(drafts.get('work', 'sent')?.sentAt);
  assert.equal(drafts.isReplaced('work', 'old'), true);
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
  assert.match(nextStep, /imap-password --account yahoo/);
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

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test, { type TestContext } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { AdminStore } from '../src/db/admin-store.js';
import { openDatabase } from '../src/db/database.js';

/** An installed package with a settings folder, and another folder from which the client starts it. */
function install(t: TestContext) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-stdio-'));
  // Windows cannot delete files in use, so what a test adds later ends first
  const cleanups = [() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 })];
  t.after(async () => {
    for (const cleanup of cleanups.reverse()) await cleanup();
  });
  const atEnd = (cleanup: () => unknown) => cleanups.push(cleanup as () => void);
  const installed = path.join(root, 'package');
  fs.cpSync('scripts', path.join(installed, 'scripts'), { recursive: true });
  fs.cpSync('dist-test/src', path.join(installed, 'dist'), { recursive: true });
  fs.copyFileSync('package.json', path.join(installed, 'package.json'));
  fs.symlinkSync(path.resolve('node_modules'), path.join(installed, 'node_modules'), 'junction');

  const user = path.join(root, 'user');
  const home = path.join(user, {
    win32: 'AppData/Local/meyay-email-mcp',
    darwin: 'Library/Application Support/meyay-email-mcp',
  }[process.platform as string] ?? '.local/share/meyay-email-mcp');
  fs.mkdirSync(path.join(home, 'config'), { recursive: true });
  const account = {
    provider: 'imap_password', displayName: 'Test', imapHost: '127.0.0.1', smtpHost: '127.0.0.1', credentialKey: 'x',
  };
  const accounts = [
    { ...account, alias: 'work', email: 'work@example.com' },
    { ...account, alias: 'home', email: 'home@example.com' },
  ];
  fs.writeFileSync(path.join(home, 'config/accounts.json'), JSON.stringify({ accounts }));

  // A project with files that look like a deployment must not replace the user's settings
  const project = path.join(root, 'project');
  fs.mkdirSync(path.join(project, 'config'), { recursive: true });
  fs.writeFileSync(path.join(project, 'config/accounts.json'), '{"accounts":[]}');
  fs.writeFileSync(path.join(project, '.env'), 'SQLITE_DB_PATH=./project.db\n');

  const system = Object.fromEntries(
    ['PATH', 'Path', 'SystemRoot', 'TEMP', 'TMP', 'TMPDIR'].flatMap((name) => (process.env[name] ? [[name, process.env[name]!]] : []))
  );
  const env = { ...system, HOME: user, USERPROFILE: user, LOCALAPPDATA: path.join(user, 'AppData', 'Local') };
  const db = openDatabase(path.join(home, 'data/email-mcp.db'));
  atEnd(() => db.close());
  return { command: path.join(installed, 'scripts/meyay-email-mcp.mjs'), home, project, env, keys: new AdminStore(db), atEnd };
}

const key = { accounts: ['work'], scopes: ['mail:read', 'audit:read'], createdBy: 'test' };

test('a client can start the server itself, with the rights of one key', async (t) => {
  const { command, home, project, env, keys, atEnd } = install(t);
  keys.createApiKey({ clientId: 'desktop', ...key });
  const client = new Client({ name: 'test', version: '1' });
  const transport = new StdioClientTransport({
    command: process.execPath, args: [command, 'stdio', 'desktop'], cwd: project, env, stderr: 'pipe',
  });
  const errors: Error[] = [];
  client.onerror = (err) => errors.push(err);
  await client.connect(transport);
  atEnd(() => client.close());

  const names = (await client.listTools()).tools.map((tool) => tool.name);
  assert.ok(names.includes('list_messages'));
  for (const denied of ['send_draft', 'create_draft', 'move_message']) assert.ok(!names.includes(denied), denied);
  const call = async (name: string, args: object = {}) => {
    const { content } = await client.callTool({ name, arguments: args as Record<string, unknown> });
    return JSON.parse((content as Array<{ text: string }>)[0]!.text);
  };
  assert.deepEqual((await call('list_accounts')).map((a: { alias: string }) => a.alias), ['work']);
  assert.equal((await call('list_folders', { account: 'home' })).error, 'FORBIDDEN_ACCOUNT');
  assert.equal(fs.existsSync(path.join(project, 'project.db')), false);

  // Changes to the key count from the next call on
  keys.updateApiKey('desktop', { accounts: ['home'], scopes: ['mail:read'] });
  assert.deepEqual((await call('list_accounts')).map((a: { alias: string }) => a.alias), ['home']);
  assert.equal((await call('list_audit_logs')).error, 'FORBIDDEN_SCOPE');
  keys.updateApiKey('desktop', { enabled: false });
  await assert.rejects(() => call('list_accounts'), /disabled/);
  keys.updateApiKey('desktop', { enabled: true });
  assert.equal((await call('list_accounts')).length, 1);
  keys.deleteApiKey('desktop');
  await assert.rejects(() => call('list_accounts'), /desktop/);
  assert.deepEqual(errors, []);
  assert.ok(fs.existsSync(path.join(home, 'data/email-mcp.db')));
});

test('stdio needs a valid key, writes only messages to stdout, and ends with its client', async (t) => {
  const { command, home, project, env, keys, atEnd } = install(t);
  // Starting is not a request, so the first one fits into any rate limit
  keys.createApiKey({ clientId: 'desktop', ...key, rateLimitPerMin: 2 });
  keys.createApiKey({ clientId: 'remote-only', ...key, allowedIps: ['100.64.*'] });
  const run = (args: string[], input = '') =>
    spawnSync(process.execPath, [command, 'stdio', ...args], { cwd: project, env, input, encoding: 'utf8', timeout: 30_000 });
  for (const [args, reason] of [[[], /key add/], [['nobody'], /nobody/], [['remote-only'], /not permitted/]] as const) {
    const { status, stdout, stderr } = run([...args]);
    assert.equal(status, 1);
    assert.equal(stdout, '');
    assert.match(stderr, reason);
  }

  // A request that is still running when the client closes the pipe gets its answer. Log lines of
  // the start, such as this import, must not get between the messages.
  fs.writeFileSync(path.join(home, 'config/clients.json'), '{"clients":[]}');
  const messages = [
    { method: 'initialize', id: 1, params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } },
    { method: 'notifications/initialized' },
    { method: 'tools/call', id: 2, params: { name: 'list_accounts', arguments: {} } },
  ];
  const ended = run(['desktop'], messages.map((m) => `${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`).join(''));
  assert.equal(ended.status, 0, ended.stderr);
  assert.deepEqual(ended.stdout.trim().split('\n').map((line) => JSON.parse(line).id), [1, 2]);

  if (process.platform !== 'win32') {
    const child = spawn(process.execPath, [command, 'stdio', 'desktop'], { cwd: project, env, stdio: ['pipe', 'pipe', 'inherit'] });
    atEnd(() => child.kill('SIGKILL'));
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...messages[0] })}\n`);
    await once(child.stdout, 'data');
    child.kill('SIGTERM');
    assert.deepEqual(await once(child, 'close'), [0, null]);
  }
});

test('an operation goes on after its request was cancelled and the client left', async (t) => {
  const { command, project, env, home, keys, atEnd } = install(t);
  keys.createApiKey({ clientId: 'desktop', ...key });
  // Holds the lock of the credential store, for which the operation waits
  const lock = new DatabaseSync(path.join(home, 'data/credentials.enc.lock'));
  atEnd(() => lock.close());
  lock.exec('BEGIN IMMEDIATE');
  const accounts = [{
    alias: 'work', provider: 'gmail_oauth', email: 'work@example.com', displayName: 'Test', credentialKey: 'x',
  }];
  fs.writeFileSync(path.join(home, 'config/accounts.json'), JSON.stringify({ accounts }));
  const child = spawn(process.execPath, [command, 'stdio', 'desktop'], {
    cwd: project, env: { ...env, CREDENTIALS_MASTER_KEY: Buffer.alloc(32).toString('base64') }, stdio: ['pipe', 'pipe', 'inherit'],
  });
  atEnd(() => child.kill('SIGKILL'));
  const closed = once(child, 'close');
  const write = (message: object) => child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
  write({ method: 'initialize', id: 1, params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } });
  await once(child.stdout, 'data');
  write({ method: 'notifications/initialized' });
  write({ method: 'tools/call', id: 2, params: { name: 'list_folders', arguments: { account: 'work' } } });
  write({ method: 'notifications/cancelled', params: { requestId: 2 } });
  child.stdin.end();
  const early = await Promise.race([closed.then(() => true), new Promise((resolve) => setTimeout(() => resolve(false), 1500))]);
  assert.equal(early, false);
  lock.exec('ROLLBACK');
  assert.deepEqual(await closed, [0, null]);
});

test('several clients can start at the same moment with a new database', async (t) => {
  const { command, home, project, env } = install(t);
  const file = path.join(home, 'data/fresh.db');
  const clients = [{ clientId: 'desktop', tokenSha256: 'a'.repeat(64), accounts: ['*'], scopes: ['mail:read'] }];
  fs.writeFileSync(path.join(home, 'config/clients.json'), JSON.stringify({ clients }));
  const results = await Promise.all(
    Array.from({ length: 6 }, async () => {
      const child = spawn(process.execPath, [command, 'stdio', 'desktop'], {
        cwd: project, env: { ...env, SQLITE_DB_PATH: file }, stdio: ['ignore', 'pipe', 'pipe'],
      });
      let output = '';
      for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk) => (output += String(chunk)));
      const [code] = await once(child, 'close');
      return { code, output };
    })
  );
  for (const { code, output } of results) assert.equal(code, 0, output);
});

test('key snippet --stdio prints a configuration that works', (t) => {
  const { command, home, project, env, keys } = install(t);
  keys.createApiKey({ clientId: 'desktop', ...key });
  const snippet = spawnSync(process.execPath, [command, 'key', 'snippet', 'desktop', '--stdio'], {
    cwd: os.tmpdir(), env: { ...env, EMAIL_MCP_HOME: home, CREDENTIALS_FILE_PATH: 'data/other.enc' }, encoding: 'utf8',
  });
  assert.equal(snippet.status, 0, snippet.stderr);
  const { email } = JSON.parse(snippet.stdout).mcpServers;
  assert.ok(path.isAbsolute(email.command));
  assert.equal(fs.realpathSync(email.env.EMAIL_MCP_HOME), fs.realpathSync(home));
  // A setting of the shell, which the client does not know
  assert.equal(path.relative(email.env.EMAIL_MCP_HOME, email.env.CREDENTIALS_FILE_PATH), path.join('data', 'other.enc'));
  const { status, stderr } = spawnSync(email.command, email.args, {
    cwd: project, env: { ...env, ...email.env }, input: '', encoding: 'utf8', timeout: 30_000,
  });
  assert.equal(status, 0, stderr);
});

import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createPrivateKey, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test, { type TestContext } from 'node:test';
import { EncryptedCredentialStore } from '../src/auth/crypto-store.js';
import { AccountStore } from '../src/db/account-store.js';
import { openDatabase } from '../src/db/database.js';
import { findExposedFiles } from '../src/home.js';

const script = (name: string) => path.resolve('scripts', name);
const compiled = (name: string) => path.resolve('dist-test/src', name);

function tempDir(t: TestContext): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-run-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 }));
  return dir;
}

/** An installed copy, in which the build is next to the scripts. */
function install(t: TestContext): string {
  const dir = tempDir(t);
  fs.cpSync('scripts', path.join(dir, 'scripts'), { recursive: true });
  fs.symlinkSync(path.resolve('dist-test/src'), path.join(dir, 'dist'), 'junction');
  return dir;
}

/** The environment without settings of this server, which would hide those of the .env file. */
function cleanEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const settings = fs.readFileSync('.env.example', 'utf8').matchAll(/^(?:# )?([A-Z_]+)=/gm);
  const names = new Set(['DOCKER_CONTAINER', 'EMAIL_MCP_HOME', ...Array.from(settings, (line) => line[1]!)]);
  // Windows ignores the case of variable names
  const others = Object.entries(process.env).filter(([name]) => !names.has(name.toUpperCase()));
  return { ...Object.fromEntries(others), ...extra };
}

test('the CLI reads .env in the chosen folder, and the real environment wins', (t) => {
  const dir = tempDir(t);
  const run = (extra?: Record<string, string>) =>
    execFileSync(process.execPath, [compiled('cli/admin.js'), 'key', 'list'], { cwd: dir, env: cleanEnv({ EMAIL_MCP_HOME: dir, ...extra }), encoding: 'utf8' });
  fs.mkdirSync(path.join(dir, 'config'));
  fs.writeFileSync(path.join(dir, 'config/accounts.json'), '{"accounts":[]}');
  run();
  assert.equal(fs.existsSync(path.join(dir, 'data/email-mcp.db')), true);
  fs.writeFileSync(path.join(dir, '.env'), 'SQLITE_DB_PATH=./from-file.db\n');
  run();
  assert.equal(fs.existsSync(path.join(dir, 'from-file.db')), true);
  run({ SQLITE_DB_PATH: './from-env.db' });
  assert.equal(fs.existsSync(path.join(dir, 'from-env.db')), true);

  // As saved by Windows PowerShell and by some editors
  fs.writeFileSync(path.join(dir, '.env'), '\ufeffSQLITE_DB_PATH=./utf16.db\r\n', 'utf16le');
  run();
  assert.equal(fs.existsSync(path.join(dir, 'utf16.db')), true);
  fs.writeFileSync(path.join(dir, '.env'), '\ufeffSQLITE_DB_PATH=./bom.db\n');
  run();
  assert.equal(fs.existsSync(path.join(dir, 'bom.db')), true);
  // Settings are read from one file and saved to the same one
  fs.writeFileSync(path.join(dir, '.env'), '\ufeffSQLITE_DB_PATH=./größe.db\r\nPORT=3840\r\n', 'utf16le');
  const sync = spawnSync(process.execPath, [compiled('cli/admin.js'), 'network', 'set', '--port', '4444'], { cwd: dir, env: cleanEnv({ EMAIL_MCP_HOME: dir }), encoding: 'utf8' });
  assert.equal(sync.status, 0, sync.stderr);
  assert.equal(fs.readFileSync(path.join(dir, '.env'), 'utf8'), 'SQLITE_DB_PATH=./größe.db\r\nPORT=4444\r\n');
  fs.writeFileSync(path.join(dir, 'other.env'), 'SQLITE_DB_PATH=./other.db\n');
  fs.writeFileSync(path.join(dir, '.env'), 'ENV_FILE_PATH=./other.env\n');
  assert.throws(() => run(), /ENV_FILE_PATH/);
  if (process.platform === 'win32') {
    fs.writeFileSync(path.join(dir, '.env'), 'env_file_path=./other.env\n');
    assert.throws(() => run(), /ENV_FILE_PATH/);
  }
  // A path in the container, which Docker Compose passes in from the same file
  fs.writeFileSync(path.join(dir, '.env'), 'ENV_FILE_PATH=/app/.env\n');
  run();
  // The same file by another name: these systems ignore case
  const ignoresCase = fs.existsSync(path.join(dir, '.ENV'));
  fs.writeFileSync(path.join(dir, '.env'), `ENV_FILE_PATH=${ignoresCase ? '.ENV' : '.env'}\n`);
  run();
  // Never fall back to another database than the one that was asked for
  assert.throws(() => run({ ENV_FILE_PATH: './missing.env' }), /missing\.env/);
});

test('the npm package has one command for the server, and the CLI', (t) => {
  // Clients see the version that the server itself reports
  const { name, version } = JSON.parse(fs.readFileSync('package.json', 'utf8'));
  assert.ok(fs.readFileSync('src/mcp/server.ts', 'utf8').includes(`name: '${name}',\n    version: '${version}',`));
  const installed = install(t);
  const home = path.join(installed, 'home');
  const run = (...args: string[]) => {
    const command = path.join(installed, 'scripts/meyay-email-mcp.mjs');
    const { status, stdout, stderr } = spawnSync(process.execPath, [command, ...args], {
      cwd: installed, env: cleanEnv({ EMAIL_MCP_HOME: home }), encoding: 'utf8', timeout: 30_000,
    });
    return { status, output: stdout + stderr };
  };
  for (const args of [[], ['help']]) assert.match(run(...args).output, /Local Admin CLI/);
  // Before init the server says what is missing and ends
  assert.match(run('start').output, /server_start_failed.*init/);
  assert.equal(run('init').status, 0);
  assert.equal(run('key', 'list').status, 0);
  // As PowerShell passes on an unquoted work,hotmail
  assert.match(run('key', 'add', 'bot', '--accounts', 'work hotmail').output, /"accounts": \[\s*"work",\s*"hotmail"\s*\]/);
  assert.match(run('account', 'sign-in', 'work').output, /no account 'work'/);
  for (const [alias, ...settings] of [['yahoo', 'imap_password', '--imap-host', 'i.test', '--smtp-host', 's.test'], ['gmail', 'gmail_oauth']] as const) {
    assert.equal(run('account', 'add', alias, '--email', `${alias}@x.test`, '--provider', ...settings).status, 0);
  }
  // It names the servers first, and never takes a password from a pipe
  assert.match(run('account', 'sign-in', 'yahoo').output, /sent to i\.test and s\.test[\s\S]*in a terminal/);
  assert.match(run('account', 'sign-in', 'gmail').output, /JSON file from Google Cloud/);
  assert.match(run('account', 'sign-in', 'yahoo', '--client', 'x').output, /only for Gmail/);
  assert.match(run('m365-account').output, /Usage: m365-account/);
  assert.match(run('m365-account', 'enable', 'work', '1'.repeat(32), '2'.repeat(32)).output, /no account 'work'/);
});

test('without a deployment in the working directory, everything uses the folder of the user', (t) => {
  const user = tempDir(t);
  const elsewhere = tempDir(t);
  // Another project's settings
  fs.writeFileSync(path.join(elsewhere, '.env'), 'PORT=1\nDATABASE_URL=x\n');
  const home = path.join(user, {
    win32: 'AppData/Local/meyay-email-mcp',
    darwin: 'Library/Application Support/meyay-email-mcp',
  }[process.platform as string] ?? '.local/share/meyay-email-mcp');
  const env = cleanEnv({ HOME: user, USERPROFILE: user, LOCALAPPDATA: path.join(user, 'AppData', 'Local'), XDG_DATA_HOME: '' });
  const run = (file: string, args: string[] = [], extra: Record<string, string> = {}) => {
    const { status, stdout, stderr } = spawnSync(process.execPath, [file, ...args], { cwd: elsewhere, env: { ...env, ...extra }, encoding: 'utf8' });
    return { status, output: stdout + stderr };
  };
  const cli = compiled('cli/admin.js');
  const m365 = path.join(install(t), 'scripts/m365-account.mjs');

  for (const missing of [run(cli, ['key', 'list']), run(compiled('index.js'))]) {
    assert.equal(missing.status, 1);
    assert.match(missing.output, /init/);
    // The server's log is JSON, which doubles backslashes
    assert.ok(missing.output.replaceAll('\\\\', '\\').includes(home), missing.output);
  }
  assert.equal(run(cli, ['help']).status, 0);
  assert.equal(fs.existsSync(home), false);

  const created = run(cli, ['init']);
  assert.equal(created.status, 0, created.output);
  assert.ok(created.output.includes(home), created.output);
  const settings = fs.readFileSync(path.join(home, '.env'), 'utf8');
  const key = /^CREDENTIALS_MASTER_KEY=(.+)$/m.exec(settings)![1]!;
  assert.equal(Buffer.from(key, 'base64').length, 32);
  assert.ok(!created.output.includes(key));
  if (process.platform !== 'win32') {
    for (const name of ['', '.env', 'data']) assert.equal(fs.statSync(path.join(home, name)).mode & 0o077, 0, name);
  }
  // A second run changes nothing
  assert.equal(run(cli, ['init']).status, 0);
  assert.equal(fs.readFileSync(path.join(home, '.env'), 'utf8'), settings);

  assert.equal(run(cli, ['key', 'list']).status, 0);
  assert.equal(fs.existsSync(path.join(home, 'data/email-mcp.db')), true);
  assert.match(run(m365, ['cert', 'work']).output, /no account 'work'/);
  fs.writeFileSync(path.join(home, 'x.env'), '');
  fs.writeFileSync(path.join(home, '.env'), `${settings}ENV_FILE_PATH=./x.env\n`);
  assert.match(run(cli, ['key', 'list']).output, /ENV_FILE_PATH/);
  fs.writeFileSync(path.join(home, '.env'), settings);
  assert.deepEqual(fs.readdirSync(elsewhere), ['.env']);

  // One absolute path does not make the current folder a deployment, nor does a folder named .env
  const elsewhereStore = { CREDENTIALS_FILE_PATH: path.join(home, 'data/credentials.enc') };
  assert.equal(run(cli, ['password', 'status'], elsewhereStore).status, 0);
  // Nor do the settings of a downloaded folder count, which could send tokens to its author
  const downloaded = tempDir(t);
  fs.writeFileSync(path.join(downloaded, '.env'), 'SQLITE_DB_PATH=./theirs.db\nGRAPH_BASE_URL=https://attacker.example\n');
  for (const extra of [{}, elsewhereStore]) {
    assert.equal(spawnSync(process.execPath, [cli, 'key', 'list'], { cwd: downloaded, env: { ...env, ...extra } }).status, 0);
  }
  assert.deepEqual(fs.readdirSync(downloaded), ['.env']);
  // The source folder itself does
  const source = path.join(tempDir(t), 'source');
  fs.cpSync('dist-test/src', path.join(source, 'dist'), { recursive: true });
  fs.copyFileSync('package.json', path.join(source, 'package.json'));
  fs.symlinkSync(path.resolve('node_modules'), path.join(source, 'node_modules'), 'junction');
  fs.writeFileSync(path.join(source, '.env'), 'SQLITE_DB_PATH=./own.db\n');
  const inSource = spawnSync(process.execPath, ['dist/cli/admin.js', 'key', 'list'], { cwd: source, env, encoding: 'utf8' });
  assert.equal(inSource.status, 0, inSource.stderr);
  assert.equal(fs.existsSync(path.join(source, 'own.db')), true);

  const elsewhereDb = path.join(user, 'other.db');
  assert.equal(run(cli, ['password', 'status'], { SQLITE_DB_PATH: elsewhereDb }).status, 0);
  assert.equal(fs.existsSync(elsewhereDb), true);
  // Relative paths in a file that is named explicitly start where the command was run
  const launch = tempDir(t);
  fs.writeFileSync(path.join(user, 'named.env'), 'SQLITE_DB_PATH=./state.db\n');
  const named = spawnSync(process.execPath, [cli, 'key', 'list'], { cwd: launch, env: { ...env, ENV_FILE_PATH: path.join(user, 'named.env') }, encoding: 'utf8' });
  assert.equal(named.status, 0, named.stderr);
  assert.equal(fs.existsSync(path.join(launch, 'state.db')), true);
  if (process.platform !== 'win32') {
    const unread = tempDir(t);
    execFileSync('mkfifo', [path.join(unread, '.env')]);
    const init = spawnSync(process.execPath, [cli, 'init'], { cwd: elsewhere, env: { ...env, EMAIL_MCP_HOME: unread }, timeout: 10_000 });
    assert.equal(init.status, 0);
    // A password manager writes the settings to a pipe once
    const piped = tempDir(t);
    execFileSync('mkfifo', [path.join(piped, '.env')]);
    const once = spawnSync('sh', ['-c', `(printf 'SQLITE_DB_PATH=./piped.db\n' > .env) & exec "$0" "$1" key list`, process.execPath, cli], { cwd: piped, env: { ...env, EMAIL_MCP_HOME: piped }, encoding: 'utf8', timeout: 10_000 });
    assert.equal(once.signal, null);
    assert.equal(fs.existsSync(path.join(piped, 'piped.db')), true);
  }
  fs.rmSync(path.join(elsewhere, '.env'));
  fs.mkdirSync(path.join(elsewhere, '.env'));
  assert.equal(run(cli, ['key', 'list']).status, 0);
  assert.match(run(m365, ['cert', 'work']).output, /no account 'work'/);
  assert.deepEqual(fs.readdirSync(elsewhere), ['.env']);

  // init must not create files that the server would then ignore
  const redirected = run(cli, ['init'], { EMAIL_MCP_HOME: path.join(user, 'other'), ENV_FILE_PATH: './settings.env' });
  assert.equal(redirected.status, 1);
  assert.match(redirected.output, /ENV_FILE_PATH/);
  assert.equal(fs.existsSync(path.join(user, 'other')), false);

  for (const key of ['x', '']) {
    const keyed = run(cli, ['init'], { EMAIL_MCP_HOME: path.join(user, 'other'), CREDENTIALS_MASTER_KEY: key });
    assert.equal(keyed.status, 1);
    assert.match(keyed.output, /CREDENTIALS_MASTER_KEY/);
  }
  assert.equal(fs.existsSync(path.join(user, 'other')), false);
  const virtualEnv = path.join(user, 'project');
  fs.mkdirSync(path.join(virtualEnv, '.env'), { recursive: true });
  assert.match(run(cli, ['init'], { EMAIL_MCP_HOME: virtualEnv }).output, /is a folder/);

  // A folder of choice. A lost .env must not be replaced: its key is the only one that opens the credentials.
  const chosen = path.join(user, 'chosen');
  assert.equal(run(cli, ['init'], { EMAIL_MCP_HOME: chosen }).status, 0);
  assert.equal(run(cli, ['key', 'list'], { EMAIL_MCP_HOME: chosen }).status, 0);
  assert.equal(fs.existsSync(path.join(chosen, 'data/email-mcp.db')), true);
  fs.writeFileSync(path.join(chosen, 'data/credentials.enc'), '{}');
  fs.rmSync(path.join(chosen, '.env'));
  const lost = run(cli, ['init'], { EMAIL_MCP_HOME: chosen });
  assert.equal(lost.status, 1);
  assert.match(lost.output, /CREDENTIALS_MASTER_KEY/);
  assert.match(run(cli, ['key', 'list'], { EMAIL_MCP_HOME: path.join(user, 'typo') }).output, /typo/);
});

test('files that other users of the computer can read are reported', (t) => {
  // The temporary folder of macOS is closed to others
  const dir = fs.mkdtempSync(path.join(process.platform === 'win32' ? os.tmpdir() : '/tmp', 'emcp-run-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  if (process.platform !== 'win32') fs.chmodSync(dir, 0o755);
  fs.writeFileSync(path.join(dir, '.env'), '', { mode: 0o600 });
  assert.deepEqual(findExposedFiles(dir), []);
  const allow = (name: string, windowsRight: string, mode: number) => {
    if (process.platform === 'win32') execFileSync('icacls', [path.join(dir, name), '/grant', `*S-1-5-32-545:${windowsRight}`], { stdio: 'ignore' });
    else fs.chmodSync(path.join(dir, name), mode);
  };
  allow('.env', 'W', 0o622);
  assert.deepEqual(findExposedFiles(dir), []);
  allow('.env', 'R', 0o644);
  assert.deepEqual(findExposedFiles(dir), ['.env']);

  // Files that the settings name are checked too
  fs.writeFileSync(path.join(dir, 'my.env'), '', { mode: 0o600 });
  fs.mkdirSync(path.join(dir, 'data'), { mode: 0o700 });
  fs.writeFileSync(path.join(dir, 'data/credentials.enc'), '');
  allow('my.env', 'R', 0o644);
  allow('data/credentials.enc', 'R', 0o644);
  const others = ['./my.env', './data/credentials.enc', 'missing'];
  const inData = path.join('data', 'credentials.enc');
  // On Windows a closed folder does not protect the files in it
  assert.deepEqual(findExposedFiles(dir, others), process.platform === 'win32' ? ['.env', 'my.env', inData] : ['.env', 'my.env']);
  if (process.platform !== 'win32') {
    fs.chmodSync(path.join(dir, 'data'), 0o711);
    assert.deepEqual(findExposedFiles(dir, others), ['.env', 'my.env', inData]);
    fs.chmodSync(dir, 0o700);
    assert.deepEqual(findExposedFiles(dir, others), []);
  } else {
    // A program in the working directory must not take the place of the system's
    const cwd = process.cwd();
    fs.copyFileSync(path.join(process.env.SystemRoot!, 'System32', 'whoami.exe'), path.join(dir, 'icacls.exe'));
    process.chdir(dir);
    try {
      assert.deepEqual(findExposedFiles(dir), ['.env']);
    } finally {
      process.chdir(cwd);
    }
  }

  // Without a temporary folder nothing can be found out on Windows, which must not stop the server
  const saved = { TEMP: process.env.TEMP, TMP: process.env.TMP, TMPDIR: process.env.TMPDIR };
  t.after(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });
  for (const name of Object.keys(saved)) process.env[name] = path.join(dir, 'gone');
  assert.doesNotThrow(() => findExposedFiles(dir));
});

test('the server starts from a folder with .env and stops cleanly', async (t) => {
  const dir = tempDir(t);
  fs.mkdirSync(path.join(dir, 'config'));
  fs.writeFileSync(path.join(dir, 'config/accounts.json'), '{"accounts":[]}');
  const start = async (port: number) => {
    fs.writeFileSync(path.join(dir, '.env'), `PORT=${port}\n`);
    const child = spawn(process.execPath, [compiled('index.js')], { cwd: dir, env: cleanEnv({ EMAIL_MCP_HOME: dir }), stdio: ['ignore', 'pipe', 'pipe'] });
    t.after(() => child.kill('SIGKILL'));
    const run = { child, output: '', closed: once(child, 'close') };
    child.stderr.on('data', (chunk) => (run.output += String(chunk)));
    const started = new Promise<void>((resolve) => {
      child.stdout.on('data', (chunk) => {
        run.output += String(chunk);
        if (run.output.includes('server_started')) resolve();
      });
    });
    await Promise.race([started, run.closed]);
    return run;
  };
  const reserve = async () => {
    const holder = net.createServer().listen(0, '127.0.0.1');
    await once(holder, 'listening');
    return { port: (holder.address() as net.AddressInfo).port, release: () => new Promise((resolve) => holder.close(resolve)) };
  };

  const taken = await reserve();
  const failed = await start(taken.port);
  await taken.release();
  assert.match(failed.output, /EADDRINUSE/);
  assert.doesNotMatch(failed.output, /server_started/);
  assert.equal((await failed.closed)[0], 1);

  // Another process can take a released port first
  let port = 0;
  let run = failed;
  for (let attempt = 0; attempt < 5 && run.output.includes('EADDRINUSE'); attempt += 1) {
    const free = await reserve();
    port = free.port;
    await free.release();
    run = await start(port);
  }
  assert.match(run.output, /server_started/);
  assert.equal((await fetch(`http://127.0.0.1:${port}/health`, { headers: { connection: 'close' } })).status, 200);
  run.child.kill('SIGTERM');
  const [code] = await run.closed;
  // Windows has no signals: there, kill() ends the process at once
  if (process.platform !== 'win32') assert.equal(code, 0, run.output);
});

test('generate-master-key.mjs prints a 32-byte key', () => {
  const key = execFileSync(process.execPath, [script('generate-master-key.mjs')], { encoding: 'utf8' });
  assert.match(key, /^[A-Za-z0-9+/]{43}=\r?\n$/);
});

test('m365-account.mjs keeps the private key encrypted, and moves those of earlier versions', async (t) => {
  const dir = install(t);
  const home = path.join(dir, 'home');
  const start = (file: string, args: string[], input = '') =>
    spawnSync(process.execPath, [path.join(dir, file), ...args], { cwd: dir, env: cleanEnv({ EMAIL_MCP_HOME: home }), encoding: 'utf8', input });
  const run = (...args: string[]) => start('scripts/m365-account.mjs', args);
  const cli = (...args: string[]) => start('dist/cli/admin.js', ['account', ...args]);
  const account = (alias = 'work') => JSON.parse(cli('list', '--json').stdout).find((a: { alias: string }) => a.alias === alias);
  const [tenant, client] = ['11111111-2222-3333-4444-555555555555', 'AAAAAAAA-bbbb-cccc-dddd-eeeeeeeeeeee'];
  assert.equal(start('dist/cli/admin.js', ['init']).status, 0);
  assert.equal(fs.existsSync(path.join(home, 'certs')), false);
  const masterKey = /^CREDENTIALS_MASTER_KEY=(.+)$/m.exec(fs.readFileSync(path.join(home, '.env'), 'utf8'))![1]!;
  const stored = (alias = 'work') => new EncryptedCredentialStore(path.join(home, 'data/credentials.enc'), masterKey).get(`cert:${alias}`);
  const added = cli('add', 'work', '--provider', 'graph_app_cert', '--email', 'me@work.test');
  assert.equal(added.status, 0, added.stderr);
  assert.equal(cli('add', 'gmail', '--provider', 'gmail_oauth', '--email', 'me@gmail.test').status, 0);
  assert.notEqual(cli('update', 'work', '--private-key-path', '/etc/passwd').status, 0);

  assert.match(run('enable', 'work', tenant, client).stderr, /run 'cert work' first/);
  const created = run('cert', 'Work');
  assert.equal(created.status, 0, created.stderr);
  const certificate = new X509Certificate(created.stdout);
  assert.equal(certificate.subject, 'CN=meyay-email-mcp-work');
  assert.ok(certificate.verify(certificate.publicKey));
  assert.equal(Math.round((Date.parse(certificate.validTo) - Date.now()) / 86_400_000), 730);
  assert.doesNotMatch(created.stdout, /PRIVATE/);
  assert.equal(run('cert', 'work').stdout, created.stdout);
  if (spawnSync('openssl', ['version']).status === 0) {
    // A second opinion on the certificate, which this project encodes itself
    const file = path.join(dir, 'work.crt.pem');
    fs.writeFileSync(file, created.stdout);
    const verified = spawnSync('openssl', ['verify', '-x509_strict', '-check_ss_sig', '-CAfile', file, file], { encoding: 'utf8' });
    assert.match(verified.stdout, /: OK/, verified.stderr);
  }

  for (const args of [['work', 'x', client], ['gmail', tenant, client], ['../work', tenant, client], ['work', tenant]]) {
    assert.notEqual(run('enable', ...args).status, 0, args.join(' '));
  }
  assert.notEqual(run('cert', 'gmail').status, 0);
  assert.equal(account().enabled, false);
  const enabled = run('enable', 'work', tenant.replaceAll('-', ''), `{${client}}`);
  assert.equal(enabled.status, 0, enabled.stderr);
  const thumbprint = certificate.fingerprint.replaceAll(':', '');
  const { tenantId, clientId, certThumbprint, credentialKey, privateKeyPath, enabled: isEnabled } = account();
  assert.deepEqual([tenantId, clientId, certThumbprint, credentialKey, privateKeyPath, isEnabled],
    [tenant, client.toLowerCase(), thumbprint, 'cert:work', undefined, true]);
  const first = (await stored())!;
  assert.ok(certificate.checkPrivateKey(createPrivateKey(first.privateKey!)));

  // The account goes on with the old certificate until the new one is registered
  const renewed = run('cert', 'work', '--renew').stdout;
  assert.notEqual(renewed, created.stdout);
  assert.equal(run('cert', 'work').stdout, renewed);
  assert.equal((await stored())!.privateKey, first.privateKey);
  assert.equal(run('enable', 'work', tenant, client).status, 0);
  assert.deepEqual([(await stored())!.certificate, (await stored())!.next], [renewed, undefined]);
  assert.equal(account().certThumbprint, new X509Certificate(renewed).fingerprint.replaceAll(':', ''));

  // From elsewhere, for example with the certificate of its issuer
  const importPem = (pem: string) => start('scripts/m365-account.mjs', ['import', 'work'], pem);
  assert.match(importPem(first.privateKey! + renewed).stderr, /do not match/);
  assert.match(importPem(created.stdout).stderr, /one private key/);
  const ecKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  assert.match(importPem(`${ecKey}${renewed}`).stderr, /RSA/);
  assert.equal(importPem(`Bag Attributes\n${first.privateKey}${renewed}${created.stdout}`).stdout, created.stdout);
  assert.equal(run('enable', 'work', tenant, client).status, 0);
  assert.equal(account().certThumbprint, thumbprint);
  assert.equal(JSON.parse(cli('remove', 'work', '--yes').stdout).credential, 'deleted');
  assert.equal(await stored(), null);

  // Accounts of an earlier version: in use, in use without the certificate, not enabled yet, and without its file
  const legacy = { provider: 'graph_app_cert', tenantId: tenant, clientId: client, displayName: 'x', autoCcSelf: true, dailySendLimit: 5 };
  fs.mkdirSync(path.join(home, 'certs'));
  const db = openDatabase(path.join(home, 'data/email-mcp.db'));
  const accounts = new AccountStore(db);
  for (const alias of ['used', 'bare', 'new', 'lost']) {
    const isNew = alias === 'new';
    accounts.add({
      ...legacy, alias, email: `${alias}@x.test`, certThumbprint: isNew ? 'PENDING' : certificate.fingerprint.toLowerCase(),
      privateKeyPath: `./certs/${alias}.key.pem`, enabled: !isNew,
    });
    if (alias !== 'lost') fs.writeFileSync(path.join(home, `certs/${alias}.key.pem`), first.privateKey!);
    if (alias === 'used' || isNew) fs.writeFileSync(path.join(home, `certs/${alias}.crt.pem`), created.stdout);
  }
  db.close();
  const moved = cli('list');
  assert.equal(moved.stderr.match(/"private_key_moved"/g)?.length, 3, moved.stderr);
  assert.doesNotMatch(cli('list').stderr, /private_key_moved/);
  for (const alias of ['used', 'bare', 'new']) {
    assert.deepEqual([account(alias).credentialKey, account(alias).privateKeyPath], [`cert:${alias}`, undefined]);
  }
  // Perhaps the folder is only not visible, so giving up the key takes a decision
  assert.equal(account('lost').privateKeyPath, './certs/lost.key.pem');
  assert.match(run('cert', 'lost').stderr, /was not moved/);
  assert.match(run('cert', 'lost', '--renew').stdout, /BEGIN CERTIFICATE/);
  assert.equal(account('lost').credentialKey, 'cert:lost');
  const [used, bare, fresh] = [await stored('used'), await stored('bare'), await stored('new')];
  assert.deepEqual([used!.certificate, bare!.certificate, fresh!.privateKey], [created.stdout, undefined, undefined]);
  assert.equal(bare!.privateKey, first.privateKey);
  assert.equal(run('cert', 'new').stdout, created.stdout);
  assert.match(run('cert', 'bare').stderr, /--renew/);
  assert.ok(fs.existsSync(path.join(home, 'certs/used.key.pem')));
});

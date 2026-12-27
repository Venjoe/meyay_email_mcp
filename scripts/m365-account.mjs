#!/usr/bin/env node
/**
 *   node scripts/m365-account.mjs cert   <alias>
 *       Create certs/<alias>.key.pem and certs/<alias>.crt.pem if missing (needs openssl), then
 *       print the PUBLIC certificate. The private key never leaves this computer. With Docker, run
 *       this on the host, in the directory that holds .env: the container cannot write to certs/.
 *   node scripts/m365-account.mjs enable <alias> <tenantId> <clientId>
 *       Save the IDs and thumbprint in the account and enable it. With Docker, run this in the
 *       container: docker compose exec meyay-email-mcp node scripts/m365-account.mjs enable ...
 */
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import './load-env.mjs';

const USAGE = 'Usage: m365-account.mjs cert <alias> | enable <alias> <tenantId> <clientId>';

/** Accepts an ID with or without dashes or braces and returns it in the usual form. */
function parseId(id) {
  const parts = /^\{?([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})\}?$/i.exec(id);
  if (!parts) throw new Error(`Not a tenant or client ID: ${id}`);
  return parts.slice(1).join('-').toLowerCase();
}

function createPair(alias, keyPath, crtPath) {
  const result = spawnSync(
    'openssl',
    ['req', '-x509', '-newkey', 'rsa:3072', '-sha256', '-nodes', '-days', process.env.CERT_DAYS || '730',
      '-subj', `/CN=meyay-email-mcp-${alias}`, '-keyout', path.resolve(keyPath), '-out', path.resolve(crtPath)],
    // Windows looks for programs in the working directory first, where others may be able to write
    { encoding: 'utf8', cwd: process.platform === 'win32' ? os.homedir() : undefined }
  );
  if (result.status === 0) return;
  // Neither file existed before, so removing both leaves nothing half-made for the next run
  fs.rmSync(keyPath, { force: true });
  fs.rmSync(crtPath, { force: true });
  if (result.error?.code === 'ENOENT') throw new Error('openssl was not found. Install it, or add its folder to PATH.');
  throw new Error(`Creating the certificate failed:\n${result.error?.message ?? result.stderr}`);
}

/** Refuses a mismatched pair rather than registering a certificate that cannot sign in. */
function readCertificate(keyPath, crtPath) {
  const certificate = new crypto.X509Certificate(fs.readFileSync(crtPath));
  if (!certificate.checkPrivateKey(crypto.createPrivateKey(fs.readFileSync(keyPath)))) {
    throw new Error(`${keyPath} and ${crtPath} do not match.`);
  }
  return certificate;
}

async function enable(alias, tenantId, clientId, certThumbprint) {
  // Only this command needs the build
  const [{ loadConfig }, { AccountStore }, { AuditStore }, { openDatabase }, { AccountAdmin, importAccounts }] = await Promise.all(
    ['config', 'db/account-store', 'db/audit-store', 'db/database', 'services/account-admin'].map((name) => import(`../dist/${name}.js`))
  );
  const config = loadConfig();
  const db = openDatabase(config.sqliteDbPath);
  try {
    const accounts = new AccountStore(db);
    importAccounts(accounts, config.accountsConfigPath);
    if (accounts.get(alias).provider !== 'graph_app_cert') throw new Error(`${alias} is not a graph_app_cert account.`);
    const admin = new AccountAdmin({
      accounts, audit: new AuditStore(db), credentials: null, actor: 'cli:local', lockPath: config.sqliteDbPath,
    });
    // The path is also right in the container, which runs in /app
    const privateKeyPath = `./certs/${alias}.key.pem`;
    await admin.update(alias, { tenantId, clientId, certThumbprint, privateKeyPath, enabled: true });
  } finally {
    db.close();
  }
}

try {
  process.umask(0o077);
  const [command, alias, ...rawIds] = process.argv.slice(2);
  if (rawIds.length !== { cert: 0, enable: 2 }[command]) throw new Error(USAGE);
  if (!/^[a-z0-9_-]+$/i.test(alias ?? '')) throw new Error(`Invalid alias: ${alias}`);
  const ids = rawIds.map(parseId);
  if (command === 'cert') {
    if (!['.env', 'data', 'config'].some((name) => fs.existsSync(name))) {
      throw new Error(`${process.cwd()} holds no deployment. Run this from the deployment directory.`);
    }
    fs.mkdirSync('certs', { recursive: true });
  }
  // Files created by another user (for example through sudo) are unreadable in the container
  if (process.getuid && fs.existsSync('certs') && fs.statSync('certs').uid !== process.getuid()) {
    throw new Error('Run this as the owner of certs/, without sudo.');
  }

  const keyPath = `certs/${alias}.key.pem`;
  const crtPath = `certs/${alias}.crt.pem`;
  if (command === 'cert') {
    if (!fs.existsSync(keyPath) && !fs.existsSync(crtPath)) createPair(alias, keyPath, crtPath);
    process.stdout.write(readCertificate(keyPath, crtPath).toString());
  } else {
    if (!fs.existsSync(keyPath)) throw new Error(`Missing ${keyPath}; run 'cert ${alias}' first.`);
    const thumbprint = readCertificate(keyPath, crtPath).fingerprint.replaceAll(':', '');
    await enable(alias, ...ids, thumbprint);
    console.log(`${alias} enabled, certificate ${thumbprint}`);
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exitCode = 1;
}

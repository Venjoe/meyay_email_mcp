#!/usr/bin/env node
/**
 * Run on the computer that runs the server, in the directory that holds config/ and .env
 * or, without Docker, anywhere.
 *
 *   node scripts/m365-account.mjs cert   <alias>
 *       Create certs/<alias>.key.pem and certs/<alias>.crt.pem if missing (needs openssl), then
 *       print the PUBLIC certificate. The private key never leaves this computer.
 *   node scripts/m365-account.mjs enable <alias> <tenantId> <clientId>
 *       Back up the accounts file, fill in the IDs and thumbprint, enable the account.
 */
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import './load-env.mjs';

const ACCOUNTS = process.env.ACCOUNTS_CONFIG_PATH?.trim() || './config/accounts.json';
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
      '-subj', `/CN=email-mcp-server-${alias}`, '-keyout', path.resolve(keyPath), '-out', path.resolve(crtPath)],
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

function enable(alias, tenantId, clientId, thumbprint) {
  const original = fs.readFileSync(ACCOUNTS, 'utf8');
  const data = JSON.parse(original);
  const account = data.accounts.find((a) => a.alias === alias);
  if (account?.provider !== 'graph_app_cert') {
    throw new Error(`No graph_app_cert account named ${alias} in ${ACCOUNTS}.`);
  }
  Object.assign(account, {
    tenantId,
    clientId,
    certThumbprint: thumbprint,
    // Also right in the container, which runs in /app
    privateKeyPath: `./certs/${alias}.key.pem`,
    enabled: true,
  });
  // The random part keeps two runs within a second from sharing a backup
  const suffix = `${new Date().toISOString().replace(/[-:]|\..*/g, '')}-${crypto.randomBytes(3).toString('hex')}`;
  fs.writeFileSync(`${ACCOUNTS}.bak-${suffix}`, original, { flag: 'wx' });
  const tmp = `${ACCOUNTS}.tmp-${suffix}`;
  fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { flag: 'wx' });
  fs.renameSync(tmp, ACCOUNTS);
}

try {
  process.umask(0o077);
  const [command, alias, ...rawIds] = process.argv.slice(2);
  if (rawIds.length !== { cert: 0, enable: 2 }[command]) throw new Error(USAGE);
  if (!/^[a-z0-9_-]+$/.test(alias ?? '')) throw new Error(`Invalid alias: ${alias}`);
  const ids = rawIds.map(parseId);
  if (!fs.existsSync(ACCOUNTS)) throw new Error(`${ACCOUNTS} not found. Run this from the deployment directory.`);
  if (command === 'cert') fs.mkdirSync('certs', { recursive: true });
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
    enable(alias, ...ids, thumbprint);
    console.log(`${alias} enabled in ${ACCOUNTS}, certificate ${thumbprint}`);
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exitCode = 1;
}

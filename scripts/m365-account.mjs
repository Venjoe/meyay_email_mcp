#!/usr/bin/env node
/**
 * The certificate with which a `graph_app_cert` account signs in. Its private key is kept in the encrypted
 * credential store and never shown. With Docker, run this in the container:
 * docker compose exec meyay-email-mcp node scripts/m365-account.mjs ...
 *
 *   node scripts/m365-account.mjs cert   <alias> [--renew]
 *       Create a certificate if there is none, and print the PUBLIC part, to be registered in Entra.
 *       --renew creates a new one, while the account goes on with the old one until `enable`.
 *   node scripts/m365-account.mjs import <alias> < key-and-certificate.pem
 *       Use a certificate from elsewhere instead.
 *   node scripts/m365-account.mjs enable <alias> <tenantId> <clientId>
 *       After registering it: save the IDs in the account, switch to the certificate, enable the account.
 */
import { text } from 'node:stream/consumers';
import { readCertificatePair } from '../dist/auth/certificate.js';
import { EncryptedCredentialStore } from '../dist/auth/crypto-store.js';
import { loadConfig } from '../dist/config.js';
import { AccountStore } from '../dist/db/account-store.js';
import { AuditStore } from '../dist/db/audit-store.js';
import { openDatabase } from '../dist/db/database.js';
import { loadEnvFile } from '../dist/env.js';
import { AccountAdmin, importAccounts, movePrivateKeys } from '../dist/services/account-admin.js';

const USAGE = 'Usage: m365-account.mjs cert <alias> [--renew] | import <alias> | enable <alias> <tenantId> <clientId>';

/** Accepts an ID with or without dashes or braces and returns it in the usual form. */
function parseId(id) {
  const parts = /^\{?([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})\}?$/i.exec(id);
  if (!parts) throw new Error(`Not a tenant or client ID: ${id}`);
  return parts.slice(1).join('-').toLowerCase();
}

let db;
try {
  const args = process.argv.slice(2);
  const [command, name, ...rawIds] = args.filter((arg) => arg !== '--renew');
  const renew = args.includes('--renew');
  if (!name || rawIds.length !== { cert: 0, import: 0, enable: 2 }[command] || (renew && command !== 'cert')) throw new Error(USAGE);
  const [tenantId, clientId] = rawIds.map(parseId);
  const days = Number(process.env.CERT_DAYS || 730);
  if (!Number.isInteger(days) || days < 1 || days > 3650) throw new Error('CERT_DAYS must be a number from 1 to 3650.');
  if (command === 'import' && process.stdin.isTTY) {
    throw new Error(`Send the private key and the certificate as PEM text: cat key.pem crt.pem | m365-account import ${name}`);
  }

  loadEnvFile();
  const config = loadConfig();
  db = openDatabase(config.sqliteDbPath);
  const accounts = new AccountStore(db);
  importAccounts(accounts, config.accountsConfigPath);
  const credentials = config.credentialsMasterKey
    ? new EncryptedCredentialStore(config.credentialsFilePath, config.credentialsMasterKey)
    : null;
  await movePrivateKeys(accounts, credentials);
  const { alias } = accounts.get(name);
  const admin = new AccountAdmin({ accounts, audit: new AuditStore(db), credentials, actor: 'cli:local', lockPath: config.sqliteDbPath });
  if (command === 'enable') {
    const { certThumbprint } = await admin.enableCertificate(alias, { tenantId, clientId });
    console.log(`${alias} enabled, certificate ${certThumbprint}`);
  } else {
    const pair = command === 'import' ? readCertificatePair(await text(process.stdin)) : undefined;
    process.stdout.write(await admin.prepareCertificate(alias, { days, renew, pair }));
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exitCode = 1;
} finally {
  db?.close();
}

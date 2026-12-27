#!/usr/bin/env node
/**
 * Stores the app password of an `imap_password` account in the encrypted credential store. The
 * password is typed or pasted without being shown, and saved only after signing in to both the
 * IMAP and the SMTP server worked. Run it inside the container, with a terminal:
 *
 *   docker compose exec meyay-email-mcp node scripts/imap-password.mjs --account yahoo
 *
 * or, without Docker, `node scripts/imap-password.mjs --account yahoo` next to .env.
 */
import { EncryptedCredentialStore } from '../dist/auth/crypto-store.js';
import { loadConfig } from '../dist/config.js';
import { AccountStore } from '../dist/db/account-store.js';
import { openDatabase } from '../dist/db/database.js';
import { loadEnvFile } from '../dist/env.js';
import { ImapSession, passwordServers } from '../dist/providers/imap-session.js';
import { importAccounts } from '../dist/services/account-admin.js';

function readHidden(prompt) {
  const { stdin, stderr } = process;
  if (!stdin.isTTY) throw new Error('Run this in a terminal, so that the password can be entered without being shown.');
  return new Promise((resolve, reject) => {
    let value = '';
    const finish = (settle, result) => {
      stdin.setRawMode(false);
      stdin.pause();
      stderr.write('\n');
      settle(result);
    };
    stderr.write(prompt);
    stdin.setRawMode(true);
    stdin.setEncoding('utf8');
    stdin.on('data', (chunk) => {
      // Terminals may wrap pasted text in these markers
      for (const char of chunk.replace(/\x1b\[20[01]~/g, '')) {
        if (char === '\r' || char === '\n') return finish(resolve, value);
        if (char === '\x03' || char === '\x04') return finish(reject, new Error('Cancelled. Nothing was saved.'));
        if (char === '\x7f' || char === '\b') value = value.slice(0, -1);
        else value += char;
      }
    });
  });
}

try {
  const index = process.argv.indexOf('--account');
  const alias = index === -1 ? undefined : process.argv[index + 1];
  if (!alias) throw new Error('Usage: imap-password.mjs --account <alias>');
  loadEnvFile();
  const config = loadConfig();
  const db = openDatabase(config.sqliteDbPath);
  const accounts = new AccountStore(db);
  importAccounts(accounts, config.accountsConfigPath);
  const { config: account, version } = accounts.getStored(alias);
  if (account.provider !== 'imap_password') throw new Error(`'${alias}' is not an imap_password account.`);
  if (!config.credentialsMasterKey) throw new Error('CREDENTIALS_MASTER_KEY is required.');

  // Before the password is entered: the settings may have been changed by someone else
  console.error(`It will be sent to ${account.imapHost} and ${account.smtpHost}. Press Ctrl+C if these are not the servers of your provider.`);
  // Providers display app passwords in groups separated by spaces
  const password = (await readHidden(`App password for ${account.email} (not shown): `)).replace(/\s+/g, '');
  if (!password) throw new Error('No password entered. Nothing was saved.');
  const credential = { password, servers: passwordServers(account), accountHint: account.email, updatedAt: new Date().toISOString() };
  console.error(`Signing in to ${account.imapHost} and ${account.smtpHost} ...`);
  await new ImapSession(account, { get: async () => credential }).verify();
  await new EncryptedCredentialStore(config.credentialsFilePath, config.credentialsMasterKey).set(
    account.credentialKey,
    credential,
    () => {
      if (accounts.getStored(alias).version === version) return;
      throw new Error(`The account '${alias}' was changed meanwhile. Nothing was saved; run this again.`);
    }
  );
  console.log(`Saved the encrypted app password for ${account.email} under '${account.credentialKey}'.`);
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exitCode = 1;
}

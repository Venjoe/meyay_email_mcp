import fs from 'node:fs';
import readline from 'node:readline/promises';
import type { StoredAccount } from '../db/account-store.js';
import type { Operator, SignIns } from '../services/sign-in.js';

const operator: Operator = { actor: 'cli:local', isAllowed: () => true };

/** Asks for a secret without showing it. */
export function readHidden(prompt: string): Promise<string> {
  const { stdin, stderr } = process;
  if (!stdin.isTTY) throw new Error('Run this in a terminal, so that secrets can be entered without being shown.');
  return new Promise((resolve, reject) => {
    let value = '';
    const finish = (settle: () => void) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off('data', read);
      stderr.write('\n');
      settle();
    };
    const read = (chunk: string) => {
      // Terminals may wrap pasted text in these markers
      for (const char of chunk.replace(/\x1b\[20[01]~/g, '')) {
        if (char === '\r' || char === '\n') return finish(() => resolve(value));
        if (char === '\x03' || char === '\x04') return finish(() => reject(new Error('Cancelled. Nothing was saved.')));
        if (char === '\x7f' || char === '\b') value = value.slice(0, -1);
        else value += char;
      }
    };
    stderr.write(prompt);
    stdin.setRawMode(true);
    stdin.setEncoding('utf8');
    stdin.on('data', read);
    stdin.resume();
  });
}

async function ask(prompt: string): Promise<string> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    return await rl.question(prompt);
  } finally {
    rl.close();
  }
}

/** Nothing listens there. The browser shows the address, which is all that is needed. */
const redirectUri = 'http://127.0.0.1:8765/';

async function enterCode<T extends { verificationUri: string; userCode: string; finished: Promise<void> }>(email: string, code: T): Promise<T> {
  console.error(`Open ${code.verificationUri} in any browser, enter the code ${code.userCode} and sign in as ${email}.\nWaiting ...`);
  await code.finished;
  return code;
}

async function useBrowser(signIns: SignIns, email: string, page: { id: string; url: string; redirectUri: string }): Promise<void> {
  console.error(
    `Open this address in any browser and sign in as ${email}:\n\n${page.url}\n\n` +
      `At the end the browser cannot open a page that starts with ${page.redirectUri}. This is expected: copy its whole address.`
  );
  await signIns.finishInBrowser(page.id, await ask('Address: '));
}

/** `account sign-in`: the same as in the web console, for computers without a browser. */
export async function signIn(signIns: SignIns, { config: account, version }: StoredAccount, clientFile?: string): Promise<void> {
  const { alias, email } = account;
  if (clientFile !== undefined && account.provider !== 'gmail_oauth') throw new Error('--client is only for Gmail accounts.');

  if (account.provider === 'graph_app_cert') {
    throw new Error(`'${alias}' signs in with a certificate: use m365-account cert ${alias}. See scripts/setup-m365-app-notes.md.`);
  }
  if (account.provider === 'imap_password') {
    // Before the password is entered: the settings may have been changed by someone else
    console.error(`It will be sent to ${account.imapHost} and ${account.smtpHost}. Press Ctrl+C if these are not the servers of your provider.`);
    const password = await readHidden(`App password for ${email} (not shown): `);
    console.error('Signing in ...');
    await signIns.savePassword(alias, password, operator, version);
  } else {
    let started: { id: string };
    if (account.provider === 'graph_delegated_oauth') {
      started = await enterCode(email, await signIns.startMicrosoft(alias, operator, version));
    } else if (account.provider === 'imap_oauth') {
      console.error(`The tokens will be sent to ${account.imapHost} and ${account.smtpHost}. Press Ctrl+C if these are not the servers of your provider.`);
      const clientSecret = await readHidden('Client secret (not shown; empty if there is none, or to keep the stored one): ');
      const mail = await signIns.startMail(alias, operator, { clientSecret, redirectUri, seenVersion: version });
      if ('url' in mail) await useBrowser(signIns, email, mail);
      else await enterCode(email, mail);
      started = mail;
    } else {
      const start = (clientJson?: string) => signIns.startGoogle(alias, operator, { clientJson, redirectUri, seenVersion: version });
      const google = await start(clientFile === undefined ? undefined : fs.readFileSync(clientFile, 'utf8')).catch(async (err) => {
        if (err.code !== 'MISSING_GOOGLE_CLIENT' || !process.stdin.isTTY) throw err;
        // In a container the file is out of reach. Google writes it as one line
        return start(await readHidden('Paste the contents of client_secret_….json from Google Cloud (not shown): '));
      });
      started = google;
      await useBrowser(signIns, email, google);
    }
    const result = signIns.status(alias, started.id);
    if (result.status === 'failed') throw new Error(result.message);
  }
  console.log(`Signed in as ${email}. The sign-in is stored encrypted for '${alias}'.`);
}

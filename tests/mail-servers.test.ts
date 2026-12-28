import assert from 'node:assert/strict';
import { once } from 'node:events';
import fs from 'node:fs';
import net, { type AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test, { type TestContext } from 'node:test';
import tls from 'node:tls';
import { createCertificate } from '../src/auth/certificate.js';
import { parseAccount } from '../src/config.js';
import { ImapProvider } from '../src/providers/imap-provider.js';
import { ImapSession, type AccessTokens } from '../src/providers/imap-session.js';
import { tlsOptions } from '../src/providers/mail-tls.js';
import type { ImapAccountConfig } from '../src/types.js';

const EMAIL = 'me@x.test';
const PASSWORD = 'app-password';
/** Without a host name or address, so it only counts as the exact certificate that the account trusts. */
const pair = createCertificate('mail-test', 2);
const hasCode = (code: string) => (err: unknown) => (err as { code?: string }).code === code;
const xoauth2 = (token: string) => Buffer.from(`user=${EMAIL}\x01auth=Bearer ${token}\x01\x01`).toString('base64');

type Reply = (text: string) => void;

/** A line-based server. `answer` returns true to switch to TLS. */
async function listen(t: TestContext, isTls: boolean, greeting: string, answer: (line: string, reply: Reply, isSecure: boolean) => boolean | void) {
  const sockets = new Set<net.Socket>();
  const talk = (socket: net.Socket, isSecure: boolean) => {
    let rest = '';
    const read = (chunk: Buffer) => {
      rest += chunk.toString('latin1');
      for (let end = rest.indexOf('\r\n'); end !== -1; end = rest.indexOf('\r\n')) {
        const line = rest.slice(0, end);
        rest = rest.slice(end + 2);
        if (!answer(line, (text) => void socket.write(`${text}\r\n`), isSecure)) continue;
        socket.off('data', read);
        const secure = new tls.TLSSocket(socket, { isServer: true, key: pair.privateKey, cert: pair.certificate });
        secure.on('error', () => {});
        talk(secure, true);
      }
    };
    socket.on('data', read);
  };
  const greet = (socket: net.Socket) => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.write(`${greeting}\r\n`);
    talk(socket, isTls);
  };
  const server = isTls ? tls.createServer({ key: pair.privateKey, cert: pair.certificate }, greet) : net.createServer(greet);
  server.on('tlsClientError', () => {});
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    sockets.forEach((socket) => socket.destroy());
    server.close();
  });
  return (server.address() as AddressInfo).port;
}

interface Options {
  security?: 'tls' | 'starttls';
  offersStartTls?: boolean;
  capabilities?: string;
  /** The access tokens that both servers accept. */
  tokens?: string[];
  /** Whether the address counts, or only the token. */
  checksAddress?: boolean;
}

async function mailServers(t: TestContext, { security = 'tls', offersStartTls = true, capabilities = '', tokens = [], checksAddress = true }: Options = {}) {
  /** What the servers got, with whether it was encrypted. */
  const imap: string[] = [];
  const smtp: string[] = [];
  const isAccepted = (given = '') => {
    const text = Buffer.from(given, 'base64').toString();
    return tokens.some((token) => (checksAddress ? given === xoauth2(token) : text.includes(`Bearer ${token}\x01`)));
  };
  /** UIDs of the messages in the inbox. `beforeSearchReply` runs while a client waits for the result of a search. */
  const state = { inbox: new Set([5, 6]), marked: new Set<number>(), beforeSearchReply: undefined as (() => Promise<void>) | undefined };
  const imapPort = await listen(t, security === 'tls', '* OK ready', (line, reply, isSecure) => {
    imap.push(`${isSecure ? 'tls' : 'plain'} ${line.replace(/^\S+ /, '')}`);
    const [tag, ...words] = line.split(' ');
    const command = (words[0] === 'UID' ? words.slice(0, 2) : words.slice(0, 1)).join(' ').toUpperCase();
    const ok = (text = 'done') => reply(`${tag} OK ${text}`);
    const auth = (isRight: boolean) => (isRight ? ok() : reply(`${tag} NO [AUTHENTICATIONFAILED] no`));
    switch (command) {
      case 'CAPABILITY':
        reply(`* CAPABILITY IMAP4rev1 ID NAMESPACE SASL-IR AUTH=XOAUTH2 ${isSecure || !offersStartTls ? '' : 'STARTTLS LOGINDISABLED'} ${capabilities}`.replace(/ +/g, ' ').trim());
        return ok();
      case 'STARTTLS':
        ok();
        return true;
      case 'LOGIN':
        return auth(line.includes(PASSWORD));
      case 'AUTHENTICATE':
        return auth(isAccepted(words[2]));
      case 'ID':
        reply('* ID ("name" "Test" "vendor" "Test")');
        return ok();
      case 'NAMESPACE':
        reply('* NAMESPACE (("" "/")) NIL NIL');
        return ok();
      case 'LIST':
        reply('* LIST (\\HasNoChildren) "/" INBOX');
        reply('* LIST (\\HasNoChildren \\Trash) "/" Trash');
        return ok();
      case 'SELECT':
        reply('* 1 EXISTS');
        reply('* OK [UIDVALIDITY 7] ok');
        reply('* OK [UIDNEXT 9] ok');
        return ok('[READ-WRITE] done');
      case 'UID FETCH': {
        const headers = 'Message-ID: <m@x.test>\r\n\r\n';
        // The moved message in its new folder
        if (line.includes(' 9:* ')) reply(`* 2 FETCH (UID 9 FLAGS () BODY[HEADER.FIELDS (Message-ID)] {${headers.length}}\r\n${headers})`);
        else if (state.inbox.has(5)) reply(`* 1 FETCH (UID 5 FLAGS (${state.marked.has(5) ? '\\Deleted' : ''}) BODY[HEADER.FIELDS (Message-ID)] {${headers.length}}\r\n${headers})`);
        return ok();
      }
      case 'UID COPY':
        return ok(capabilities.includes('UIDPLUS') ? '[COPYUID 7 5 9] done' : 'done');
      case 'STATUS':
        reply('* STATUS Trash (UIDNEXT 9)');
        return ok();
      case 'UID SEARCH':
        // The result is from before what another client does meanwhile
        reply(`* SEARCH ${[...state.marked].join(' ')}`.trim());
        void (state.beforeSearchReply?.() ?? Promise.resolve()).then(() => ok());
        return;
      case 'UID STORE':
        state.marked.add(Number(words[2]));
        return ok();
      // Without a UID this removes everything that is marked, whoever marked it
      case 'EXPUNGE':
      case 'UID EXPUNGE':
        for (const uid of command === 'EXPUNGE' ? [...state.marked] : [Number(words[2])]) state.inbox.delete(uid);
        return ok();
      default:
        return ok();
    }
  });
  let isRefusing = false;
  let awaitsToken = false;
  const smtpPort = await listen(t, security === 'tls', '220 ready', (line, reply, isSecure) => {
    smtp.push(`${isSecure ? 'tls' : 'plain'} ${line}`);
    if (isRefusing) {
      isRefusing = false;
      return reply('535 5.7.8 no');
    }
    if (/^EHLO/i.test(line)) {
      if (!isSecure && offersStartTls) reply('250-STARTTLS');
      return reply('250 AUTH PLAIN XOAUTH2');
    }
    if (/^STARTTLS/i.test(line)) {
      if (!offersStartTls) return reply('502 unknown');
      reply('220 go');
      return true;
    }
    if (line === 'AUTH XOAUTH2') {
      awaitsToken = true;
      return reply('334');
    }
    if (awaitsToken || /^AUTH XOAUTH2 /i.test(line)) {
      if (line.startsWith('AUTH') && line.length > 510) return reply('500 5.5.6 too long');
      const given = awaitsToken ? line : line.split(' ')[2];
      awaitsToken = false;
      if (isAccepted(given)) return reply('235');
      isRefusing = true;
      return reply(`334 ${Buffer.from('{"status":"401"}').toString('base64')}`);
    }
    if (/^AUTH PLAIN /i.test(line)) {
      const isRight = Buffer.from(line.slice(11), 'base64').toString().endsWith(`\0${PASSWORD}`);
      return reply(isRight ? '235 ok' : '535 5.7.8 no');
    }
    return reply('250 ok');
  });
  const account = (settings: Record<string, unknown> = {}) =>
    parseAccount({
      alias: 'mail', provider: 'imap_password', email: EMAIL, displayName: 'x', credentialKey: 'mail', imapHost: '127.0.0.1', smtpHost: '127.0.0.1',
      imapPort, smtpPort, imapSecurity: security, smtpSecurity: security, tlsCertificate: pair.certificate, ...settings,
    }) as ImapAccountConfig;
  const session = (settings: Record<string, unknown> = {}, password = PASSWORD, accessTokens?: AccessTokens) => {
    const made = new ImapSession(account(settings), { get: async () => ({ password, accountHint: EMAIL, updatedAt: '' }) }, accessTokens);
    t.after(() => made.close());
    return made;
  };
  return { imap, smtp, state, session, account };
}

for (const security of ['tls', 'starttls'] as const) {
  test(`signs in to servers with ${security} that show the trusted certificate`, async (t) => {
    const { imap, smtp, session } = await mailServers(t, { security });
    await session().verify();
    const isPlain = (line: string) => line.startsWith('plain');
    assert.deepEqual(imap.filter(isPlain).map((line) => line.split(' ')[1]), security === 'tls' ? [] : ['CAPABILITY', 'STARTTLS']);
    assert.deepEqual(smtp.filter(isPlain).map((line) => line.split(' ')[1]), security === 'tls' ? [] : ['EHLO', 'STARTTLS']);

    // The name is told before the sign-in, and nothing about this computer
    const id = imap.findIndex((line) => line.startsWith('tls ID'));
    assert.ok(id !== -1 && id < imap.findIndex((line) => /LOGIN/.test(line)));
    assert.equal(imap[id], 'tls ID ("name" "meyay-email-mcp" "version" "1")');
  });

  test(`never signs in with ${security} to a server with another certificate`, async (t) => {
    const { imap, smtp, session } = await mailServers(t, { security });
    for (const tlsCertificate of [undefined, createCertificate('mail-test', 2).certificate]) {
      await assert.rejects(session({ tlsCertificate }).verify(), hasCode('UNTRUSTED_CERTIFICATE'));
      await assert.rejects(session({ tlsCertificate }).verifySending(), hasCode('SMTP_ERROR'));
    }
    assert.doesNotMatch([...imap, ...smtp].join('\n'), /LOGIN |AUTH/);
  });
}

test('sends nothing secret to a server that does not offer STARTTLS', async (t) => {
  const { imap, smtp, session } = await mailServers(t, { security: 'starttls', offersStartTls: false });
  t.mock.method(console, 'error', () => {});
  await assert.rejects(session().verify(), hasCode('IMAP_ERROR'));
  await assert.rejects(session().verifySending(), hasCode('SMTP_ERROR'));
  assert.doesNotMatch([...imap, ...smtp].join('\n'), /LOGIN|AUTH/);
});

test('the port decides about encryption unless the account says otherwise', async () => {
  const { imapSecurity, smtpSecurity } = await import('../src/providers/mail-tls.js');
  const of = (settings: object) => [imapSecurity(settings as ImapAccountConfig), smtpSecurity(settings as ImapAccountConfig)];
  assert.deepEqual(of({ imapPort: 993, smtpPort: 465 }), ['tls', 'tls']);
  assert.deepEqual(of({ imapPort: 143, smtpPort: 587 }), ['starttls', 'starttls']);
  assert.deepEqual(of({ imapPort: 1143, smtpPort: 1025 }), ['tls', 'starttls']);
  assert.deepEqual(of({ imapPort: 143, imapSecurity: 'tls', smtpPort: 465, smtpSecurity: 'starttls' }), ['tls', 'starttls']);
});

test('finds out whether the servers look at the address', async (t) => {
  for (const checksAddress of [true, false]) {
    const { account } = await mailServers(t, { tokens: ['t'], checksAddress });
    assert.equal(await ImapSession.checksAddress(account(), 't'), checksAddress);
  }
});

test('a certificate of the account comes on top of NODE_EXTRA_CA_CERTS, also in older Node.js', (t) => {
  const [extra, own] = [createCertificate('extra', 2).certificate.trim(), createCertificate('own', 2).certificate.trim()];
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-ca-')), 'extra.pem');
  fs.writeFileSync(file, extra);
  const { getCACertificates } = tls;
  const before = process.env.NODE_EXTRA_CA_CERTS;
  t.after(() => {
    Object.assign(tls, { getCACertificates });
    if (before === undefined) delete process.env.NODE_EXTRA_CA_CERTS;
    else process.env.NODE_EXTRA_CA_CERTS = before;
    fs.rmSync(path.dirname(file), { recursive: true, force: true });
  });
  Object.assign(tls, { getCACertificates: undefined });
  process.env.NODE_EXTRA_CA_CERTS = file;
  const trusted = () => tlsOptions({ tlsCertificate: own } as ImapAccountConfig)!.ca as string[];
  assert.deepEqual(trusted().slice(-2), [extra, own]);
  process.env.NODE_EXTRA_CA_CERTS = `${file}.missing`;
  assert.equal(trusted().length, tls.rootCertificates.length + 1);
});

test('a refused password is not tried again at once', async (t) => {
  const { imap, session } = await mailServers(t);
  const wrong = session({}, 'wrong');
  for (let i = 0; i < 2; i += 1) await assert.rejects(wrong.verify(), { code: 'MAIL_AUTH_FAILED', message: /account sign-in mail/ });
  assert.equal(imap.filter((line) => line.includes('LOGIN')).length, 1);
});

test('signs in with an access token, and with a new one if it is refused', async (t) => {
  const { imap, smtp, session } = await mailServers(t, { tokens: ['new'] });
  const asked: boolean[] = [];
  const tokens = (known: string[]): AccessTokens => ({
    getAccessToken: async (renew = false) => {
      asked.push(renew);
      if (renew && known.length > 1) known.shift();
      return known[0]!;
    },
  });
  await session({}, '', tokens(['old', 'new'])).verify();
  assert.deepEqual(asked, [false, true, false]);
  assert.equal(imap.filter((line) => line.includes('AUTHENTICATE')).length, 2);
  await session({}, '', tokens(['old', 'new'])).verifySending();
  assert.equal(smtp.filter((line) => line.includes('AUTH XOAUTH2')).length, 3);

  assert.doesNotMatch(smtp.join('\n'), /PLAIN/);

  // A long one does not fit into the command
  const long = 'x'.repeat(900);
  const other = await mailServers(t, { tokens: [long] });
  await other.session({}, '', tokens([long])).verifySending();
  await assert.rejects(other.session({}, '', tokens(['y'.repeat(900)])).verifySending(), hasCode('MAIL_AUTH_FAILED'));

  // One that stays refused is not tried again and again
  const refused = session({}, '', tokens(['bad']));
  const before = imap.length + smtp.length;
  await assert.rejects(refused.verify(), hasCode('MAIL_AUTH_FAILED'));
  const after = imap.length + smtp.length;
  await assert.rejects(refused.verifySending(), hasCode('MAIL_AUTH_FAILED'));
  assert.ok(after > before);
  assert.equal(imap.length + smtp.length, after);
});

for (const [capabilities, expected] of [
  ['UIDPLUS', ['UID COPY 5 Trash', 'UID STORE 5 +FLAGS (\\Deleted)', 'UID EXPUNGE 5']],
  ['', ['STATUS', 'UID COPY 5 Trash', 'UID STORE 5 +FLAGS (\\Deleted)']],
] as const) {
  test(`moves a message on a server with ${capabilities || 'neither MOVE nor UIDPLUS'}`, async (t) => {
    const { imap, state, session, account } = await mailServers(t, { capabilities });
    const provider = new ImapProvider(account(), session(), { defaultMaxChars: 1000 });
    const id = (path: string, uid: number) => Buffer.from(JSON.stringify([EMAIL, path, '7', uid])).toString('base64url');
    const moved = await provider.moveMessage(id('INBOX', 5), 'deleteditems');
    assert.equal(moved.newMessageId, id('Trash', 9));
    // Without UIDPLUS the original stays, marked as deleted
    assert.deepEqual([...state.inbox], capabilities ? [6] : [5, 6]);
    const sent = imap.map((line) => line.replace(/^tls /, '').replace(/ \(UIDNEXT\)$/, '')).filter((line) => /COPY|STORE|EXPUNGE|STATUS/.test(line));
    const unique = sent.filter((line, i) => line !== sent[i - 1]).map((line) => line.replace(/^STATUS.*/, 'STATUS').replace(/\.SILENT/, ''));
    assert.deepEqual(unique, expected);
    await assert.rejects(provider.getMessage(id('INBOX', 5), {}), hasCode('MESSAGE_NOT_FOUND'));
  });
}

test('without MOVE and UIDPLUS, a message that another client marks during a move is not removed', async (t) => {
  const { imap, state, session, account } = await mailServers(t);
  const provider = new ImapProvider(account(), session(), { defaultMaxChars: 1000 });
  const other = session();
  const markOther = () =>
    other.run('update message', async (client) => {
      await client.mailboxOpen('INBOX');
      await client.messageFlagsAdd('6', ['\\Deleted'], { uid: true });
    });
  // The worst moment: the first client was just told that nothing else is marked
  state.beforeSearchReply = markOther;
  await provider.moveMessage(Buffer.from(JSON.stringify([EMAIL, 'INBOX', '7', 5])).toString('base64url'), 'deleteditems');
  if (!state.marked.has(6)) await markOther();
  assert.deepEqual([...state.marked].sort(), [5, 6]);
  assert.deepEqual([...state.inbox], [5, 6]);
  assert.ok(!imap.some((line) => /EXPUNGE|CLOSE/.test(line)));
});

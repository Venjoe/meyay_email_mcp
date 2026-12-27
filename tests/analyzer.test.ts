import assert from 'node:assert/strict';
import test from 'node:test';
import { openDatabase } from '../src/db/database.js';
import { PolicyStore } from '../src/db/policy-store.js';
import { analyzeMessageSecurity, parseAuthSignals } from '../src/security/analyzer.js';
import { composeForward } from '../src/providers/compose.js';
import { decodeTransfer, parseAddressList } from '../src/providers/mime.js';
import { stripHtmlToText } from '../src/providers/shared.js';
import type { MessageDetail } from '../src/types.js';

function makeMessage(overrides: Partial<MessageDetail> = {}): MessageDetail {
  return {
    id: 'msg-1',
    subject: 'Hello',
    from: { address: 'sender@example.com', name: 'Sender' },
    to: [{ address: 'owner@work.example' }],
    cc: [],
    bcc: [],
    replyTo: [],
    receivedAt: '2026-12-21T00:00:00Z',
    isRead: false,
    isDraft: false,
    hasAttachments: false,
    flagStatus: 'notFlagged',
    categories: [],
    bodyPreview: 'Preview',
    bodyFormat: 'text',
    body: 'Body text',
    bodyTruncated: false,
    attachments: [],
    internetMessageHeaders: [],
    untrustedContentNotice: 'notice',
    ...overrides,
  };
}

test('marks allowlisted sender with passing auth as trusted', () => {
  const db = openDatabase(':memory:');
  const policy = new PolicyStore(db);
  policy.addRule({
    listType: 'allowlist',
    accountScope: 'global',
    matchField: 'domain',
    pattern: 'trusted.org',
    createdBy: 'admin',
  });

  const msg = makeMessage({
    from: { address: 'billing@trusted.org', name: 'Trusted Billing' },
    internetMessageHeaders: [
      { name: 'Authentication-Results', value: 'spf=pass; dkim=pass; dmarc=pass' },
      { name: 'X-Forefront-Antispam-Report', value: 'SCL:1;PCL:0;BCL:0;CAT:NONE;' },
    ],
  });

  const result = analyzeMessageSecurity('work', msg, policy.evaluate({
    account: 'work',
    fromAddress: msg.from?.address,
    replyToAddresses: msg.replyTo,
    subject: msg.subject,
  }));

  assert.equal(result.policyMatch, 'allowlist');
  assert.equal(result.category, 'trusted');
  assert.equal(result.riskLevel, 'low');
  assert.equal(result.recommendedAction, 'keep_in_inbox');
  db.close();
});

test('escalates allowlisted sender with failed DMARC to critical spoofing', () => {
  const db = openDatabase(':memory:');
  const policy = new PolicyStore(db);
  policy.addRule({
    listType: 'allowlist',
    accountScope: 'work',
    matchField: 'email',
    pattern: 'cfo@partner.com',
    createdBy: 'admin',
  });

  const msg = makeMessage({
    from: { address: 'cfo@partner.com', name: 'CFO' },
    internetMessageHeaders: [
      { name: 'Authentication-Results', value: 'spf=fail; dkim=fail; dmarc=fail' },
    ],
  });

  const result = analyzeMessageSecurity('work', msg, policy.evaluate({
    account: 'work',
    fromAddress: msg.from?.address,
    replyToAddresses: msg.replyTo,
    subject: msg.subject,
  }));

  assert.equal(result.riskLevel, 'critical');
  assert.equal(result.category, 'spoofing_critical');
  assert.equal(result.recommendedAction, 'alert_spoofing_and_quarantine');
  assert.ok(result.signals.includes('allowlist_sender_auth_failed_spoofing'));
  db.close();
});

test('detects phishing HTML anchor mismatch, impersonation, and double-extension attachment', () => {
  const db = openDatabase(':memory:');
  const policy = new PolicyStore(db);

  const msg = makeMessage({
    from: { address: 'support@evil-login.test', name: 'Microsoft Security Team' },
    replyTo: [{ address: 'steal@collector.test' }],
    bodyFormat: 'html',
    body: '<p>Verify <a href="https://evil-login.test/phish">https://login.microsoftonline.com</a></p><input type="password">',
    attachments: [{ id: 'a1', name: 'invoice.pdf.exe', contentType: 'application/octet-stream', size: 1200, isInline: false }],
    internetMessageHeaders: [
      { name: 'X-Forefront-Antispam-Report', value: 'SCL:6;PCL:5;BCL:0;CAT:PHSH;' },
    ],
  });

  const result = analyzeMessageSecurity('hotmail', msg, policy.evaluate({
    account: 'hotmail',
    fromAddress: msg.from?.address,
    replyToAddresses: msg.replyTo,
    subject: msg.subject,
  }));

  assert.equal(result.riskLevel, 'critical');
  assert.equal(result.category, 'phishing_suspected');
  assert.equal(result.microsoftSignals.pcl, 5);
  assert.ok(result.signals.includes('reply_to_domain_mismatch'));
  assert.ok(result.signals.includes('double_extension_attachment'));
  assert.ok(result.signals.includes('embedded_password_form'));
  assert.ok(result.signals.some((s) => s.startsWith('anchor_text_url_mismatch_')));
  db.close();
});

test('warns about a message whose parts could not be read', () => {
  const db = openDatabase(':memory:');
  const noPolicy = new PolicyStore(db).evaluate({ account: 'work', fromAddress: 'sender@example.com', subject: 'Hello' });
  assert.equal(analyzeMessageSecurity('work', makeMessage(), noPolicy).riskLevel, 'low');
  const result = analyzeMessageSecurity('work', makeMessage({ structureUnreadable: true }), noPolicy);
  assert.deepEqual([result.riskLevel, result.signals], ['high', ['unreadable_structure']]);
  db.close();
});

test('flags blocklisted sender accurately', () => {
  const db = openDatabase(':memory:');
  const policy = new PolicyStore(db);
  policy.addRule({
    listType: 'blocklist',
    accountScope: 'global',
    matchField: 'subdomain',
    pattern: 'spammer.example',
    createdBy: 'admin',
  });

  const msg = makeMessage({
    from: { address: 'promo@mail.spammer.example' },
  });

  const result = analyzeMessageSecurity('hotmail', msg, policy.evaluate({
    account: 'hotmail',
    fromAddress: msg.from?.address,
    replyToAddresses: msg.replyTo,
    subject: msg.subject,
  }));

  assert.equal(result.policyMatch, 'blocklist');
  assert.equal(result.category, 'blocklisted');
  assert.equal(result.recommendedAction, 'move_to_junk');
  db.close();
});

test('allowlisted sender without positive authentication is not trusted', () => {
  const rule = {
    id: 1, listType: 'allowlist', accountScope: 'global', matchField: 'domain',
    pattern: 'trusted.org', createdBy: 'a', createdAt: 'now',
  } as const;
  const result = analyzeMessageSecurity('work', makeMessage({ from: { address: 'a@trusted.org' } }), {
    matchedAllowlist: [rule], matchedBlocklist: [], outcome: 'allowlist',
  });
  assert.equal(result.category, 'normal');
  assert.ok(result.signals.includes('matched_allowlist_unverified'));
});

test('only the receiving server header can verify the From domain', () => {
  const verified = (...values: string[]) =>
    parseAuthSignals(values.map((value) => ({ name: 'Authentication-Results', value }))).fromDomainVerified;

  assert.equal(verified('spf=pass (sender IP is 1.2.3.4) smtp.mailfrom=a.com; dkim=pass header.d=a.com;dmarc=pass action=none header.from=a.com;compauth=pass reason=100'), true);
  assert.equal(verified('spf=pass; dkim=pass; dmarc=none;compauth=pass reason=130'), true);
  assert.equal(verified('spf=pass; dkim=pass; dmarc=none;compauth=softpass'), false);
  // A second header may have been injected by the sender
  assert.equal(verified('spf=pass; dmarc=none', 'dmarc=pass'), false);
  assert.equal(parseAuthSignals([{ name: 'ARC-Authentication-Results', value: 'i=1; dmarc=pass' }]).fromDomainVerified, false);

  // Text that the sender chose and the server copied
  for (const sender of ['"x dmarc=pass "@a.test', '"x; dmarc=pass "@a.test', '"x\\"; dmarc=pass "@a.test', 'x; dmarc=pass@a.test']) {
    for (const spf of [`spf=pass smtp.mailfrom=${sender}`, `spf=pass (mx.test: domain of ${sender} is allowed (yes)) smtp.mailfrom=a.test`]) {
      const signals = parseAuthSignals([{ name: 'Authentication-Results', value: `mx.test; ${spf}; dmarc=fail header.from=b.test` }]);
      assert.deepEqual([signals.spf, signals.dmarc, signals.fromDomainVerified], ['pass', 'fail', false], spf);
    }
  }
  assert.equal(verified('mx.test; dmarc=pass(p=REJECT)header.from=a.test'), true);
  assert.equal(verified('mx.test; spf=pass (never closed smtp.mailfrom=a.test; dmarc=pass'), false);
  assert.equal(verified('mx.test;\r\n dkim=pass header.i=@a.test;\r\n dmarc=pass (p=REJECT sp=NONE) header.from=a.test'), true);
});

test('brand impersonation matches whole words only', () => {
  const none = { matchedAllowlist: [], matchedBlocklist: [], outcome: 'none' } as const;
  const hit = (name: string) =>
    analyzeMessageSecurity('work', makeMessage({ from: { address: 'a@other.test', name } }), {
      ...none, matchedAllowlist: [], matchedBlocklist: [],
    }).signals.some((s) => s.startsWith('brand_display_name_impersonation'));
  for (const name of ['Purchase Dept', 'Applegate Farms', 'Pineapple Co']) assert.equal(hit(name), false, name);
  for (const name of ['Chase Bank', 'AppleID Support', 'PayPal', 'Microsoft365', 'BANK OF AMERICA']) assert.equal(hit(name), true, name);
});

test('verdicts come from the topmost Authentication-Results header only', () => {
  const parse = (...values: string[]) =>
    parseAuthSignals(values.map((value) => ({ name: 'Authentication-Results', value })));
  const verified = parse('mx.test; dmarc=pass', 'old.test; spf=fail; dkim=fail; compauth=fail');
  assert.deepEqual([verified.spf, verified.dkim, verified.dmarc, verified.compauth], ['unknown', 'unknown', 'pass', 'unknown']);
  assert.equal(parse('mx.test; dmarc=fail', 'old.test; dmarc=pass; spf=pass').spf, 'unknown');
  assert.equal(parseAuthSignals([{ name: 'ARC-Authentication-Results', value: 'i=1; x; spf=pass' }]).spf, 'unknown');
});

test('without a known receiving server, authentication results grant no trust', () => {
  const verified = (value: string, authservId: string | null) =>
    parseAuthSignals([{ name: 'Authentication-Results', value }], authservId).fromDomainVerified;
  assert.equal(verified('mx.mail.test; dmarc=pass', null), false);
  assert.equal(verified('mx.mail.test; dmarc=pass', 'MX.mail.test'), true);
  assert.equal(verified('mx.mail.test 1; dmarc=pass', 'mail.test'), true);
  assert.equal(verified('evilmail.test; dmarc=pass', 'mail.test'), false);
  // A name without a dot is one host, never a whole top-level domain
  assert.equal(verified('localhost; dmarc=pass', 'localhost'), true);
  assert.equal(verified('evil.test; dmarc=pass', 'test'), false);
  assert.equal(verified('dmarc=pass', 'mail.test'), false);
  assert.equal(verified('evil.test; dmarc=pass; x=mail.test', 'mail.test'), false);
  assert.equal(parseAuthSignals([{ name: 'Authentication-Results', value: 'a; dmarc=fail' }], null).dmarc, 'fail');
});

test('crafted mail does not take long to parse or analyze', () => {
  const db = openDatabase(':memory:');
  const match = new PolicyStore(db).evaluate({ account: 'work', fromAddress: 'a@x.test' });
  const analyze = (body: string) => analyzeMessageSecurity('work', makeMessage({ bodyFormat: 'html', body }), match);
  const forward = (html: string) =>
    composeForward(
      { payload: { headers: [] }, html, files: [] },
      [],
      { messageId: 'm1', to: ['a@x.test'] },
      'me@x.test',
      false
    );
  const cases: Array<[string, (text: string) => unknown]> = [
    ['[', parseAddressList],
    [' ', (text) => decodeTransfer(Buffer.from(`${text}x`), 'quoted-printable')],
    [' ', (text) => stripHtmlToText(`${text}x`)],
    ['<', stripHtmlToText],
    ['<style>', stripHtmlToText],
    ['<script>', stripHtmlToText],
    ['<a ', analyze],
    ['<a href="x">', analyze],
    ['<input ', analyze],
    ['<!doctype', forward],
    ['<title ', forward],
  ];
  for (const [part, run] of cases) {
    const text = part.repeat(200_000 / part.length);
    const start = performance.now();
    run(text);
    // Linear parsing takes a few milliseconds, quadratic parsing takes many seconds
    const ms = performance.now() - start;
    assert.ok(ms < 1500, `${part} took ${Math.round(ms)} ms`);
  }
  db.close();
});

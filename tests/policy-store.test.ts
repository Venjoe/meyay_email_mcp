import assert from 'node:assert/strict';
import test from 'node:test';
import { openDatabase } from '../src/db/database.js';
import { PolicyStore } from '../src/db/policy-store.js';

test('sender-controlled fields never grant allowlist trust', () => {
  const db = openDatabase(':memory:');
  const store = new PolicyStore(db);
  for (const matchField of ['reply_to_domain', 'subject_keyword'] as const) {
    assert.throws(
      () => store.addRule({ listType: 'allowlist', accountScope: 'global', matchField, pattern: 'partner.com', createdBy: 'a' }),
      (err: unknown) => (err as { code?: string }).code === 'INVALID_ALLOWLIST_FIELD'
    );
    // Rules persisted by earlier versions are ignored too
    db.prepare(
      "INSERT INTO policy_rules (list_type, account_scope, match_field, pattern, created_by, created_at) VALUES ('allowlist', 'global', ?, 'partner.com', 'a', 'now')"
    ).run(matchField);
  }
  const match = store.evaluate({
    account: 'work',
    fromAddress: 'x@evil.test',
    replyToAddresses: [{ address: 'x@partner.com' }],
    subject: 'about partner.com',
  });
  assert.equal(match.outcome, 'none');
  db.close();
});

test('supports global and account-scoped allowlist/blocklist matching', () => {
  const db = openDatabase(':memory:');
  const store = new PolicyStore(db);

  store.addRule({
    listType: 'allowlist',
    accountScope: 'work',
    matchField: 'domain',
    pattern: '@Example.com',
    reason: 'Partner',
    createdBy: 'admin',
  });

  store.addRule({
    listType: 'blocklist',
    accountScope: 'global',
    matchField: 'subject_keyword',
    pattern: 'crypto giveaway',
    createdBy: 'admin',
  });

  const workMatch = store.evaluate({
    account: 'work',
    fromAddress: 'alice@example.com',
    subject: 'Quarterly update',
  });
  assert.equal(workMatch.outcome, 'allowlist');

  const hotmailNoAllow = store.evaluate({
    account: 'hotmail',
    fromAddress: 'alice@example.com',
    subject: 'Quarterly update',
  });
  assert.equal(hotmailNoAllow.outcome, 'none');

  const blockHit = store.evaluate({
    account: 'hotmail',
    fromAddress: 'anyone@other.com',
    subject: 'URGENT Crypto Giveaway now',
  });
  assert.equal(blockHit.outcome, 'blocklist');

  // Blocklist takes precedence over allowlist on conflict
  const conflict = store.evaluate({
    account: 'work',
    fromAddress: 'alice@example.com',
    subject: 'crypto giveaway',
  });
  assert.equal(conflict.outcome, 'blocklist');

  const rules = store.listRules({ account: 'work' });
  assert.equal(rules.length, 2);
  assert.equal(store.removeRule(rules[0]!.id), true);
  assert.equal(store.listRules({ account: 'work' }).length, 1);

  db.close();
});

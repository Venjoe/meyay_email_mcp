import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';

test('hotmail-oauth.mjs refuses to start without --email', () => {
  // No credentials in the environment, so a regression cannot reach the network.
  const result = spawnSync(process.execPath, ['scripts/hotmail-oauth.mjs'], { env: {}, encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /--email/);
});

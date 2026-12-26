import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

test('hotmail-oauth.mjs refuses to start without --email', () => {
  // No credentials in the environment or in a .env file, so a regression cannot reach the network.
  const result = spawnSync(process.execPath, [path.resolve('scripts/hotmail-oauth.mjs')], { cwd: os.tmpdir(), env: {}, encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /--email/);
});

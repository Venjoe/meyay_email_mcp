import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { AppError } from '../types.js';

const WAIT_MS = 60_000;
const POLL_MS = 50;
const SQLITE_BUSY = 5;

/**
 * Runs `task` while no other process holds the lock for `filePath`. The lock is a write transaction
 * on an empty SQLite file, i.e. a lock of the operating system: it also works between the container
 * and scripts on the host, and it ends with its process, so it can never be left behind.
 * scripts/hotmail-oauth.mjs, which must run without a build, takes the same lock with its own copy.
 */
export async function withFileLock<T>(
  filePath: string,
  task: () => Promise<T>,
  busy = { code: 'CREDENTIAL_STORE_BUSY', message: 'Another process is using the credential store. Try again.' }
): Promise<T> {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const lock = new DatabaseSync(`${filePath}.lock`);
  try {
    const deadline = Date.now() + WAIT_MS;
    for (;;) {
      try {
        lock.exec('BEGIN IMMEDIATE');
        break;
      } catch (err) {
        if ((err as { errcode?: number }).errcode !== SQLITE_BUSY) throw err;
        if (Date.now() > deadline) {
          throw new AppError(busy.code, busy.message, 503);
        }
      }
      await sleep(POLL_MS);
    }
    return await task();
  } finally {
    // Closing ends the transaction, which releases the lock
    lock.close();
  }
}

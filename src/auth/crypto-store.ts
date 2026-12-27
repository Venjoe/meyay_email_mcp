import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { AppError } from '../types.js';
import type { CertificatePair } from './certificate.js';
import { withFileLock } from './file-lock.js';

export type MailServer = 'imap' | 'smtp';

export interface StoredCredential {
  /** Set for OAuth accounts. */
  refreshToken?: string;
  /** Set for IMAP accounts. */
  password?: string;
  /** IMAP accounts only: the servers that the sign-in was made for. Missing in entries of earlier versions. */
  servers?: string;
  /** Set for Microsoft 365 accounts, as PEM text. A key that was imported from an earlier version can lack the certificate. */
  privateKey?: string;
  certificate?: string;
  /** Waits until the certificate is registered. The server uses it once its thumbprint is the one of the account. */
  next?: CertificatePair;
  updatedAt: string;
  /** Set while the mail server or the sign-in service refuses it, so that a person has to sign in again. */
  refusedAt?: string;
  /** IMAP accounts only: which of the two servers refuse the password. */
  refusedBy?: MailServer[];
  accountHint?: string;
  /** Google requires both with every refresh. Other services may want only the secret, or none. */
  clientId?: string;
  clientSecret?: string;
  /** Google web clients only: the address registered for them. */
  redirectUri?: string;
}

interface CredentialEnvelope {
  version: 1;
  iv: string;
  tag: string;
  ciphertext: string;
}

type CredentialMap = Record<string, StoredCredential>;

/**
 * AES-256-GCM encrypted credential store with atomic writes. Changes are serialized by a
 * mutex within this process and a file lock against others, such as the CLI.
 * Designed for safely rotating OAuth2 refresh tokens without race conditions.
 */
export class EncryptedCredentialStore {
  private readonly filePath: string;
  private readonly key: Buffer;
  private mutex: Promise<void> = Promise.resolve();

  constructor(filePath: string, masterKeyBase64: string) {
    this.filePath = path.resolve(filePath);
    const decoded = Buffer.from(masterKeyBase64, 'base64');
    if (decoded.length !== 32) {
      throw new AppError(
        'INVALID_MASTER_KEY',
        'CREDENTIALS_MASTER_KEY must decode to exactly 32 bytes (base64).',
        500
      );
    }
    this.key = decoded;
  }

  private async withLock<T>(fn: () => Promise<T>): Promise<T> {
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = this.mutex;
    this.mutex = prev.then(() => next);
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private readMapSync(): CredentialMap {
    if (!fs.existsSync(this.filePath)) {
      return {};
    }
    const raw = JSON.parse(fs.readFileSync(this.filePath, 'utf8')) as CredentialEnvelope;
    if (raw.version !== 1 || !raw.iv || !raw.tag || !raw.ciphertext) {
      throw new AppError('CORRUPT_CREDENTIAL_STORE', 'Invalid encrypted credential store format.', 500);
    }
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.key, Buffer.from(raw.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(raw.tag, 'base64'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(raw.ciphertext, 'base64')),
      decipher.final(),
    ]);
    return JSON.parse(decrypted.toString('utf8')) as CredentialMap;
  }

  private writeMapAtomicSync(map: CredentialMap): void {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.key, iv);
    const plaintext = Buffer.from(JSON.stringify(map, null, 2), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    const envelope: CredentialEnvelope = {
      version: 1,
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };

    const tmpPath = `${this.filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(envelope, null, 2), { mode: 0o600 });
    fs.renameSync(tmpPath, this.filePath);
    try {
      fs.chmodSync(this.filePath, 0o600);
    } catch {
      // Best-effort on non-POSIX filesystems
    }
  }

  async get(key: string): Promise<StoredCredential | null> {
    return this.withLock(async () => {
      const map = this.readMapSync();
      return map[key] ?? null;
    });
  }

  /**
   * `check` can still refuse by throwing at the last moment, when nobody else can change an entry. `then` runs
   * after the entry was written. If it fails, everything is as before.
   */
  async set(key: string, credential: StoredCredential, check?: () => void, then?: () => void): Promise<void> {
    return this.withLock(async () => {
      await withFileLock(this.filePath, async () => {
        // First, so that nothing is done by `check` if the file cannot be read
        const map = this.readMapSync();
        check?.();
        this.writeMapAtomicSync({ ...map, [key]: credential });
        try {
          then?.();
        } catch (err) {
          this.writeMapAtomicSync(map);
          throw err;
        }
      });
    });
  }

  /** Returns whether an entry was deleted. `isUnused` is asked at the last moment, when nobody else can save one. */
  async delete(key: string, isUnused: () => boolean = () => true): Promise<boolean> {
    return this.withLock(() =>
      withFileLock(this.filePath, async () => {
        const map = this.readMapSync();
        if (!(key in map) || !isUnused()) return false;
        delete map[key];
        this.writeMapAtomicSync(map);
        return true;
      })
    );
  }

  /** Deletes an entry and then runs `task`, both before anybody else can save one. If `task` fails, the entry comes back. */
  async deleteThen<T>(key: string, task: () => T): Promise<{ deleted: boolean; result: T }> {
    return this.withLock(() =>
      withFileLock(this.filePath, async () => {
        const { [key]: entry, ...others } = this.readMapSync();
        if (entry) this.writeMapAtomicSync(others);
        try {
          return { deleted: entry !== undefined, result: task() };
        } catch (err) {
          if (entry) this.writeMapAtomicSync({ ...others, [key]: entry });
          throw err;
        }
      })
    );
  }

  /**
   * Serializes read -> refresh -> persist so concurrent bot requests never race on rotating refresh tokens.
   */
  async update<T>(
    key: string,
    updater: (current: StoredCredential | null) => Promise<{ next?: StoredCredential; result: T }>
  ): Promise<T> {
    return this.withLock(() =>
      withFileLock(this.filePath, async () => {
        const map = this.readMapSync();
        const current = map[key] ?? null;
        const { next, result } = await updater(current);
        if (next) {
          map[key] = next;
          this.writeMapAtomicSync(map);
        }
        return result;
      })
    );
  }

  /** The entry as it is now, without waiting for others. Null also when the store cannot be read. */
  peek(key: string): StoredCredential | null {
    try {
      return this.readMapSync()[key] ?? null;
    } catch {
      return null;
    }
  }

  has(key: string): boolean {
    const entry = this.peek(key);
    return Boolean(entry?.refreshToken || entry?.password || entry?.privateKey);
  }
}

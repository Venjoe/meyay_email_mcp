import type { DatabaseSync } from 'node:sqlite';

export interface DraftRecord {
  draftId: string;
  account: string;
  contentSha256: string;
  createdBy: string;
  autoCcApplied: boolean;
  createdAt: string;
  updatedAt: string;
  sentAt?: string;
  sentBy?: string;
}

interface DraftRecordRow {
  draft_id: string;
  account: string;
  content_sha256: string;
  created_by: string;
  auto_cc_applied: number;
  created_at: string;
  updated_at: string;
  sent_at: string | null;
  sent_by: string | null;
}

/** How long content stays blocked after a send that was not confirmed. */
const UNCONFIRMED_DAYS = 7;

export class DraftStore {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  upsert(input: {
    account: string;
    draftId: string;
    contentSha256: string;
    createdBy: string;
    autoCcApplied: boolean;
  }): void {
    const now = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO draft_records (
          draft_id, account, content_sha256, created_by, auto_cc_applied, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(account, draft_id) DO UPDATE SET
          content_sha256 = excluded.content_sha256,
          auto_cc_applied = excluded.auto_cc_applied,
          updated_at = excluded.updated_at
      `)
      .run(
        input.draftId,
        input.account,
        input.contentSha256,
        input.createdBy,
        input.autoCcApplied ? 1 : 0,
        now,
        now
      );
  }

  get(account: string, draftId: string): DraftRecord | null {
    const row = this.db
      .prepare('SELECT * FROM draft_records WHERE account = ? COLLATE NOCASE AND draft_id = ? ORDER BY sent_at IS NULL')
      .get(account, draftId) as unknown as DraftRecordRow | undefined;
    if (!row) return null;
    return {
      draftId: row.draft_id,
      account: row.account,
      contentSha256: row.content_sha256,
      createdBy: row.created_by,
      autoCcApplied: row.auto_cc_applied === 1,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      sentAt: row.sent_at ?? undefined,
      sentBy: row.sent_by ?? undefined,
    };
  }

  /** Also records drafts that were not created here. */
  markSent(input: { account: string; draftId: string; contentSha256: string; sentBy: string }): void {
    const now = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO draft_records (draft_id, account, content_sha256, created_by, created_at, updated_at, sent_at, sent_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(account, draft_id) DO UPDATE SET
          updated_at = excluded.updated_at, sent_at = excluded.sent_at, sent_by = excluded.sent_by
      `)
      .run(input.draftId, input.account, input.contentSha256, input.sentBy, now, now, now, input.sentBy);
  }

  /** An edit gave the draft a new ID. The old version can still exist if the mail server did not let go of it. */
  markReplaced(account: string, draftId: string): void {
    this.db.prepare('INSERT OR IGNORE INTO replaced_drafts (account, draft_id) VALUES (?, ?)').run(account, draftId);
  }

  isReplaced(account: string, draftId: string): boolean {
    return this.db.prepare('SELECT 1 FROM replaced_drafts WHERE account = ? COLLATE NOCASE AND draft_id = ?').get(account, draftId) !== undefined;
  }

  /** Records content that may be out, for all servers with this database and across restarts. */
  addUnconfirmedSend(fingerprint: string): void {
    this.db
      .prepare('INSERT OR REPLACE INTO unconfirmed_sends (fingerprint, created_at) VALUES (?, ?)')
      .run(fingerprint, new Date().toISOString());
  }

  removeUnconfirmedSend(fingerprint: string): void {
    this.db.prepare('DELETE FROM unconfirmed_sends WHERE fingerprint = ?').run(fingerprint);
  }

  isUnconfirmedSend(fingerprint: string): boolean {
    const since = new Date(Date.now() - UNCONFIRMED_DAYS * 24 * 60 * 60_000).toISOString();
    this.db.prepare('DELETE FROM unconfirmed_sends WHERE created_at < ?').run(since);
    return this.db.prepare('SELECT 1 FROM unconfirmed_sends WHERE fingerprint = ?').get(fingerprint) !== undefined;
  }

  remove(account: string, draftId: string): void {
    this.db.prepare('DELETE FROM draft_records WHERE account = ? AND draft_id = ?').run(account, draftId);
  }
}

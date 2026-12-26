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
      .prepare('SELECT * FROM draft_records WHERE account = ? AND draft_id = ?')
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

  markSent(account: string, draftId: string, sentBy: string): void {
    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE draft_records SET sent_at = ?, sent_by = ?, updated_at = ? WHERE account = ? AND draft_id = ?')
      .run(now, sentBy, now, account, draftId);
  }

  remove(account: string, draftId: string): void {
    this.db.prepare('DELETE FROM draft_records WHERE account = ? AND draft_id = ?').run(account, draftId);
  }
}

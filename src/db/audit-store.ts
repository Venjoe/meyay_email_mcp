import type { DatabaseSync } from 'node:sqlite';
import type { AuditRecord } from '../types.js';

interface AuditRow {
  id: number;
  timestamp: string;
  client_id: string;
  account: string;
  action: string;
  old_message_id: string | null;
  new_message_id: string | null;
  from_folder: string | null;
  to_folder: string | null;
  status: 'ok' | 'blocked' | 'error';
  details_json: string | null;
}

function rowToAudit(row: AuditRow): AuditRecord {
  return {
    id: row.id,
    timestamp: row.timestamp,
    clientId: row.client_id,
    account: row.account,
    action: row.action,
    oldMessageId: row.old_message_id ?? undefined,
    newMessageId: row.new_message_id ?? undefined,
    fromFolder: row.from_folder ?? undefined,
    toFolder: row.to_folder ?? undefined,
    status: row.status,
    detailsJson: row.details_json ?? undefined,
  };
}

export class AuditStore {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  record(entry: {
    clientId: string;
    account: string;
    action: string;
    oldMessageId?: string;
    newMessageId?: string;
    fromFolder?: string;
    toFolder?: string;
    status: 'ok' | 'blocked' | 'error';
    details?: Record<string, unknown>;
  }): AuditRecord {
    const timestamp = new Date().toISOString();
    const detailsJson = entry.details ? JSON.stringify(entry.details) : null;

    const row = this.db
      .prepare(`
        INSERT INTO audit_logs (
          timestamp, client_id, account, action,
          old_message_id, new_message_id, from_folder, to_folder, status, details_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        RETURNING *
      `)
      .get(
        timestamp,
        entry.clientId,
        entry.account,
        entry.action,
        entry.oldMessageId ?? null,
        entry.newMessageId ?? null,
        entry.fromFolder ?? null,
        entry.toFolder ?? null,
        entry.status,
        detailsJson
      ) as unknown as AuditRow;

    return rowToAudit(row);
  }

  /** Replaces what was recorded before an operation, once its result is known. */
  finish(id: number, status: 'ok' | 'error', details: Record<string, unknown>): void {
    this.db
      .prepare('UPDATE audit_logs SET timestamp = ?, status = ?, details_json = ? WHERE id = ?')
      .run(new Date().toISOString(), status, JSON.stringify(details), id);
  }

  /** Takes back what was recorded before an operation that then did not happen. */
  discard(id: number): void {
    this.db.prepare('DELETE FROM audit_logs WHERE id = ?').run(id);
  }

  getById(id: number): AuditRecord | null {
    const row = this.db.prepare('SELECT * FROM audit_logs WHERE id = ?').get(id) as unknown as
      | AuditRow
      | undefined;
    return row ? rowToAudit(row) : null;
  }

  /** `accounts` restricts results to an authorized set, on top of the caller's own `account` filter. */
  list(filter?: { account?: string; accounts?: string[]; action?: string; clientId?: string; limit?: number }): AuditRecord[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];

    if (filter?.account) {
      clauses.push('LOWER(account) = ?');
      params.push(filter.account.trim().toLowerCase());
    }
    if (filter?.accounts) {
      clauses.push(`LOWER(account) IN (${filter.accounts.map(() => '?').join(', ')})`);
      params.push(...filter.accounts.map((a) => a.toLowerCase()));
    }
    if (filter?.action) {
      clauses.push('action = ?');
      params.push(filter.action);
    }
    if (filter?.clientId) {
      clauses.push('client_id = ?');
      params.push(filter.clientId);
    }

    const limit = Math.min(Math.max(filter?.limit ?? 50, 1), 200);
    params.push(limit);

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM audit_logs ${where} ORDER BY id DESC LIMIT ?`)
      .all(...params) as unknown as AuditRow[];

    return rows.map(rowToAudit);
  }

  /** Includes sends with an unknown result (status 'error'), as those messages may be out. */
  countSentSince(account: string, isoSince: string): number {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM audit_logs
         WHERE account = ? COLLATE NOCASE AND action = 'send_draft' AND status IN ('ok', 'error') AND timestamp >= ?`
      )
      .get(account, isoSince) as unknown as { cnt: number };
    return Number(row.cnt ?? 0);
  }
}

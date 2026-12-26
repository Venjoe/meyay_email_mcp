import type { DatabaseSync } from 'node:sqlite';
import {
  AppError,
  type MailAddress,
  type PolicyListType,
  type PolicyMatchField,
  type PolicyRule,
} from '../types.js';

interface PolicyRuleRow {
  id: number;
  list_type: PolicyListType;
  account_scope: string;
  match_field: PolicyMatchField;
  pattern: string;
  reason: string | null;
  created_by: string;
  created_at: string;
}

export interface PolicyMatchInput {
  account: string;
  fromAddress?: string | null;
  replyToAddresses?: MailAddress[];
  subject?: string;
}

export interface PolicyMatchResult {
  matchedAllowlist: PolicyRule[];
  matchedBlocklist: PolicyRule[];
  outcome: 'allowlist' | 'blocklist' | 'none';
}

function rowToRule(row: PolicyRuleRow): PolicyRule {
  return {
    id: row.id,
    listType: row.list_type,
    accountScope: row.account_scope,
    matchField: row.match_field,
    pattern: row.pattern,
    reason: row.reason ?? undefined,
    createdBy: row.created_by,
    createdAt: row.created_at,
  };
}

export function extractDomain(email: string | undefined | null): string | null {
  if (!email) return null;
  const trimmed = email.trim().toLowerCase();
  const at = trimmed.lastIndexOf('@');
  if (at === -1 || at === trimmed.length - 1) return null;
  return trimmed.slice(at + 1);
}

function normalizePattern(matchField: PolicyMatchField, pattern: string): string {
  const trimmed = pattern.trim().toLowerCase();
  if (!trimmed) {
    throw new AppError('INVALID_POLICY_PATTERN', 'Policy rule pattern must not be empty.', 400);
  }
  if (matchField === 'domain' || matchField === 'subdomain' || matchField === 'reply_to_domain') {
    return trimmed.replace(/^@/, '').replace(/^\*\./, '');
  }
  return trimmed;
}

/** Fields that identify the sender. Reply-To and Subject are free text chosen by whoever sent the message. */
export const ALLOWLIST_MATCH_FIELDS = ['email', 'domain', 'subdomain'] as const satisfies readonly PolicyMatchField[];

function canGrantTrust(matchField: PolicyMatchField): boolean {
  return (ALLOWLIST_MATCH_FIELDS as readonly PolicyMatchField[]).includes(matchField);
}

function matchesRule(rule: PolicyRule, input: PolicyMatchInput): boolean {
  const fromEmail = input.fromAddress?.trim().toLowerCase() ?? '';
  const fromDomain = extractDomain(fromEmail);
  const replyDomains = (input.replyToAddresses ?? [])
    .map((r) => extractDomain(r.address))
    .filter((d): d is string => Boolean(d));
  const subject = (input.subject ?? '').toLowerCase();

  switch (rule.matchField) {
    case 'email':
      return fromEmail === rule.pattern;
    case 'domain':
      return fromDomain === rule.pattern;
    case 'subdomain':
      return Boolean(fromDomain && (fromDomain === rule.pattern || fromDomain.endsWith(`.${rule.pattern}`)));
    case 'reply_to_domain':
      return replyDomains.some((d) => d === rule.pattern || d.endsWith(`.${rule.pattern}`));
    case 'subject_keyword':
      return subject.includes(rule.pattern);
  }
}

export class PolicyStore {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  listRules(filter?: { account?: string; listType?: PolicyListType }): PolicyRule[] {
    const clauses: string[] = [];
    const params: string[] = [];

    if (filter?.listType) {
      clauses.push('list_type = ?');
      params.push(filter.listType);
    }
    if (filter?.account) {
      clauses.push('(account_scope = ? OR account_scope = ?)');
      params.push('global', filter.account.toLowerCase());
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM policy_rules ${where} ORDER BY list_type ASC, account_scope ASC, id ASC`)
      .all(...params) as unknown as PolicyRuleRow[];

    return rows.map(rowToRule);
  }

  addRule(input: {
    listType: PolicyListType;
    accountScope: string;
    matchField: PolicyMatchField;
    pattern: string;
    reason?: string;
    createdBy: string;
  }): PolicyRule {
    if (input.listType === 'allowlist' && !canGrantTrust(input.matchField)) {
      throw new AppError(
        'INVALID_ALLOWLIST_FIELD',
        `Allowlist rules cannot match on '${input.matchField}' because the sender controls it. Use one of: ${ALLOWLIST_MATCH_FIELDS.join(', ')}.`,
        400
      );
    }
    const scope = input.accountScope.trim().toLowerCase() || 'global';
    const normalizedPattern = normalizePattern(input.matchField, input.pattern);
    const createdAt = new Date().toISOString();

    const stmt = this.db.prepare(`
      INSERT INTO policy_rules (list_type, account_scope, match_field, pattern, reason, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(list_type, account_scope, match_field, pattern)
      DO UPDATE SET reason = COALESCE(excluded.reason, policy_rules.reason)
      RETURNING *
    `);

    const row = stmt.get(
      input.listType,
      scope,
      input.matchField,
      normalizedPattern,
      input.reason?.trim() || null,
      input.createdBy,
      createdAt
    ) as unknown as PolicyRuleRow;

    return rowToRule(row);
  }

  removeRule(id: number): boolean {
    const result = this.db.prepare('DELETE FROM policy_rules WHERE id = ?').run(id);
    return Number(result.changes) > 0;
  }

  getRuleById(id: number): PolicyRule | null {
    const row = this.db.prepare('SELECT * FROM policy_rules WHERE id = ?').get(id) as unknown as
      | PolicyRuleRow
      | undefined;
    return row ? rowToRule(row) : null;
  }

  evaluate(input: PolicyMatchInput): PolicyMatchResult {
    const rules = this.listRules({ account: input.account });
    const matchedAllowlist: PolicyRule[] = [];
    const matchedBlocklist: PolicyRule[] = [];

    for (const rule of rules) {
      if (!matchesRule(rule, input)) continue;
      if (rule.listType === 'allowlist') {
        // Rules stored before this restriction existed must not grant trust either
        if (canGrantTrust(rule.matchField)) matchedAllowlist.push(rule);
      } else {
        matchedBlocklist.push(rule);
      }
    }

    // Blocklist wins on exact conflict unless handled by spoofing/override logic
    let outcome: 'allowlist' | 'blocklist' | 'none' = 'none';
    if (matchedBlocklist.length > 0) {
      outcome = 'blocklist';
    } else if (matchedAllowlist.length > 0) {
      outcome = 'allowlist';
    }

    return { matchedAllowlist, matchedBlocklist, outcome };
  }
}

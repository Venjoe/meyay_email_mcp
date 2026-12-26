import crypto from 'node:crypto';
import type { DraftAttachmentMeta } from '../types.js';

export interface CanonicalDraftPayload {
  account: string;
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string;
  bodyType: 'text' | 'html';
  body: string;
  attachments: DraftAttachmentMeta[];
  /** Provider revision that changes with every edit, when the provider has one. */
  revision?: string;
  /** Sender, when it is not the account's own address. */
  from?: string;
  replyTo?: string[];
}

function normalizeAddresses(addresses: string[]): string[] {
  return [...new Set(addresses.map((a) => a.trim().toLowerCase()).filter(Boolean))].sort();
}

function normalizeNewlines(text: string): string {
  return text.replace(/\r\n/g, '\n');
}

/**
 * Computes a deterministic SHA-256 hash of a draft's delivery-critical fields.
 * send_draft requires this hash to match the latest stored draft before sending.
 */
export function computeDraftSha256(payload: CanonicalDraftPayload): string {
  const canonical = {
    account: payload.account.trim().toLowerCase(),
    to: normalizeAddresses(payload.to),
    cc: normalizeAddresses(payload.cc),
    bcc: normalizeAddresses(payload.bcc),
    subject: payload.subject.trim(),
    bodyType: payload.bodyType,
    body: normalizeNewlines(payload.body),
    attachments: payload.attachments
      .map((a) => [a.id, a.name, a.contentType, a.size, a.isInline, a.lastModifiedAt ?? null] as const)
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)),
    // Omitted when absent, which keeps the hashes of existing drafts unchanged
    ...(payload.revision ? { revision: payload.revision } : {}),
    ...(payload.from ? { from: payload.from.trim().toLowerCase() } : {}),
    ...(payload.replyTo?.length ? { replyTo: normalizeAddresses(payload.replyTo) } : {}),
  };
  return crypto.createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}

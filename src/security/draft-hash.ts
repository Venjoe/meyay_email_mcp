import crypto from 'node:crypto';
import { safeFileName, singleLine } from '../providers/mime.js';
import type { DraftAttachmentMeta, DraftSnapshot } from '../types.js';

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

/** The part before the @ may be case-sensitive; whether it is, only the receiving server knows. */
export function lowerDomain(address: string): string {
  return address.trim().replace(/@[^@]*$/, (domain) => domain.toLowerCase());
}

function normalizeAddresses(addresses: string[]): string[] {
  return [...new Set(addresses.map(lowerDomain).filter(Boolean))].sort();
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
    ...(payload.from ? { from: lowerDomain(payload.from) } : {}),
    ...(payload.replyTo?.length ? { replyTo: normalizeAddresses(payload.replyTo) } : {}),
  };
  return crypto.createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}

/**
 * Identifies what a recipient would get, to recognize a mail that may already be out. Unlike the
 * approval hash it leaves out all that moving a draft or saving it unchanged can alter: IDs,
 * revisions, times, line folds in the subject, and the type and size reported for a file. A file
 * therefore counts by its name alone, in the form that saving gives it. Replacing its content, or a
 * slash in its name by "_", does not make another mail, which errs on the safe side.
 */
export function computeSendFingerprint(draft: DraftSnapshot): string {
  const canonical = {
    account: draft.account.trim().toLowerCase(),
    // Approval hashes ignore the case of the account's own address, so it must not matter here
    from: draft.from.trim().toLowerCase(),
    replyTo: normalizeAddresses(draft.replyTo ?? []),
    to: normalizeAddresses(draft.to),
    cc: normalizeAddresses(draft.cc),
    bcc: normalizeAddresses(draft.bcc),
    subject: singleLine(draft.subject),
    bodyType: draft.bodyType,
    body: normalizeNewlines(draft.body),
    files: draft.attachments.map((a) => safeFileName(a.name)).sort(),
  };
  return crypto.createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}

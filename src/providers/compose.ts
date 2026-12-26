import { computeDraftSha256 } from '../security/draft-hash.js';
import {
  AppError,
  type AttachmentMeta,
  type DraftInput,
  type DraftSnapshot,
  type ForwardDraftInput,
  type MailAddress,
  type ReplyDraftInput,
} from '../types.js';
import {
  decodeHeaderWords,
  filePartId,
  headerOf,
  isInlineFile,
  isSupportedAddress,
  parseAddressList,
  textToHtml,
  type MailPart,
  type OutgoingFile,
  type OutgoingMessage,
} from './mime.js';
import { replaceBlocks, stripHtmlToText, withAutoCc } from './shared.js';

/** A stored message with its resolved body, as every MIME-based provider can supply it. */
export interface LoadedMessage {
  payload: MailPart | undefined;
  text?: string;
  html?: string;
  files: MailPart[];
  receivedAt?: string;
}

export interface ComposedMessage {
  message: OutgoingMessage;
  autoCcApplied: boolean;
}

/** Leaves nothing to decode in the name, so that a file keeps it when a draft is saved. */
function fileName(part: MailPart): string {
  let name = part.filename ?? '';
  // Senders can nest encodings without end, but nobody does so for a good reason
  for (let i = 0; i < 5; i += 1) {
    const decoded = decodeHeaderWords(name);
    if (decoded === name) return name || 'unnamed';
    name = decoded;
  }
  return name.replace(/=\?/g, '=_') || 'unnamed';
}

export function fileMeta(part: MailPart): AttachmentMeta {
  return {
    id: filePartId(part),
    name: fileName(part),
    contentType: part.mimeType || 'application/octet-stream',
    size: part.body?.size ?? 0,
    isInline: isInlineFile(part),
  };
}

/** Gmail and Yahoo accept 25 MB per message, including the third that base64 adds. */
const MAX_MESSAGE_BYTES = 25 * 1024 * 1024;
const MAX_FILE_BYTES = 18 * 1024 * 1024;

/** Checks files by their listed size, before downloading them. */
export function assertFilesFit(sizes: number[]): void {
  const total = sizes.reduce((sum, size) => sum + size, 0);
  if (total > MAX_FILE_BYTES) {
    throw new AppError('ATTACHMENT_TOO_LARGE', `Attachments total ${total} bytes; at most ${MAX_FILE_BYTES} can be sent.`, 413);
  }
}

/** Checks the finished message: body and headers count towards the limit too. */
export function assertMessageFits(mime: string): void {
  const size = Buffer.byteLength(mime);
  if (size > MAX_MESSAGE_BYTES) {
    throw new AppError(
      'MESSAGE_TOO_LARGE',
      `The message is ${size} bytes with its attachments encoded; at most ${MAX_MESSAGE_BYTES} can be sent.`,
      413
    );
  }
}

export function assertAttachmentSize(name: string, bytes: number, maxBytes: number): void {
  if (bytes > maxBytes) {
    throw new AppError(
      'ATTACHMENT_TOO_LARGE',
      `Attachment '${name}' is ${bytes} bytes, exceeding max limit of ${maxBytes} bytes.`,
      413
    );
  }
}

export function addressesOf(payload: MailPart | undefined, name: string): string[] {
  return parseAddressList(headerOf(payload, name)).map((a) => a.address);
}

export function bodyAs(format: 'text' | 'html', { text, html }: { text?: string; html?: string }): string {
  if (format === 'html') return html ?? textToHtml(text ?? '');
  if (text?.trim()) return text;
  return html ? stripHtmlToText(html) : (text ?? '');
}

function uniqueAddresses(addresses: string[], exclude: string[] = []): string[] {
  const seen = new Set(exclude.map((a) => a.toLowerCase()));
  return addresses.filter((a) => !seen.has(a.toLowerCase()) && seen.add(a.toLowerCase()));
}

function formatName(address: MailAddress | undefined): string {
  if (!address) return 'unknown sender';
  return address.name ? `${address.name} <${address.address}>` : address.address;
}

/** Refuses addresses that would be sent to but not shown, or lost when the draft is saved again. */
function draftAddresses(payload: MailPart | undefined, name: string): string[] {
  const refuse = () => {
    throw new AppError(
      'UNSUPPORTED_ADDRESS',
      `The draft's ${name} header has an address in a form that is not supported. Correct it in your mail program.`,
      422
    );
  };
  // Mail servers may act on every copy of a repeated header
  const copies = (payload?.headers ?? []).filter((h) => h.name?.toLowerCase() === name.toLowerCase());
  const addresses = copies.flatMap((h) => parseAddressList(h.value ?? '', refuse).map((a) => a.address));
  // Such as a@[192.0.2.1], which could not be written back
  if (!addresses.every(isSupportedAddress)) refuse();
  return addresses;
}

/** What the reviewer sees and approves. `revision` must change whenever the stored draft does. */
export function toDraftSnapshot(
  draft: LoadedMessage,
  meta: { account: string; email: string; draftId: string; revision: string }
): DraftSnapshot {
  const { payload, text, html, files } = draft;
  const replyTo = draftAddresses(payload, 'Reply-To');
  const content = {
    account: meta.account,
    ...(replyTo.length > 0 ? { replyTo } : {}),
    to: draftAddresses(payload, 'To'),
    cc: draftAddresses(payload, 'Cc'),
    bcc: draftAddresses(payload, 'Bcc'),
    subject: decodeHeaderWords(headerOf(payload, 'Subject')),
    bodyType: html !== undefined ? ('html' as const) : ('text' as const),
    body: (html ?? text ?? '').replace(/\r\n/g, '\n'),
    attachments: files.map(fileMeta),
  };
  return {
    ...content,
    draftId: meta.draftId,
    from: draftAddresses(payload, 'From')[0] ?? meta.email,
    autoCcApplied: false,
    contentSha256: computeDraftSha256({ ...content, revision: meta.revision }),
    lastModifiedAt: draft.receivedAt,
  };
}

export function composeNew(input: DraftInput, self: string, autoCcSelf: boolean): ComposedMessage {
  const cc = withAutoCc(self, input.cc, autoCcSelf);
  return {
    autoCcApplied: cc.applied,
    message: {
      from: self,
      to: input.to,
      cc: cc.list,
      bcc: input.bcc ?? [],
      subject: input.subject,
      bodyType: input.bodyType ?? 'text',
      body: input.body,
      files: [],
    },
  };
}

export function composeReply(
  original: LoadedMessage,
  input: ReplyDraftInput,
  self: string,
  autoCcSelf: boolean
): ComposedMessage {
  const header = (name: string) => headerOf(original.payload, name);
  const addresses = (name: string) => addressesOf(original.payload, name);
  const from = parseAddressList(header('From'))[0];

  // Replying to one's own message continues the conversation with its recipients
  const sentBySelf = from?.address.toLowerCase() === self.toLowerCase();
  const replyTo = addresses('Reply-To');
  const target = sentBySelf ? addresses('To') : replyTo.length > 0 ? replyTo : from ? [from.address] : [];
  let to = uniqueAddresses(input.replyAll ? [...target, ...addresses('To')] : target, [self]);
  if (to.length === 0) to = uniqueAddresses(target);
  if (to.length === 0) throw new AppError('NO_REPLY_ADDRESS', 'The message has no address to reply to.', 400);
  const cc = withAutoCc(self, input.replyAll ? uniqueAddresses(addresses('Cc'), [self, ...to]) : [], autoCcSelf);

  const quoted = bodyAs('text', original).replace(/\r\n/g, '\n').trimEnd();
  const subject = decodeHeaderWords(header('Subject'));
  const messageId = header('Message-ID');
  return {
    autoCcApplied: cc.applied,
    message: {
      from: self,
      to,
      cc: cc.list,
      bcc: [],
      subject: /^re:/i.test(subject) ? subject : `Re: ${subject}`,
      bodyType: 'text',
      body:
        `${input.comment}\n\n` +
        `On ${header('Date') || original.receivedAt || 'an earlier date'}, ${formatName(from)} wrote:\n` +
        quoted.replace(/^/gm, '> '),
      files: [],
      inReplyTo: messageId,
      references: `${header('References') || header('In-Reply-To')} ${messageId}`,
    },
  };
}

export function composeForward(
  original: LoadedMessage,
  files: OutgoingFile[],
  input: ForwardDraftInput,
  self: string,
  autoCcSelf: boolean
): ComposedMessage {
  const header = (name: string) => decodeHeaderWords(headerOf(original.payload, name));
  const subject = header('Subject');
  const intro = [
    '---------- Forwarded message ----------',
    `From: ${header('From')}`,
    `Date: ${header('Date')}`,
    `Subject: ${subject}`,
    `To: ${header('To')}`,
    ...(header('Cc') ? [`Cc: ${header('Cc')}`] : []),
  ].join('\n');
  const comment = input.comment ?? '';
  // Only the inside of <body> can be nested; styles in <head> are kept in front of it
  let inner = original.html;
  if (inner !== undefined) {
    inner = replaceBlocks(inner, /<!doctype/gi, />/g, '');
    inner = replaceBlocks(inner, /<\/?(?:html|head|body)\b/gi, />/g, '');
    inner = replaceBlocks(inner, /<title\b/gi, /<\/title>/gi, '');
  }
  const cc = withAutoCc(self, uniqueAddresses(input.cc ?? []), autoCcSelf);
  return {
    autoCcApplied: cc.applied,
    message: {
      from: self,
      to: input.to,
      cc: cc.list,
      bcc: [],
      subject: /^fwd?:/i.test(subject) ? subject : `Fwd: ${subject}`,
      bodyType: inner !== undefined ? 'html' : 'text',
      body:
        inner !== undefined
          ? `<div>${textToHtml(comment)}</div>\n<br>\n<div>${textToHtml(intro)}</div>\n<br>\n${inner}`
          : `${comment}\n\n${intro}\n\n${original.text ?? ''}`,
      files,
    },
  };
}

/** Drafts are replaced as a whole, so everything that is not changed has to be carried over. */
export function composeUpdate(
  existing: DraftSnapshot,
  payload: MailPart | undefined,
  files: OutgoingFile[],
  input: Partial<DraftInput>,
  self: string,
  autoCcSelf: boolean
): ComposedMessage {
  const cc = withAutoCc(self, input.cc ?? existing.cc, autoCcSelf);
  return {
    autoCcApplied: cc.applied,
    message: {
      from: existing.from,
      replyTo: existing.replyTo,
      to: input.to ?? existing.to,
      cc: cc.list,
      bcc: input.bcc ?? existing.bcc,
      subject: input.subject ?? existing.subject,
      bodyType: input.bodyType ?? existing.bodyType,
      body: input.body ?? existing.body,
      files,
      inReplyTo: headerOf(payload, 'In-Reply-To'),
      references: headerOf(payload, 'References'),
    },
  };
}

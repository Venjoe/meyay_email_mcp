import crypto from 'node:crypto';
import { AppError, type MailAddress } from '../types.js';

/** A message part, in the shape the Gmail API returns. Body data is base64url. */
export interface MailPart {
  partId?: string;
  mimeType?: string;
  filename?: string;
  headers?: Array<{ name?: string; value?: string }>;
  body?: { attachmentId?: string; size?: number; data?: string };
  /** IMAP only: transfer encoding of the raw part. */
  encoding?: string;
  parts?: MailPart[];
}

export interface OutgoingFile {
  name: string;
  contentType: string;
  content: Buffer;
  /** Set for files that the HTML body refers to as cid:... */
  contentId?: string;
}

export interface OutgoingMessage {
  from: string;
  replyTo?: string[];
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string;
  bodyType: 'text' | 'html';
  body: string;
  files: OutgoingFile[];
  inReplyTo?: string;
  references?: string;
  /** Set when no mail provider adds them, as with SMTP. */
  messageId?: string;
  date?: Date;
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

export function headerOf(part: MailPart | undefined, name: string): string {
  const target = name.toLowerCase();
  return part?.headers?.find((h) => h.name?.toLowerCase() === target)?.value ?? '';
}

function decodeCharset(bytes: Buffer, charset: string): string {
  // Gmail normally hands text over as UTF-8 whatever the header says, so try that first.
  // ISO-2022-JP is the exception that is also valid UTF-8; its escape sequences give it away.
  if (!(/^iso-2022-/i.test(charset) && bytes.includes(0x1b))) {
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      // Not UTF-8: use the declared charset
    }
  }
  try {
    return new TextDecoder(charset || 'windows-1252').decode(bytes);
  } catch {
    return bytes.toString('latin1');
  }
}

function decodeQuotedPrintable(text: string): Buffer {
  const bytes = text
    // The lookbehind keeps long runs of spaces from being tried again from every space
    .replace(/(?<![ \t])[ \t]*=\r?\n/g, '')
    .replace(/=([0-9a-f]{2})/gi, (_m, hex: string) => String.fromCharCode(parseInt(hex, 16)));
  return Buffer.from(bytes, 'latin1');
}

export function decodeTransfer(raw: Buffer, encoding: string | undefined): Buffer {
  const name = encoding?.trim().toLowerCase();
  if (name === 'base64') return Buffer.from(raw.toString('latin1'), 'base64');
  if (name === 'quoted-printable') return decodeQuotedPrintable(raw.toString('latin1'));
  return raw;
}

/** Parses a raw header block, joining folded lines. */
export function parseHeaders(raw: Buffer): Array<{ name: string; value: string }> {
  return decodeCharset(raw, '')
    .replace(/\r?\n(?=[ \t])/g, '')
    .split(/\r?\n/)
    .flatMap((line) => {
      const colon = line.indexOf(':');
      return colon > 0 ? [{ name: line.slice(0, colon).trim(), value: line.slice(colon + 1).trim() }] : [];
    });
}

/** Decodes RFC 2047 words such as =?UTF-8?B?...?= that were left in a header value. */
export function decodeHeaderWords(value: string): string {
  return value
    .replace(/(=\?[^?\s]+\?[bq]\?[^?\s]*\?=)\s+(?==\?)/gi, '$1')
    .replace(/=\?([^?*\s]+)(?:\*[^?\s]*)?\?([bq])\?([^?\s]*)\?=/gi, (_all, charset: string, enc: string, text: string) => {
      const bytes =
        enc.toLowerCase() === 'b'
          ? Buffer.from(text, 'base64')
          : decodeQuotedPrintable(text.replace(/_/g, ' '));
      return decodeCharset(bytes, charset);
    });
}

/**
 * Parses an address header. Separators inside quotes, comments and angle brackets do not count, so
 * a display name that looks like an address is never mistaken for the real one.
 * `onUnsupported` is called when the header may hold an address that is not returned, such as
 * "a b"@example.com: every entry has to have one @ outside quotes and comments if it is
 * returned, and none if it is not. Nor may a returned one need its quotes, as in " a"@example.com.
 */
export function parseAddressList(header: string, onUnsupported?: () => void): MailAddress[] {
  const result: MailAddress[] = [];
  let name = '';
  let ats = 0;
  // Whether `name` ends with an @, not counting spaces
  let afterAt = false;
  let quoted = false;
  let unsupported = false;
  let angle: string | null = null;
  let inAngle = false;
  let inAngleQuote = false;
  let inQuote = false;
  let inLiteral = false;
  let depth = 0;

  const add = (c: string) => {
    name += c;
    if (/\S/.test(c)) afterAt = c === '@';
  };
  const flush = () => {
    const address = (angle ?? name).trim();
    const found = /^[^\s@<>]+@[^\s@<>]+$/.test(address);
    if (ats !== (found ? 1 : 0) || (found && angle === null && quoted)) unsupported = true;
    if (found) {
      const display = angle === null ? '' : decodeHeaderWords(name).replace(/\s+/g, ' ').trim();
      result.push(display ? { address, name: display } : { address });
    }
    name = '';
    afterAt = false;
    ats = 0;
    quoted = false;
    angle = null;
  };

  for (let i = 0; i < header.length; i += 1) {
    const c = header[i]!;
    if (c === '@' && !inQuote && !inAngleQuote && depth === 0) ats += 1;
    if (c === '\\' && (inQuote || depth > 0)) {
      i += 1;
      if (inQuote && i < header.length) add(header[i]!);
    } else if (depth > 0) {
      if (c === '(') depth += 1;
      else if (c === ')') depth -= 1;
    } else if (inAngle && c === '(' && !inAngleQuote) depth = 1;
    else if (inAngle) {
      // Quotes are kept here: they mark the address as one of the unsupported forms
      if (c === '>' && !inAngleQuote) inAngle = false;
      else angle += c;
      if (c === '\\' && inAngleQuote && i + 1 < header.length) {
        i += 1;
        angle += header.charAt(i);
      } else if (c === '"') inAngleQuote = !inAngleQuote;
    } else if (c === '"') {
      inQuote = !inQuote;
      quoted = true;
    } else if (inQuote) add(c);
    // An IP address as the domain, as in a@[IPv6:2001:db8::1]
    else if (inLiteral || (c === '[' && afterAt)) {
      inLiteral = c !== ']';
      add(c);
    } else if (c === '(') depth = 1;
    else if (c === '<') {
      inAngle = true;
      inAngleQuote = false;
      angle = '';
    } else if (c === ',' || c === ';') flush();
    // A colon ends a group name, as in "undisclosed-recipients:;"
    else if (c === ':') {
      name = '';
      afterAt = false;
      quoted = false;
    } else add(c);
  }
  flush();
  // An unfinished quote or comment may hide the rest
  if (unsupported || inQuote || inAngleQuote || depth > 0) onUnsupported?.();
  return result;
}

function isMultipart(part: MailPart): boolean {
  return /^multipart\//i.test(part.mimeType ?? '');
}

/** Text without a filename is the message body. Everything else, attached emails included, is a file. */
function isBodyText(part: MailPart): boolean {
  return (
    /^text\/(plain|html)$/i.test(part.mimeType ?? '') &&
    !part.filename &&
    !/^\s*attachment/i.test(headerOf(part, 'Content-Disposition'))
  );
}

/** Leaf parts in order. Attached emails are not entered: their content is not this message's body. */
export function leafParts(root: MailPart | undefined): { body: MailPart[]; files: MailPart[] } {
  const body: MailPart[] = [];
  const files: MailPart[] = [];
  const visit = (part: MailPart) => {
    if (isMultipart(part)) (part.parts ?? []).forEach(visit);
    else if (isBodyText(part)) body.push(part);
    // An interactive (AMP) copy of the body that newsletters add; not something to download
    else if (/^text\/x-amp-html$/i.test(part.mimeType ?? '') && !part.filename) return;
    else if (part.filename || part.body?.attachmentId || part.body?.size) files.push(part);
  };
  if (root) visit(root);
  return { body, files };
}

/** Whether the message carries versions of its body that readBody leaves out. */
export function hasHiddenAlternatives(part: MailPart | undefined): boolean {
  if (/^(?:multipart\/alternative|text\/x-amp-html)$/i.test(part?.mimeType ?? '')) return true;
  return Boolean(part && isMultipart(part) && part.parts?.some(hasHiddenAlternatives));
}

/** Attachment IDs change with every read in Gmail; part IDs do not. */
export function filePartId(part: MailPart): string {
  return part.partId || '0';
}

export function contentIdOf(part: MailPart): string {
  return headerOf(part, 'Content-ID').trim().replace(/^<|>$/g, '');
}

export function isInlineFile(part: MailPart): boolean {
  return Boolean(contentIdOf(part)) && !/^\s*attachment/i.test(headerOf(part, 'Content-Disposition'));
}

export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function textToHtml(text: string): string {
  return escapeHtml(text).replace(/\r?\n/g, '<br>\n');
}

/** Resolves alternatives and joins consecutive text parts. Body parts must already carry their data. */
export function readBody(part: MailPart | undefined): { text?: string; html?: string } {
  if (!part) return {};
  if (!isMultipart(part)) {
    if (!isBodyText(part)) return {};
    const charset = headerOf(part, 'Content-Type').match(/charset\s*=\s*"?([^";\s]+)/i)?.[1] ?? '';
    const content = decodeCharset(Buffer.from(part.body?.data ?? '', 'base64url'), charset);
    return /html$/i.test(part.mimeType ?? '') ? { html: content } : { text: content };
  }
  const children = (part.parts ?? []).map(readBody).filter((c) => c.text !== undefined || c.html !== undefined);
  if (/alternative$/i.test(part.mimeType ?? '')) {
    return {
      text: children.find((c) => c.text !== undefined)?.text,
      html: children.findLast((c) => c.html !== undefined)?.html,
    };
  }
  if (children.length <= 1) return children[0] ?? {};
  const texts = children.map((c) => c.text);
  return {
    // Without a text version of every part, the text would silently miss some of the message
    text: texts.every((t) => t !== undefined) ? texts.join('\n') : undefined,
    html: children.some((c) => c.html !== undefined)
      ? children.map((c) => c.html ?? textToHtml(c.text ?? '')).join('\n<br>\n')
      : undefined,
  };
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/** Header text as it is sent. Line breaks in it could add recipients or other headers. */
export function singleLine(value: string): string {
  return value.replace(/[\x00-\x1f\x7f]+/g, ' ').trim();
}

function encodeHeaderText(value: string): string {
  const clean = singleLine(value);
  if (/^[\x20-\x7e]{0,200}$/.test(clean) && !clean.includes('=?')) return clean;
  const words: string[] = [];
  let chunk = '';
  for (const char of clean) {
    if (Buffer.byteLength(chunk + char) > 45) {
      words.push(chunk);
      chunk = '';
    }
    chunk += char;
  }
  words.push(chunk);
  return words.map((w) => `=?UTF-8?B?${Buffer.from(w).toString('base64')}?=`).join('\r\n ');
}

/** The forms that can be written into a message. */
export function isSupportedAddress(address: string): boolean {
  return /^[^\s@<>()[\]\\,;:"\x00-\x20\x7f-\uffff]+@[a-z0-9.-]+$/i.test(address);
}

function formatAddresses(addresses: string[]): string {
  return addresses
    .map((raw) => {
      const address = raw.trim();
      if (!isSupportedAddress(address)) {
        throw new AppError('INVALID_RECIPIENT', `'${singleLine(address)}' is not a supported email address.`, 400);
      }
      return address;
    })
    .join(',\r\n ');
}

function base64Lines(content: Buffer): string {
  return content.toString('base64').replace(/.{76}(?=.)/g, '$&\r\n');
}

function multipart(subtype: string, parts: string[]): string {
  const boundary = `=_${crypto.randomBytes(18).toString('hex')}`;
  return (
    `Content-Type: multipart/${subtype}; boundary="${boundary}"\r\n\r\n` +
    parts.map((p) => `--${boundary}\r\n${p}\r\n`).join('') +
    `--${boundary}--`
  );
}

/** File name as it is sent: without line breaks and folders. */
export function safeFileName(name: string): string {
  return singleLine(name).replace(/[/\\]/g, '_') || 'unnamed';
}

function filePart(file: OutgoingFile, inline: boolean): string {
  const name = safeFileName(file.name);
  const ascii = name.replace(/[^\x20-\x7e]|["%]/g, '_');
  const encoded = encodeURIComponent(name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  // Attached emails may not be base64-encoded as message/*, so they travel as plain files
  const type = /^(?!message\/|multipart\/)[\w.+-]+\/[\w.+-]+$/i.test(file.contentType)
    ? file.contentType
    : 'application/octet-stream';
  const contentId = inline && file.contentId ? `Content-ID: <${file.contentId.replace(/[^\x21-\x7e]|[<>]/g, '')}>\r\n` : '';
  return (
    `Content-Type: ${type}\r\nContent-Transfer-Encoding: base64\r\n${contentId}` +
    `Content-Disposition: ${inline ? 'inline' : 'attachment'}; filename="${ascii}"; filename*=UTF-8''${encoded}\r\n\r\n` +
    base64Lines(file.content)
  );
}

export function buildMime(message: OutgoingMessage): string {
  const isHtml = message.bodyType === 'html';
  const inline = message.files.filter((f) => isHtml && f.contentId);
  const attached = message.files.filter((f) => !inline.includes(f));

  let content =
    `Content-Type: text/${isHtml ? 'html' : 'plain'}; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n` +
    base64Lines(Buffer.from(message.body.replace(/\r?\n/g, '\r\n'), 'utf8'));
  if (inline.length > 0) content = multipart('related', [content, ...inline.map((f) => filePart(f, true))]);
  if (attached.length > 0) content = multipart('mixed', [content, ...attached.map((f) => filePart(f, false))]);

  const ids = (value: string) => (value.match(/<[^<>\s]{1,900}>/g) ?? []).join('\r\n ');
  const headers: Array<[string, string]> = [
    ['From', formatAddresses([message.from])],
    ['Reply-To', formatAddresses(message.replyTo ?? [])],
    ['To', formatAddresses(message.to)],
    ['Cc', formatAddresses(message.cc)],
    ['Bcc', formatAddresses(message.bcc)],
    ['Subject', encodeHeaderText(message.subject)],
    ['Message-ID', ids(message.messageId ?? '')],
    ['Date', message.date?.toUTCString().replace('GMT', '+0000') ?? ''],
    ['In-Reply-To', ids(message.inReplyTo ?? '')],
    ['References', ids(message.references ?? '')],
    ['MIME-Version', '1.0'],
  ];
  return headers.filter(([, value]) => value).map(([name, value]) => `${name}: ${value}\r\n`).join('') + content;
}

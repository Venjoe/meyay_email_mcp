import crypto from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import type { FetchMessageObject, ListResponse, MessageStructureObject, SearchObject } from 'imapflow';
import {
  AppError,
  type AttachmentContent,
  type DraftInput,
  type DraftSnapshot,
  type FolderInfo,
  type ForwardDraftInput,
  type ImapPasswordAccountConfig,
  type ListMessagesFilter,
  type ListMessagesResult,
  type MessageDetail,
  type MessageSummary,
  type MoveResult,
  type ReplyDraftInput,
  type UpdateMessagePatch,
  type WellKnownFolderAlias,
} from '../types.js';
import { lowerDomain } from '../security/draft-hash.js';
import {
  assertAttachmentSize,
  assertFilesFit,
  assertMessageFits,
  bodyAs,
  composeForward,
  composeNew,
  composeReply,
  composeUpdate,
  fileMeta,
  toDraftSnapshot,
  type ComposedMessage,
  type LoadedMessage,
} from './compose.js';
import type { ImapClient, MailSession } from './imap-session.js';
import { classifyFolderAlias, normalizeGraphFolderId, type DestinationClass, type MailProvider } from './mail-provider.js';
import {
  buildMime,
  contentIdOf,
  decodeHeaderWords,
  decodeTransfer,
  headerOf,
  isInlineFile,
  leafParts,
  parseAddressList,
  parseHeaders,
  readBody,
  type MailPart,
  type OutgoingFile,
} from './mime.js';
import { CursorCodec, UNTRUSTED_CONTENT_NOTICE, filterByRecipient, messageNotFound, normalizeTimestamp, stripHtmlToText } from './shared.js';

const DAY_MS = 86_400_000;
/** Newsletters often start with several KB of styles. */
const PREVIEW_BYTES = 16_384;
const PREVIEW_CHARS = 255;
/** Messages looked at per call when a filter can only be checked after loading them. */
const MAX_SCANNED = 500;
const SCAN_CHUNK = 25;
/** Yahoo needs over 100 ms per message to describe its structure, so a long scan stops here. */
const SCAN_BUDGET_MS = 10_000;
const HEADER_BATCH = 200;
const SUMMARY_FIELDS = {
  uid: true,
  flags: true,
  internalDate: true,
  bodyStructure: true,
  threadId: true,
} as const;
const SUMMARY_HEADERS = ['From', 'To', 'Subject', 'Message-ID'];

const SPECIAL_FOLDERS: Array<{ use: string; alias: WellKnownFolderAlias; graphName: string }> = [
  { use: '\\Inbox', alias: 'inbox', graphName: 'inbox' },
  { use: '\\Junk', alias: 'junk', graphName: 'junkemail' },
  { use: '\\Trash', alias: 'trash', graphName: 'deleteditems' },
  { use: '\\Drafts', alias: 'drafts', graphName: 'drafts' },
  { use: '\\Sent', alias: 'sent', graphName: 'sentitems' },
  { use: '\\Archive', alias: 'archive', graphName: 'archive' },
];

/** Names of trash and junk folders in other mail programs, besides the aliases of this server. */
const TRASH_NAMES = new Set(['deleted messages', 'bin']);
const JUNK_NAMES = new Set(['bulk', 'bulk mail', 'junk mail', 'junk e-mail']);

/** Not every server marks its trash and junk folders, or it marks only one of several. */
function classifyFolder({ specialUse, name }: ListResponse): DestinationClass {
  const byName = classifyFolderAlias(name);
  const lowered = name.trim().toLowerCase();
  if (specialUse === '\\Trash' || byName === 'trash' || TRASH_NAMES.has(lowered)) return 'trash';
  if (specialUse === '\\Junk' || byName === 'junk' || JUNK_NAMES.has(lowered)) return 'junk';
  return 'other';
}

/** IMAP numbers messages per folder, so finding one takes all three. They change when it moves. */
interface MessageRef {
  path: string;
  uidValidity: string;
  uid: number;
}

interface ListCursor {
  path: string;
  uidValidity: string;
  limit: number;
  beforeUid?: number;
  search: { from?: string; to?: string; subject?: string; text?: string; seen?: false };
  sinceMs?: number;
  beforeMs?: number;
  hasAttachments?: true;
}

/** IMAP4rev2 includes both extensions without naming them. A server may have it enabled or know nothing else. */
const supports = ({ capabilities, enabled }: ImapClient, extension: 'MOVE' | 'UIDPLUS') =>
  capabilities.has(extension) || enabled.has('IMAP4REV2') || (capabilities.has('IMAP4rev2') && !capabilities.has('IMAP4rev1'));

function refused(action: string): AppError {
  return new AppError('IMAP_ERROR', `The mail server did not ${action}.`, 502);
}

/** Describes an IMAP body structure in the form the shared MIME code reads. */
function toPart(node: MessageStructureObject, headers?: MailPart['headers']): MailPart {
  const { type, parameters, encoding, size = 0, disposition, dispositionParameters } = node;
  const multipart = /^multipart\//i.test(type);
  const own = [
    { name: 'Content-Type', value: parameters?.charset ? `${type}; charset="${parameters.charset}"` : type },
    { name: 'Content-Disposition', value: disposition ?? '' },
    { name: 'Content-ID', value: node.id ?? '' },
  ];
  return {
    partId: node.part ?? (multipart ? '' : '1'),
    mimeType: type,
    filename: dispositionParameters?.filename ?? parameters?.name ?? '',
    headers: [...own, ...(headers ?? [])],
    encoding,
    // Reported in transfer encoding: 78 characters of base64 carry 57 bytes
    body: { size: encoding?.toLowerCase() === 'base64' ? Math.round((size * 57) / 78) : size },
    parts: multipart ? (node.childNodes ?? []).map((child) => toPart(child)) : undefined,
  };
}

function payloadOf(message: FetchMessageObject): MailPart {
  const headers = message.headers ? parseHeaders(message.headers) : [];
  return toPart(message.bodyStructure ?? { type: 'text/plain' }, headers);
}

function dateMs(message: FetchMessageObject): number {
  return message.internalDate ? new Date(message.internalDate).getTime() : Number.NaN;
}

function receivedAt(message: FetchMessageObject): string | undefined {
  const ms = dateMs(message);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : undefined;
}

export class ImapProvider implements MailProvider {
  readonly accountAlias: string;
  readonly email: string;
  readonly providerType = 'imap_password' as const;

  private readonly session: MailSession;
  private readonly defaultMaxChars: number;
  private readonly sentCheckDelayMs: number;
  private readonly scanBudgetMs: number;
  private readonly cursors: CursorCodec<ListCursor>;
  /** Drafts that must not be sent: already out, or replaced by a newer version. */
  private readonly blockedDrafts = new Map<string, 'sent' | 'replaced'>();

  constructor(
    account: Pick<ImapPasswordAccountConfig, 'alias' | 'email'>,
    session: MailSession,
    options: { defaultMaxChars: number; sentCheckDelayMs?: number; scanBudgetMs?: number }
  ) {
    this.accountAlias = account.alias;
    this.email = account.email;
    this.session = session;
    this.defaultMaxChars = options.defaultMaxChars;
    this.sentCheckDelayMs = options.sentCheckDelayMs ?? 1500;
    this.scanBudgetMs = options.scanBudgetMs ?? SCAN_BUDGET_MS;
    this.cursors = new CursorCodec(account.alias);
  }

  /** IDs name their mailbox: folder and number alone could match a message in another account. */
  private encodeId({ path, uidValidity, uid }: MessageRef): string {
    return Buffer.from(JSON.stringify([this.email.toLowerCase(), path, uidValidity, uid]), 'utf8').toString('base64url');
  }

  private decodeId(id: string): MessageRef {
    try {
      const [email, path, uidValidity, uid] = JSON.parse(Buffer.from(id, 'base64url').toString('utf8')) as unknown[];
      if (
        email === this.email.toLowerCase() &&
        typeof path === 'string' &&
        typeof uidValidity === 'string' &&
        Number.isSafeInteger(uid) &&
        Number(uid) > 0
      ) {
        const ref = { path, uidValidity, uid: Number(uid) };
        // Drafts are blocked by their ID, so there must be only one way to write it
        if (this.encodeId(ref) === id) return ref;
      }
    } catch {
      // Reported below
    }
    throw new AppError('INVALID_MESSAGE_ID', 'Not a message ID of this mailbox.', 400);
  }

  private read<T>(operation: string, task: (client: ImapClient) => Promise<T>): Promise<T> {
    return this.session.run(operation, task, { retry: true });
  }

  async verifySending(): Promise<void> {
    await this.session.verifySending?.();
  }

  async close(): Promise<void> {
    await this.session.close?.();
  }

  async healthCheck(): Promise<{ ok: boolean; detail: string }> {
    try {
      await this.read('health check', (client) => client.noop());
      return { ok: true, detail: 'Connected to IMAP mailbox' };
    } catch (err) {
      return { ok: false, detail: err instanceof Error ? err.message : String(err) };
    }
  }

  // -------------------------------------------------------------------------
  // Folders
  // -------------------------------------------------------------------------

  async listFolders(): Promise<FolderInfo[]> {
    const folders = await this.read('list folders', (client) =>
      client.list({ statusQuery: { messages: true, unseen: true } })
    );
    return folders.map((folder) => ({
      id: folder.path,
      alias: SPECIAL_FOLDERS.find((f) => f.use === folder.specialUse)?.alias,
      displayName: folder.name,
      totalItemCount: folder.status?.messages ?? 0,
      unreadItemCount: folder.status?.unseen ?? 0,
      childFolderCount: folders.filter((f) => f.parentPath === folder.path).length,
      parentFolderId: folder.parentPath || undefined,
    }));
  }

  /** Accepts an alias or a folder path. */
  private findFolder(folders: ListResponse[], folder: string | undefined): ListResponse {
    const name = normalizeGraphFolderId(folder);
    const special = SPECIAL_FOLDERS.find((f) => f.graphName === name);
    const wanted = folder?.trim() || 'INBOX';
    const found =
      (special && folders.find((f) => f.specialUse === special.use)) ??
      folders.find((f) => f.path === wanted) ??
      folders.find((f) => f.path.toLowerCase() === wanted.toLowerCase());
    if (!found) throw new AppError('FOLDER_NOT_FOUND', `Folder '${wanted}' does not exist.`, 404);
    return found;
  }

  private async specialPath(client: ImapClient, alias: WellKnownFolderAlias): Promise<string> {
    return this.findFolder(await client.list(), alias).path;
  }

  async classifyDestination(folder: string): Promise<DestinationClass> {
    const folders = await this.read('list folders', (client) => client.list());
    // A folder inside Trash or Junk counts as Trash or Junk. Trash wins: it needs an extra scope.
    let result: DestinationClass = 'other';
    let current: ListResponse | undefined = this.findFolder(folders, folder);
    while (current) {
      const kind = classifyFolder(current);
      if (kind === 'trash') return kind;
      if (kind === 'junk') result = kind;
      const parent: string = current.parentPath;
      current = parent ? folders.find((f) => f.path === parent) : undefined;
    }
    return result;
  }

  // -------------------------------------------------------------------------
  // Reading
  // -------------------------------------------------------------------------

  /** Opens a folder and returns its UIDVALIDITY. */
  private async open(client: ImapClient, path: string): Promise<string> {
    const open = client.mailbox && client.mailbox.path === path ? client.mailbox : await client.mailboxOpen(path);
    return String(open.uidValidity);
  }

  private async fetchMessage(client: ImapClient, ref: MessageRef, allHeaders = true): Promise<FetchMessageObject> {
    // A new UIDVALIDITY means the server renumbered the folder, so the UID could be another message
    if ((await this.open(client, ref.path)) !== ref.uidValidity) throw messageNotFound();
    const [message] = await client.fetchAll(
      String(ref.uid),
      { ...SUMMARY_FIELDS, headers: allHeaders ? true : SUMMARY_HEADERS },
      { uid: true }
    );
    // One that is marked as deleted counts as gone, as in every list: moveOpen() may leave it so
    if (!message || message.flags?.has('\\Deleted')) throw messageNotFound();
    return message;
  }

  private async fetchParts(client: ImapClient, uid: number, parts: MailPart[]): Promise<Buffer[]> {
    if (parts.length === 0) return [];
    const [message] = await client.fetchAll(String(uid), { bodyParts: parts.map((p) => p.partId!) }, { uid: true });
    return parts.map((part) => {
      const raw = message?.bodyParts?.get(part.partId!);
      if (!raw) throw messageNotFound();
      return decodeTransfer(raw, part.encoding);
    });
  }

  private async loadBody(client: ImapClient, message: FetchMessageObject): Promise<LoadedMessage> {
    const payload = payloadOf(message);
    const { body, files } = leafParts(payload);
    const contents = await this.fetchParts(client, message.uid, body);
    body.forEach((part, i) => {
      part.body = { size: contents[i]!.byteLength, data: contents[i]!.toString('base64url') };
    });
    return { ...readBody(payload), payload, files, receivedAt: receivedAt(message) };
  }

  private toSummary(message: FetchMessageObject, ref: Omit<MessageRef, 'uid'>, isDraft: boolean): MessageSummary {
    const payload = payloadOf(message);
    const header = (name: string) => headerOf(payload, name);
    return {
      id: this.encodeId({ ...ref, uid: message.uid }),
      conversationId: message.threadId,
      internetMessageId: header('Message-ID') || undefined,
      subject: decodeHeaderWords(header('Subject')) || '(no subject)',
      from: parseAddressList(header('From'))[0] ?? null,
      to: parseAddressList(header('To')),
      receivedAt: receivedAt(message) ?? '',
      isRead: message.flags?.has('\\Seen') ?? false,
      isDraft: isDraft || (message.flags?.has('\\Draft') ?? false),
      hasAttachments: !message.bodyStructure || leafParts(payload).files.some((f) => !isInlineFile(f)),
      flagStatus: message.flags?.has('\\Flagged') ? 'flagged' : 'notFlagged',
      categories: [],
      parentFolderId: ref.path,
      bodyPreview: '',
    };
  }

  /** Loads the start of each body. One request per part number, as most messages share them. */
  private async loadPreviews(client: ImapClient, messages: FetchMessageObject[]): Promise<Map<number, string>> {
    const groups = new Map<string, Array<{ uid: number; part: MailPart }>>();
    for (const message of messages) {
      const { body } = leafParts(payloadOf(message));
      const part = body.find((p) => /plain$/i.test(p.mimeType ?? '')) ?? body[0];
      if (part) groups.set(part.partId!, [...(groups.get(part.partId!) ?? []), { uid: message.uid, part }]);
    }
    const previews = new Map<number, string>();
    for (const [key, group] of groups) {
      const loaded = await client.fetchAll(
        group.map((g) => g.uid).join(','),
        { uid: true, bodyParts: [{ key, start: 0, maxLength: PREVIEW_BYTES }] },
        { uid: true }
      );
      for (const message of loaded) {
        const part = group.find((g) => g.uid === message.uid)?.part;
        const raw = message.bodyParts?.get(key);
        if (!part || !raw) continue;
        let data = decodeTransfer(raw, part.encoding);
        // The cut may have split a character, so stop at the last ASCII byte
        if (raw.byteLength >= PREVIEW_BYTES) data = data.subarray(0, data.findLastIndex((b) => b < 0x80) + 1 || data.length);
        const { text, html } = readBody({ ...part, body: { data: data.toString('base64url') } });
        const plain = text ?? stripHtmlToText((html ?? '').replace(/<(style|script|head)\b(?![\s\S]*<\/\1>)[\s\S]*$/i, ''));
        previews.set(message.uid, plain.replace(/\s+/g, ' ').trim().slice(0, PREVIEW_CHARS));
      }
    }
    return previews;
  }

  /** Drops messages that are a single text and so have no attachments. Headers are quick to load. */
  private async withoutPlainMessages(client: ImapClient, uids: number[]): Promise<number[]> {
    const loaded = await client.fetchAll(
      uids.join(','),
      { uid: true, headers: ['Content-Type', 'Content-Disposition'] },
      { uid: true }
    );
    return loaded
      .filter((message) => {
        const payload = { headers: message.headers ? parseHeaders(message.headers) : [] };
        const type = headerOf(payload, 'Content-Type');
        const plain = !type || (/^\s*text\/(plain|html)\b/i.test(type) && !/name/i.test(type));
        return !plain || headerOf(payload, 'Content-Disposition') !== '';
      })
      .map((message) => message.uid);
  }

  private buildList(path: string, uidValidity: string, filter: ListMessagesFilter): ListCursor {
    const clean = (value: string | undefined) => value?.replace(/[\x00-\x1f\x7f]+/g, ' ').trim() || undefined;
    return {
      path,
      uidValidity,
      limit: Math.min(Math.max(filter.limit ?? 20, 1), 50),
      search: {
        from: clean(filter.from),
        to: clean(filter.to),
        subject: clean(filter.subject),
        text: clean(filter.query),
        // ImapFlow reads a `seen` key without a value as "unseen", so leave it out
        ...(filter.unreadOnly === true ? { seen: false as const } : {}),
      },
      sinceMs: filter.since?.trim() ? Date.parse(normalizeTimestamp(filter.since, 'since')) : undefined,
      beforeMs: filter.before?.trim() ? Date.parse(normalizeTimestamp(filter.before, 'before')) : undefined,
      hasAttachments: filter.hasAttachments === true ? true : undefined,
    };
  }

  async listMessages(filter: ListMessagesFilter): Promise<ListMessagesResult> {
    // Security: only cursors issued by this server for this mailbox are accepted
    const cursor = filter.cursor ? this.cursors.decode(filter.cursor) : null;
    return this.read('list messages', async (client) => {
      const folders = await client.list();
      const folder = cursor ? folders.find((f) => f.path === cursor.path) : this.findFolder(folders, filter.folder);
      const uidValidity = folder ? await this.open(client, folder.path) : undefined;
      if (!folder || !uidValidity || (cursor && cursor.uidValidity !== uidValidity)) {
        throw new AppError('INVALID_CURSOR', 'The folder changed. Repeat list_messages without a cursor.', 400);
      }
      const list = cursor ?? this.buildList(folder.path, uidValidity, filter);
      return this.listPage(client, list, folder.specialUse === '\\Drafts');
    });
  }

  private async listPage(client: ImapClient, list: ListCursor, isDrafts: boolean): Promise<ListMessagesResult> {
    const search: SearchObject = { ...list.search, deleted: false };
    if (list.beforeUid !== undefined) search.uid = `1:${list.beforeUid - 1}`;
    // Searches know whole days in the server's time zone. Ask for more; the exact cut follows below.
    if (list.sinceMs !== undefined) search.since = new Date(list.sinceMs - DAY_MS);
    if (list.beforeMs !== undefined) search.before = new Date(list.beforeMs + 2 * DAY_MS);
    // New arrivals become visible with the next command
    await client.noop();
    const found = list.beforeUid === 1 ? [] : await client.search(search, { uid: true });
    if (!found) throw refused('search this folder');
    const uids = found.sort((a, b) => b - a);

    const page: Array<{ message: FetchMessageObject; summary: MessageSummary }> = [];
    let consumed = 0;
    const deadline = Date.now() + this.scanBudgetMs;
    while (consumed < Math.min(uids.length, MAX_SCANNED) && page.length < list.limit) {
      if (consumed > 0 && Date.now() >= deadline) break;
      const chunk = uids.slice(consumed, consumed + (list.hasAttachments ? SCAN_CHUNK : list.limit));
      const wanted = list.hasAttachments ? await this.withoutPlainMessages(client, chunk) : chunk;
      const loaded =
        wanted.length > 0
          ? await client.fetchAll(wanted.join(','), { ...SUMMARY_FIELDS, headers: SUMMARY_HEADERS }, { uid: true })
          : [];
      const byUid = new Map(loaded.map((m) => [m.uid, m]));
      for (const uid of chunk) {
        if (page.length === list.limit) break;
        consumed += 1;
        const message = byUid.get(uid);
        if (!message) continue;
        const time = dateMs(message);
        if (time < (list.sinceMs ?? -Infinity) || time > (list.beforeMs ?? Infinity)) continue;
        const summary = this.toSummary(message, list, isDrafts);
        if (list.hasAttachments && !summary.hasAttachments) continue;
        if (filterByRecipient([summary], list.search.to).length === 0) continue;
        page.push({ message, summary });
      }
    }

    const previews = await this.loadPreviews(client, page.map((p) => p.message));
    return {
      messages: page.map(({ message, summary }) => ({ ...summary, bodyPreview: previews.get(message.uid) ?? '' })),
      nextCursor: consumed < uids.length ? this.cursors.encode({ ...list, beforeUid: uids[consumed - 1]! }) : null,
    };
  }

  async getMessage(
    messageId: string,
    options?: { bodyFormat?: 'text' | 'html'; maxChars?: number; includeHeaders?: boolean }
  ): Promise<MessageDetail> {
    const bodyFormat = options?.bodyFormat ?? 'text';
    const maxChars = Math.min(Math.max(options?.maxChars ?? this.defaultMaxChars, 200), 100_000);
    const ref = this.decodeId(messageId);
    return this.read('get message', async (client) => {
      const message = await this.fetchMessage(client, ref);
      const loaded = await this.loadBody(client, message);
      const body = bodyAs(bodyFormat, loaded);
      const addresses = (name: string) => parseAddressList(headerOf(loaded.payload, name));
      return {
        ...this.toSummary(message, ref, false),
        bodyPreview: bodyAs('text', loaded).replace(/\s+/g, ' ').trim().slice(0, PREVIEW_CHARS),
        cc: addresses('Cc'),
        bcc: addresses('Bcc'),
        replyTo: addresses('Reply-To'),
        bodyFormat,
        body: body.slice(0, maxChars),
        bodyTruncated: body.length > maxChars,
        attachments: loaded.files.map(fileMeta),
        ...(message.bodyStructure ? {} : { structureUnreadable: true as const }),
        internetMessageHeaders:
          options?.includeHeaders && message.headers ? parseHeaders(message.headers) : undefined,
        untrustedContentNotice: UNTRUSTED_CONTENT_NOTICE,
      };
    });
  }

  async getAttachment(messageId: string, attachmentId: string, maxBytes: number): Promise<AttachmentContent> {
    const ref = this.decodeId(messageId);
    return this.read('get attachment', async (client) => {
      const message = await this.fetchMessage(client, ref, false);
      const part = leafParts(payloadOf(message)).files.find((p) => p.partId === attachmentId);
      if (!part) throw new AppError('ATTACHMENT_NOT_FOUND', `Attachment '${attachmentId}' not found.`, 404);
      const meta = fileMeta(part);
      // The size is an estimate; leave room so that a file just within the limit is not refused
      assertAttachmentSize(meta.name, Math.floor(meta.size * 0.95), maxBytes);
      const [content] = await this.fetchParts(client, ref.uid, [part]);
      assertAttachmentSize(meta.name, content!.byteLength, maxBytes);
      return { ...meta, size: content!.byteLength, contentBytesBase64: content!.toString('base64') };
    });
  }

  // -------------------------------------------------------------------------
  // Changing messages
  // -------------------------------------------------------------------------

  /**
   * The messages with this Message-ID among those in `range` of the open folder. They are compared here, because
   * some servers, such as Stalwart, do not search this header and answer as if there was no such message.
   */
  private async withMessageId(client: ImapClient, messageId: string, range: string): Promise<number[]> {
    const loaded = await client.fetchAll(range, { uid: true, headers: ['message-id'] }, { uid: true });
    return loaded.filter((m) => headerOf(payloadOf(m), 'Message-ID') === messageId).map((m) => m.uid);
  }

  /** The UID that the next message in the folder gets at least. */
  private async nextUid(client: ImapClient, path: string): Promise<number | undefined> {
    const status = await client.status(path, { uidNext: true });
    return (status && status.uidNext) || undefined;
  }

  /** The ID of the only message with this Message-ID in the folder, from `firstUid` on. */
  private async findSaved(client: ImapClient, path: string, messageId: string, firstUid = 1): Promise<string> {
    const uidValidity = await this.open(client, path);
    await client.noop();
    // `*` is the last message, also if that is before the first one asked for
    const uids = (await this.withMessageId(client, messageId, `${firstUid}:*`)).filter((uid) => uid >= firstUid);
    return uids.length === 1 ? this.encodeId({ path, uidValidity, uid: uids[0]! }) : '';
  }

  /** Moves a message of the open folder. Returns '' when its new ID is unknown. */
  private async moveOpen(client: ImapClient, uid: number, destination: string): Promise<string> {
    // Only a server with UIDPLUS tells the new ID. In others the message is looked for, among those that are new
    let search: { messageId: string; firstUid: number } | undefined;
    if (!supports(client, 'UIDPLUS')) {
      const [message] = await client.fetchAll(String(uid), { uid: true, headers: ['message-id'] }, { uid: true });
      const messageId = message ? headerOf(payloadOf(message), 'Message-ID') : '';
      const firstUid = messageId && (await this.nextUid(client, destination));
      if (firstUid) search = { messageId, firstUid };
    }
    const moved = supports(client, 'MOVE')
      ? await client.messageMove(String(uid), destination, { uid: true })
      : await this.copyAndDelete(client, uid, destination);
    if (!moved) throw refused('move the message');
    const newUid = moved.uidMap?.get(uid);
    if (newUid && moved.uidValidity) {
      return this.encodeId({ path: destination, uidValidity: String(moved.uidValidity), uid: newUid });
    }
    // The message was moved, so this must not look like a failure
    return search ? this.findSaved(client, destination, search.messageId, search.firstUid).catch(() => '') : '';
  }

  /** For servers without MOVE. The original goes only after the copy was confirmed. */
  private async copyAndDelete(client: ImapClient, uid: number, destination: string) {
    const range = String(uid);
    const copied = await client.messageCopy(range, destination, { uid: true });
    if (!copied) return copied;
    if (!(await client.messageFlagsAdd(range, ['\\Deleted'], { uid: true }))) {
      const message = `The message was copied to '${destination}', but the original could not be removed, so there are two now. Tell the user, and do not move it again.`;
      throw new AppError('MOVE_INCOMPLETE', message, 502);
    }
    // Without UIDPLUS a server can only remove all marked messages, also those that another mail program has marked.
    // If the original stays, the mark hides it here and in mail programs. The message has moved by now, so a
    // failure from here on is none of the move
    try {
      // Some servers search only a part of a large folder and say so
      let isPartial = false;
      // The library's types leave `onMessageLimit` out
      const options = { uid: true, onMessageLimit: () => void (isPartial = true) };
      const marked = supports(client, 'UIDPLUS') ? [] : await client.search({ deleted: true }, options);
      if (marked && !isPartial && marked.every((other) => other === uid)) await client.messageDelete(range, { uid: true });
    } catch {
      // It stays marked
    }
    return copied;
  }

  async moveMessage(messageId: string, destinationFolder: string): Promise<MoveResult> {
    const ref = this.decodeId(messageId);
    return this.session.run('move message', async (client) => {
      const destination = this.findFolder(await client.list(), destinationFolder).path;
      const message = await this.fetchMessage(client, ref, false);
      // Whatever is in that folder counts as a draft, which may be deleted without the rights and checks for mail
      if (destination !== ref.path && !message.flags?.has('\\Draft') && destination === (await this.specialPath(client, 'drafts').catch(() => undefined))) {
        throw new AppError('NOT_A_DRAFT', 'Only drafts can be moved to the drafts folder.', 400);
      }
      return {
        oldMessageId: messageId,
        newMessageId: destination === ref.path ? messageId : await this.moveOpen(client, ref.uid, destination),
        fromFolderId: ref.path,
        toFolderId: destination,
        destination: destinationFolder,
      };
    });
  }

  async updateMessage(messageId: string, patch: UpdateMessagePatch): Promise<void> {
    if (patch.flagStatus === 'complete') {
      throw new AppError('UNSUPPORTED_FLAG', "This mailbox only supports flagStatus 'flagged' or 'notFlagged'.", 400);
    }
    if (patch.categories !== undefined) {
      throw new AppError('UNSUPPORTED_CATEGORIES', 'This mailbox does not support categories.', 400);
    }
    const ref = this.decodeId(messageId);
    const changes: Array<[flag: string, on: boolean]> = [];
    if (patch.isRead !== undefined) changes.push(['\\Seen', patch.isRead]);
    if (patch.flagStatus !== undefined) changes.push(['\\Flagged', patch.flagStatus === 'flagged']);
    await this.session.run('update message', async (client) => {
      await this.fetchMessage(client, ref, false);
      for (const [flag, on] of changes) {
        const change = on ? client.messageFlagsAdd : client.messageFlagsRemove;
        if (!(await change.call(client, String(ref.uid), [flag], { uid: true }))) throw refused('change the flags');
      }
    });
  }

  // -------------------------------------------------------------------------
  // Drafts
  // -------------------------------------------------------------------------

  private async loadDraft(client: ImapClient, draftId: string): Promise<{ ref: MessageRef; loaded: LoadedMessage }> {
    const ref = this.decodeId(draftId);
    // The folder decides, not the \Draft flag: a deleted draft keeps its flag and must not be sent
    if (ref.path !== (await this.specialPath(client, 'drafts'))) {
      throw new AppError('NOT_A_DRAFT', 'The message is not a draft.', 400);
    }
    return { ref, loaded: await this.loadBody(client, await this.fetchMessage(client, ref)) };
  }

  private snapshot(ref: MessageRef, loaded: LoadedMessage): DraftSnapshot {
    const draftId = this.encodeId(ref);
    // Stored messages never change in IMAP: every edit creates a new one with a new ID
    const snapshot = toDraftSnapshot(loaded, { account: this.accountAlias, email: this.email, draftId, revision: draftId });
    // SMTP sends under the account's own address, whatever sender the stored draft names. As a
    // recipient that address counts in any case, as it does for the copy to oneself.
    const self = this.email.toLowerCase();
    const own = (addresses: string[]) => addresses.map((a) => (a.toLowerCase() === self ? this.email : a));
    return { ...snapshot, from: this.email, to: own(snapshot.to), cc: own(snapshot.cc), bcc: own(snapshot.bcc) };
  }

  async getDraft(draftId: string): Promise<DraftSnapshot> {
    return this.read('get draft', async (client) => {
      const { ref, loaded } = await this.loadDraft(client, draftId);
      return this.snapshot(ref, loaded);
    });
  }

  private newMessageId(): string {
    return `<${crypto.randomUUID()}@${this.email.split('@')[1]}>`;
  }

  /** Saves and re-reads the draft, so the hash covers what send_draft will verify later. */
  private async saveDraft(client: ImapClient, { message, autoCcApplied }: ComposedMessage): Promise<DraftSnapshot> {
    const path = await this.specialPath(client, 'drafts');
    const messageId = this.newMessageId();
    const mime = buildMime({ ...message, messageId, date: new Date() });
    assertMessageFits(mime);
    const firstUid = supports(client, 'UIDPLUS') ? undefined : await this.nextUid(client, path);
    const saved = await client.append(path, Buffer.from(mime, 'utf8'), ['\\Draft', '\\Seen']);
    if (!saved) throw refused('save the draft');
    try {
      // Without UIDVALIDITY the number is a guess of the library
      const draftId = saved.uid && saved.uidValidity
        ? this.encodeId({ path, uidValidity: String(saved.uidValidity), uid: saved.uid })
        : await this.findSaved(client, path, messageId, firstUid);
      if (!draftId) throw refused('return the ID of the saved draft');
      const { ref, loaded } = await this.loadDraft(client, draftId);
      return { ...this.snapshot(ref, loaded), autoCcApplied };
    } catch {
      const text = "The draft was saved in the drafts folder, but could not be read back. Do not save it again: look for it in that folder with list_messages. If it replaces an earlier draft, that one is still there too.";
      throw new AppError('DRAFT_SAVED_UNREAD', text, 502);
    }
  }

  private async downloadFiles(client: ImapClient, uid: number, parts: MailPart[]): Promise<OutgoingFile[]> {
    assertFilesFit(parts.map((p) => p.body?.size ?? 0));
    const contents = await this.fetchParts(client, uid, parts);
    return parts.map((part, i) => ({
      name: fileMeta(part).name,
      contentType: fileMeta(part).contentType,
      content: contents[i]!,
      contentId: isInlineFile(part) ? contentIdOf(part) : undefined,
    }));
  }

  async createDraft(input: DraftInput, autoCcSelf: boolean): Promise<DraftSnapshot> {
    return this.session.run('create draft', (client) => this.saveDraft(client, composeNew(input, this.email, autoCcSelf)));
  }

  async createReplyDraft(input: ReplyDraftInput, autoCcSelf: boolean): Promise<DraftSnapshot> {
    const ref = this.decodeId(input.messageId);
    return this.session.run('create reply', async (client) => {
      const original = await this.loadBody(client, await this.fetchMessage(client, ref));
      return this.saveDraft(client, composeReply(original, input, this.email, autoCcSelf));
    });
  }

  async createForwardDraft(input: ForwardDraftInput, autoCcSelf: boolean): Promise<DraftSnapshot> {
    const ref = this.decodeId(input.messageId);
    return this.session.run('create forward', async (client) => {
      const original = await this.loadBody(client, await this.fetchMessage(client, ref));
      const files = await this.downloadFiles(client, ref.uid, original.files);
      return this.saveDraft(client, composeForward(original, files, input, this.email, autoCcSelf));
    });
  }

  /** Saves a new version, which gets a new draft ID, and moves the previous one to the trash. */
  async updateDraft(draftId: string, input: Partial<DraftInput>, autoCcSelf: boolean): Promise<DraftSnapshot> {
    return this.session.run('update draft', async (client) => {
      const { ref, loaded } = await this.loadDraft(client, draftId);
      const files = await this.downloadFiles(client, ref.uid, loaded.files);
      const existing = this.snapshot(ref, loaded);
      const saved = await this.saveDraft(
        client,
        composeUpdate(existing, loaded.payload, files, input, this.email, autoCcSelf)
      );
      try {
        await this.moveOpen(client, ref.uid, await this.specialPath(client, 'trash'));
      } catch {
        // The new version is saved; reporting a failure would only make the caller save it twice
        this.blockedDrafts.set(draftId, 'replaced');
        console.error(JSON.stringify({ event: 'old_draft_not_trashed', account: this.accountAlias }));
        return {
          ...saved,
          warning: `The previous version (draftId ${draftId}) could not be moved to the trash and is still in the drafts folder. Tell the user, and delete it with delete_draft.`,
        };
      }
      return saved;
    });
  }

  /** Moves the draft to the trash. Nothing in this provider deletes permanently. */
  async deleteDraft(draftId: string): Promise<void> {
    await this.session.run('delete draft', async (client) => {
      const { ref } = await this.loadDraft(client, draftId);
      await this.moveOpen(client, ref.uid, await this.specialPath(client, 'trash'));
    });
  }

  /** Whether this message was sent. If the server does not search for it, only mail from `after` on counts. */
  private async isInSent(client: ImapClient, messageId: string, after: number | undefined): Promise<boolean> {
    await this.open(client, await this.specialPath(client, 'sent'));
    await client.noop();
    const found = await client.search({ header: { 'Message-ID': messageId } }, { uid: true });
    if (!found) throw refused('search the sent folder');
    if (found.length > 0) return true;
    // This can also mean that the server does not search this header. Only the day counts, in the server's time zone
    const recent = await client.search(after ? { since: new Date(after - 2 * 86_400_000) } : { all: true }, { uid: true });
    if (!recent) throw refused('search the sent folder');
    // The newest first, and not too many at once, which some servers refuse
    recent.sort((a, b) => b - a);
    for (let i = 0; i < recent.length; i += HEADER_BATCH) {
      const range = recent.slice(i, i + HEADER_BATCH).join(',');
      if ((await this.withMessageId(client, messageId, range)).length > 0) return true;
    }
    return false;
  }

  /**
   * Sends what the reviewer saw: the message is rebuilt from the snapshot's fields, so parts of a
   * stored draft that the snapshot does not show, such as a differing text version, never go out.
   */
  async sendDraft(draftId: string): Promise<{ rejectedRecipients: string[] }> {
    const alreadySent = () =>
      new AppError('ALREADY_SENT', 'This draft was already sent. It was not sent again.', 409);
    if (this.blockedDrafts.get(draftId) === 'sent') throw alreadySent();
    if (this.blockedDrafts.get(draftId) === 'replaced') {
      throw new AppError('DRAFT_REPLACED', 'update_draft saved a newer version of this draft. Send that one.', 409);
    }
    const prepared = await this.read('prepare sending', async (client) => {
      const { ref, loaded } = await this.loadDraft(client, draftId);
      const files = await this.downloadFiles(client, ref.uid, loaded.files);
      const messageId = headerOf(loaded.payload, 'Message-ID') || this.newMessageId();
      if (await this.isInSent(client, messageId, loaded.receivedAt ? Date.parse(loaded.receivedAt) : undefined)) throw alreadySent();
      const { message } = composeUpdate(this.snapshot(ref, loaded), loaded.payload, files, {}, this.email, false);
      return { ref, messageId, message: { ...message, from: this.email, messageId, date: new Date() } };
    });

    const { message, messageId, ref } = prepared;
    const recipients = [...new Set([...message.to, ...message.cc, ...message.bcc].map(lowerDomain))];
    const mime = buildMime({ ...message, bcc: [] });
    // Only the files of drafts from other mail programs have been checked so far
    assertMessageFits(mime);
    const result = await this.session.send({ from: this.email, to: recipients }, mime);

    // The message is out. A failure from here on must not look like a failed sending.
    this.blockedDrafts.set(draftId, 'sent');
    try {
      await this.fileSentMessage(ref, messageId, buildMime(message));
    } catch {
      console.error(JSON.stringify({ event: 'sent_message_not_filed', account: this.accountAlias }));
    }
    return result;
  }

  /** Some servers store sent mail themselves, a moment later. Add a copy only if this one does not. */
  private async fileSentMessage(ref: MessageRef, messageId: string, copy: string): Promise<void> {
    let stored = false;
    for (let attempt = 0; attempt < 3 && !stored; attempt += 1) {
      if (attempt > 0) await sleep(this.sentCheckDelayMs);
      stored = await this.read('check sent folder', (client) => this.isInSent(client, messageId, Date.now()));
    }
    await this.session.run('file sent message', async (client) => {
      if (!stored) await client.append(await this.specialPath(client, 'sent'), Buffer.from(copy, 'utf8'), ['\\Seen']);
      if ((await this.open(client, ref.path)) === ref.uidValidity) {
        await this.moveOpen(client, ref.uid, await this.specialPath(client, 'trash'));
      }
    });
  }
}

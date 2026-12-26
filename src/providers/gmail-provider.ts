import crypto from 'node:crypto';
import type { AccessTokenProvider } from '../auth/graph-auth.js';
import {
  AppError,
  type AttachmentContent,
  type DraftInput,
  type DraftSnapshot,
  type FolderInfo,
  type ForwardDraftInput,
  type GmailOAuthAccountConfig,
  type ListMessagesFilter,
  type ListMessagesResult,
  type MessageDetail,
  type MessageSummary,
  type MoveResult,
  type ReplyDraftInput,
  type UpdateMessagePatch,
  type WellKnownFolderAlias,
} from '../types.js';
import { MailApiClient } from './api-client.js';
import { normalizeGraphFolderId, type DestinationClass, type MailProvider } from './mail-provider.js';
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
import {
  buildMime,
  contentIdOf,
  decodeHeaderWords,
  filePartId,
  hasHiddenAlternatives,
  headerOf,
  isInlineFile,
  leafParts,
  parseAddressList,
  readBody,
  type MailPart,
  type OutgoingFile,
  type OutgoingMessage,
} from './mime.js';
import { CursorCodec, UNTRUSTED_CONTENT_NOTICE, filterByRecipient, normalizeTimestamp, sendResultUnknown, stripHtmlToText } from './shared.js';

const MAX_CONCURRENT_REQUESTS = 4;
const SUMMARY_HEADERS = ['From', 'To', 'Subject', 'Message-ID'];

/** Gmail has no Archive folder: archived mail is mail without the INBOX label. */
const ARCHIVE = 'ARCHIVE';
const SYSTEM_FOLDERS: Array<{ id: string; alias: WellKnownFolderAlias; graphName: string }> = [
  { id: 'INBOX', alias: 'inbox', graphName: 'inbox' },
  { id: 'SPAM', alias: 'junk', graphName: 'junkemail' },
  { id: 'TRASH', alias: 'trash', graphName: 'deleteditems' },
  { id: 'DRAFT', alias: 'drafts', graphName: 'drafts' },
  { id: 'SENT', alias: 'sent', graphName: 'sentitems' },
];
/** System labels that decide where a message lives and that can be changed. */
const PLACE_LABELS = ['INBOX', 'SPAM', 'TRASH'];
/**
 * Prefix of `fromFolderId`: the exact labels a message had before a move. A message can be in the
 * inbox and carry several labels, so a single folder ID would not be enough to undo a move.
 */
const EXACT_LABELS_PREFIX = 'labels:';

interface GmailMessage {
  id: string;
  threadId?: string;
  labelIds?: string[];
  snippet?: string;
  internalDate?: string;
  payload?: MailPart;
}

interface GmailLabel {
  id: string;
  name?: string;
  type?: string;
  messagesTotal?: number;
  messagesUnread?: number;
}

interface GmailDraft {
  id: string;
  message?: GmailMessage;
}

interface ListCursor {
  q: string;
  labelId?: string;
  limit: number;
  pageToken?: string;
  to?: string;
  sinceMs?: number;
  beforeMs?: number;
}

type Destination = { kind: 'folder'; id: string } | { kind: 'exact'; labels: string[] };

function receivedAt(message: GmailMessage | undefined): string | undefined {
  const ms = Number(message?.internalDate);
  return message?.internalDate && Number.isFinite(ms) ? new Date(ms).toISOString() : undefined;
}

/** A quoted search phrase. Quotes and grouping characters in the value could change the query. */
function searchPhrase(value: string): string {
  return `"${value.replace(/["(){}\\]/g, ' ').trim()}"`;
}

export class GmailProvider implements MailProvider {
  readonly accountAlias: string;
  readonly email: string;
  readonly providerType = 'gmail_oauth' as const;

  private readonly tokenProvider: AccessTokenProvider;
  private readonly baseUrl: string;
  private readonly defaultMaxChars: number;
  private readonly client: MailApiClient;
  private readonly cursors: CursorCodec<ListCursor>;
  /** Message IDs of drafts that may already be out. Editing a draft gives it a new message ID. */
  private readonly unconfirmedSends = new Set<string>();

  constructor(
    account: GmailOAuthAccountConfig,
    tokenProvider: AccessTokenProvider,
    options: { gmailBaseUrl: string; defaultMaxChars: number; retryBaseDelayMs?: number }
  ) {
    this.accountAlias = account.alias;
    this.email = account.email;
    this.tokenProvider = tokenProvider;
    this.baseUrl = options.gmailBaseUrl.replace(/\/+$/, '');
    this.defaultMaxChars = options.defaultMaxChars;
    this.cursors = new CursorCodec(account.alias);
    this.client = new MailApiClient({
      service: 'Gmail',
      account: account.alias,
      maxConcurrent: MAX_CONCURRENT_REQUESTS,
      collections: ['messages', 'drafts', 'labels', 'profile'],
      retryBaseDelayMs: options.retryBaseDelayMs,
    });
  }

  private async request<T>(
    method: string,
    path: string,
    options?: { json?: unknown; upload?: { contentType: string; body: string }; sending?: boolean }
  ): Promise<T> {
    const token = await this.tokenProvider.getAccessToken();
    const headers: Record<string, string> = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
    const init: RequestInit = { headers };
    if (options?.upload) {
      headers['Content-Type'] = options.upload.contentType;
      init.body = options.upload.body;
    } else if (options?.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.json);
    }
    const url = `${this.baseUrl}${options?.upload ? '/upload' : ''}/gmail/v1/users/me${path}`;
    return this.client.withRequestSlot(async () => {
      const sending = options?.sending;
      // An accepted sending stays accepted if the connection breaks while its answer is read
      const read = (res: Response) => (sending ? res.text().then(() => '', () => '') : res.text());
      const text = await this.client.fetch(method, url, path, init, read, { sending });
      return text ? (JSON.parse(text) as T) : (undefined as T);
    });
  }

  async healthCheck(): Promise<{ ok: boolean; detail: string }> {
    const ready = this.tokenProvider.checkReadiness();
    if (!ready.ok) return ready;
    try {
      const profile = await this.request<{ emailAddress?: string }>('GET', '/profile');
      if (profile.emailAddress?.toLowerCase() !== this.email.toLowerCase()) {
        return { ok: false, detail: 'The Google authorization belongs to a different mailbox' };
      }
      return { ok: true, detail: 'Connected to Gmail mailbox' };
    } catch (err) {
      return { ok: false, detail: err instanceof Error ? err.message : String(err) };
    }
  }

  // -------------------------------------------------------------------------
  // Labels as folders
  // -------------------------------------------------------------------------

  private async userLabels(): Promise<GmailLabel[]> {
    const data = await this.request<{ labels?: GmailLabel[] }>('GET', '/labels');
    return (data.labels ?? []).filter((l) => l.type === 'user');
  }

  async listFolders(): Promise<FolderInfo[]> {
    const labels = await this.userLabels();
    const counts = await Promise.all(
      [...SYSTEM_FOLDERS, ...labels].map((l) => this.request<GmailLabel>('GET', `/labels/${encodeURIComponent(l.id)}`))
    );
    // Nested labels are only a naming convention: "Parent/Child"
    const parentOf = (name: string) => {
      for (let i = name.lastIndexOf('/'); i > 0; i = name.lastIndexOf('/', i - 1)) {
        const parent = labels.find((l) => l.name === name.slice(0, i));
        if (parent) return parent.id;
      }
      return undefined;
    };
    const parents = labels.map((l) => parentOf(l.name ?? ''));
    return counts.map((label) => ({
      id: label.id,
      alias: SYSTEM_FOLDERS.find((f) => f.id === label.id)?.alias,
      displayName: label.name ?? '',
      totalItemCount: label.messagesTotal ?? 0,
      unreadItemCount: label.messagesUnread ?? 0,
      childFolderCount: parents.filter((p) => p === label.id).length,
      parentFolderId: label.type === 'user' ? parentOf(label.name ?? '') : undefined,
    }));
  }

  /** Accepts an alias, a label ID, or the exact name of a label. */
  private async resolveFolder(folder: string | undefined): Promise<string> {
    const name = normalizeGraphFolderId(folder);
    const lowered = name.toLowerCase();
    if (lowered === 'archive') return ARCHIVE;
    const system = SYSTEM_FOLDERS.find((f) => f.graphName === name || f.id.toLowerCase() === lowered);
    if (system) return system.id;
    const labels = await this.userLabels();
    const label = labels.find((l) => l.id === name) ?? labels.find((l) => l.name?.toLowerCase() === lowered);
    if (!label) throw new AppError('FOLDER_NOT_FOUND', `Folder or label '${name}' does not exist.`, 404);
    return label.id;
  }

  private async resolveDestination(folder: string): Promise<Destination> {
    if (folder.startsWith(EXACT_LABELS_PREFIX)) {
      const labels = folder.slice(EXACT_LABELS_PREFIX.length).split(',').filter(Boolean);
      const known = new Set([...PLACE_LABELS, ...(await this.userLabels()).map((l) => l.id)]);
      const missing = labels.filter((l) => !known.has(l));
      if (missing.length > 0) {
        throw new AppError('INVALID_DESTINATION', `Labels no longer exist: ${missing.join(', ')}.`, 400);
      }
      return { kind: 'exact', labels };
    }
    const id = await this.resolveFolder(folder);
    if (id === 'SENT' || id === 'DRAFT') {
      throw new AppError('INVALID_DESTINATION', `Gmail does not allow moving messages into '${folder}'.`, 400);
    }
    return { kind: 'folder', id };
  }

  async classifyDestination(folder: string): Promise<DestinationClass> {
    const destination = await this.resolveDestination(folder);
    const labels = destination.kind === 'exact' ? destination.labels : [destination.id];
    if (labels.includes('TRASH')) return 'trash';
    return labels.includes('SPAM') ? 'junk' : 'other';
  }

  private folderOf(labelIds: string[], labels: GmailLabel[]): string {
    return (
      ['TRASH', 'SPAM', 'DRAFT', 'INBOX'].find((id) => labelIds.includes(id)) ??
      labels.find((l) => labelIds.includes(l.id))?.id ??
      (labelIds.includes('SENT') ? 'SENT' : ARCHIVE)
    );
  }

  // -------------------------------------------------------------------------
  // Reading
  // -------------------------------------------------------------------------

  private toSummary(message: GmailMessage, labels: GmailLabel[], hasAttachments: boolean): MessageSummary {
    const labelIds = message.labelIds ?? [];
    const header = (name: string) => headerOf(message.payload, name);
    return {
      id: message.id,
      conversationId: message.threadId,
      internetMessageId: header('Message-ID') || undefined,
      subject: decodeHeaderWords(header('Subject')) || '(no subject)',
      from: parseAddressList(header('From'))[0] ?? null,
      to: parseAddressList(header('To')),
      receivedAt: receivedAt(message) ?? '',
      isRead: !labelIds.includes('UNREAD'),
      isDraft: labelIds.includes('DRAFT'),
      hasAttachments,
      flagStatus: labelIds.includes('STARRED') ? 'flagged' : 'notFlagged',
      categories: labels.filter((l) => labelIds.includes(l.id)).map((l) => l.name ?? l.id),
      parentFolderId: this.folderOf(labelIds, labels),
      // Snippets are HTML-escaped text
      bodyPreview: stripHtmlToText(message.snippet ?? ''),
    };
  }

  private async search(list: Pick<ListCursor, 'q' | 'labelId' | 'limit' | 'pageToken'>) {
    const params = new URLSearchParams({ maxResults: String(list.limit) });
    if (list.q) params.set('q', list.q);
    if (list.labelId) params.set('labelIds', list.labelId);
    if (list.labelId === 'SPAM' || list.labelId === 'TRASH') params.set('includeSpamTrash', 'true');
    if (list.pageToken) params.set('pageToken', list.pageToken);
    return this.request<{ messages?: Array<{ id: string }>; nextPageToken?: string }>('GET', `/messages?${params}`);
  }

  private async buildSearch(filter: ListMessagesFilter): Promise<ListCursor> {
    const folder = await this.resolveFolder(filter.folder);
    const terms: string[] = [];
    if (folder === ARCHIVE) terms.push('-in:inbox -in:sent -in:drafts -in:chats');
    if (filter.query?.trim()) terms.push(`(${filter.query.trim()})`);
    if (filter.from?.trim()) terms.push(`from:${searchPhrase(filter.from)}`);
    if (filter.to?.trim()) terms.push(`to:${searchPhrase(filter.to)}`);
    if (filter.subject?.trim()) terms.push(`subject:${searchPhrase(filter.subject)}`);
    if (filter.unreadOnly === true) terms.push('is:unread');
    if (filter.hasAttachments === true) terms.push('has:attachment');
    // Search works in whole seconds. Ask for slightly more; listMessages() then cuts exactly.
    const sinceMs = filter.since?.trim() ? Date.parse(normalizeTimestamp(filter.since, 'since')) : undefined;
    const beforeMs = filter.before?.trim() ? Date.parse(normalizeTimestamp(filter.before, 'before')) : undefined;
    if (sinceMs !== undefined) terms.push(`after:${Math.max(Math.floor(sinceMs / 1000) - 1, 0)}`);
    if (beforeMs !== undefined) terms.push(`before:${Math.max(Math.ceil(beforeMs / 1000) + 1, 0)}`);
    return {
      q: terms.join(' '),
      labelId: folder === ARCHIVE ? undefined : folder,
      limit: Math.min(Math.max(filter.limit ?? 20, 1), 50),
      to: filter.to?.trim() || undefined,
      sinceMs,
      beforeMs,
    };
  }

  /** Summaries come without attachment data, so ask the search which of these messages have any. */
  private async withAttachments(messages: GmailMessage[], list: ListCursor): Promise<Set<string>> {
    const times = messages.map((m) => Number(m.internalDate)).filter(Number.isFinite);
    if (times.length === 0) return new Set();
    const after = Math.max(Math.floor(Math.min(...times) / 1000) - 1, 0);
    const before = Math.ceil(Math.max(...times) / 1000) + 1;
    const found = await this.search({
      q: `${list.q} has:attachment after:${after} before:${before}`.trim(),
      labelId: list.labelId,
      limit: 500,
    });
    return new Set((found.messages ?? []).map((m) => m.id));
  }

  async listMessages(filter: ListMessagesFilter): Promise<ListMessagesResult> {
    // Security: only cursors issued by this server for this mailbox are accepted
    const list = filter.cursor ? this.cursors.decode(filter.cursor) : await this.buildSearch(filter);
    const page = await this.search(list);
    const params = new URLSearchParams({ format: 'metadata' });
    for (const name of SUMMARY_HEADERS) params.append('metadataHeaders', name);
    const [labels, messages] = await Promise.all([
      this.userLabels(),
      Promise.all(
        (page.messages ?? []).map((m) =>
          this.request<GmailMessage>('GET', `/messages/${encodeURIComponent(m.id)}?${params}`)
        )
      ),
    ]);
    const attached = await this.withAttachments(messages, list);
    const inRange = messages.filter((m) => {
      const time = Number(m.internalDate);
      return !(time < (list.sinceMs ?? -Infinity)) && !(time > (list.beforeMs ?? Infinity));
    });
    return {
      // Gmail's to: search can also match other recipient fields
      messages: filterByRecipient(
        inRange.map((m) => this.toSummary(m, labels, attached.has(m.id))),
        list.to
      ),
      nextCursor: page.nextPageToken ? this.cursors.encode({ ...list, pageToken: page.nextPageToken }) : null,
    };
  }

  private async readFile(messageId: string, part: MailPart, maxBytes = Infinity): Promise<Buffer> {
    const { name, size } = fileMeta(part);
    assertAttachmentSize(name, size, maxBytes);
    let data = part.body?.data;
    if (data === undefined && part.body?.attachmentId) {
      const body = await this.request<{ data?: string }>(
        'GET',
        `/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(part.body.attachmentId)}`
      );
      data = body.data;
    }
    if (data === undefined) {
      throw new AppError('ATTACHMENT_TYPE_UNSUPPORTED', `Attachment '${name}' has no downloadable content.`, 415);
    }
    const content = Buffer.from(data, 'base64url');
    assertAttachmentSize(name, content.byteLength, maxBytes);
    return content;
  }

  /** Loads a message with its complete body; Gmail delivers long texts as separate downloads. */
  private async loadBody(message: GmailMessage): Promise<LoadedMessage> {
    const { body, files } = leafParts(message.payload);
    await Promise.all(
      body.map(async (part) => {
        if (part.body?.data === undefined && part.body?.attachmentId) {
          part.body.data = (await this.readFile(message.id, part)).toString('base64url');
        }
      })
    );
    return { ...readBody(message.payload), payload: message.payload, files, receivedAt: receivedAt(message) };
  }

  private getFullMessage(messageId: string): Promise<GmailMessage> {
    return this.request<GmailMessage>('GET', `/messages/${encodeURIComponent(messageId)}?format=full`);
  }

  async getMessage(
    messageId: string,
    options?: { bodyFormat?: 'text' | 'html'; maxChars?: number; includeHeaders?: boolean }
  ): Promise<MessageDetail> {
    const bodyFormat = options?.bodyFormat ?? 'text';
    const maxChars = Math.min(Math.max(options?.maxChars ?? this.defaultMaxChars, 200), 100_000);
    const [message, labels] = await Promise.all([this.getFullMessage(messageId), this.userLabels()]);
    const loaded = await this.loadBody(message);
    const body = bodyAs(bodyFormat, loaded);
    const attachments = loaded.files.map(fileMeta);
    const addresses = (name: string) => parseAddressList(headerOf(message.payload, name));

    return {
      ...this.toSummary(message, labels, attachments.some((a) => !a.isInline)),
      cc: addresses('Cc'),
      bcc: addresses('Bcc'),
      replyTo: addresses('Reply-To'),
      bodyFormat,
      body: body.slice(0, maxChars),
      bodyTruncated: body.length > maxChars,
      attachments,
      internetMessageHeaders: options?.includeHeaders
        ? (message.payload?.headers ?? []).map((h) => ({ name: h.name ?? '', value: h.value ?? '' }))
        : undefined,
      untrustedContentNotice: UNTRUSTED_CONTENT_NOTICE,
    };
  }

  async getAttachment(messageId: string, attachmentId: string, maxBytes: number): Promise<AttachmentContent> {
    const message = await this.getFullMessage(messageId);
    const part = leafParts(message.payload).files.find((p) => filePartId(p) === attachmentId);
    if (!part) throw new AppError('ATTACHMENT_NOT_FOUND', `Attachment '${attachmentId}' not found.`, 404);
    const content = await this.readFile(messageId, part, maxBytes);
    return { ...fileMeta(part), size: content.byteLength, contentBytesBase64: content.toString('base64') };
  }

  // -------------------------------------------------------------------------
  // Changing labels
  // -------------------------------------------------------------------------

  private async modifyLabels(messageId: string, before: string[], add: string[], remove: string[]): Promise<void> {
    const addLabelIds = add.filter((id) => !before.includes(id));
    const removeLabelIds = remove.filter((id) => before.includes(id));
    if (addLabelIds.length === 0 && removeLabelIds.length === 0) return;
    await this.request('POST', `/messages/${encodeURIComponent(messageId)}/modify`, {
      json: { addLabelIds, removeLabelIds },
    });
  }

  private async labelIdsOf(messageId: string): Promise<string[]> {
    const message = await this.request<GmailMessage>(
      'GET',
      `/messages/${encodeURIComponent(messageId)}?format=minimal`
    );
    return message.labelIds ?? [];
  }

  /**
   * Moving changes where a message lives (inbox, spam, trash, or none of them) and keeps the
   * user's own labels. The message ID stays the same.
   */
  async moveMessage(messageId: string, destinationFolder: string): Promise<MoveResult> {
    const [destination, current, labels] = await Promise.all([
      this.resolveDestination(destinationFolder),
      this.labelIdsOf(messageId),
      this.userLabels(),
    ]);
    const movable = [...PLACE_LABELS, ...labels.map((l) => l.id)];
    const before = current.filter((id) => movable.includes(id));
    let after: string[];
    if (destination.kind === 'exact') {
      after = destination.labels;
    } else {
      after = before.filter((id) => !PLACE_LABELS.includes(id) && id !== destination.id);
      if (destination.id !== ARCHIVE) after.push(destination.id);
    }
    await this.modifyLabels(messageId, before, after, before.filter((id) => !after.includes(id)));

    return {
      oldMessageId: messageId,
      newMessageId: messageId,
      fromFolderId: `${EXACT_LABELS_PREFIX}${before.join(',')}`,
      toFolderId: destination.kind === 'folder' ? destination.id : this.folderOf(after, labels),
      destination: destinationFolder,
    };
  }

  async updateMessage(messageId: string, patch: UpdateMessagePatch): Promise<void> {
    if (patch.flagStatus === 'complete') {
      throw new AppError('UNSUPPORTED_FLAG', "Gmail only has stars: use flagStatus 'flagged' or 'notFlagged'.", 400);
    }
    const before = await this.labelIdsOf(messageId);
    const add: string[] = [];
    const remove: string[] = [];
    if (patch.isRead !== undefined) (patch.isRead ? remove : add).push('UNREAD');
    if (patch.flagStatus !== undefined) (patch.flagStatus === 'flagged' ? add : remove).push('STARRED');
    if (patch.categories !== undefined) {
      // As in Outlook, the given list replaces the current one. Missing labels are created.
      const labels = await this.userLabels();
      const wanted: string[] = [];
      for (const name of new Set(patch.categories.map((c) => c.trim()).filter(Boolean))) {
        const existing = labels.find((l) => l.name?.toLowerCase() === name.toLowerCase());
        wanted.push((existing ?? (await this.request<GmailLabel>('POST', '/labels', { json: { name } }))).id);
      }
      add.push(...wanted);
      remove.push(...labels.map((l) => l.id).filter((id) => !wanted.includes(id)));
    }
    await this.modifyLabels(messageId, before, add, remove);
  }

  // -------------------------------------------------------------------------
  // Drafts
  // -------------------------------------------------------------------------

  /** Accepts a draft ID or, as listed in the drafts folder, the ID of the draft's message. */
  private async loadDraft(id: string): Promise<{ id: string; message: GmailMessage }> {
    let draftId = id;
    let pageToken: string | undefined;
    do {
      const params = new URLSearchParams({ maxResults: '500' });
      if (pageToken) params.set('pageToken', pageToken);
      const page = await this.request<{ drafts?: GmailDraft[]; nextPageToken?: string }>('GET', `/drafts?${params}`);
      const match = page.drafts?.find((d) => d.id === id || d.message?.id === id);
      if (match) {
        draftId = match.id;
        const draft = await this.request<GmailDraft>('GET', `/drafts/${encodeURIComponent(draftId)}?format=full`);
        if (draft.message) return { id: draftId, message: draft.message };
        break;
      }
      pageToken = page.nextPageToken;
    } while (pageToken);
    throw new AppError('NOT_A_DRAFT', `Message '${id}' is not a draft.`, 400);
  }

  private snapshot(draft: { id: string; message: GmailMessage }, loaded: LoadedMessage): DraftSnapshot {
    return toDraftSnapshot(loaded, {
      account: this.accountAlias,
      email: this.email,
      draftId: draft.id,
      // Gmail gives a draft a new message ID on every edit, wherever the edit was made
      revision: draft.message.id,
    });
  }

  async getDraft(draftId: string): Promise<DraftSnapshot> {
    const draft = await this.loadDraft(draftId);
    return this.snapshot(draft, await this.loadBody(draft.message));
  }

  /** Request body that carries a draft's metadata and its new content. */
  private mimeUpload(metadata: object, message: OutgoingMessage): { contentType: string; body: string } {
    const mime = buildMime(message);
    assertMessageFits(mime);
    const boundary = `upload_${crypto.randomBytes(18).toString('hex')}`;
    return {
      contentType: `multipart/related; boundary=${boundary}`,
      body:
        `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n` +
        `--${boundary}\r\nContent-Type: message/rfc822\r\n\r\n${mime}\r\n--${boundary}--`,
    };
  }

  /** Saves and re-reads the draft, so the hash covers what send_draft will verify later. */
  private async saveDraft(
    { message, autoCcApplied }: ComposedMessage,
    options: { draftId?: string; threadId?: string } = {}
  ): Promise<DraftSnapshot> {
    const metadata = { message: options.threadId ? { threadId: options.threadId } : {} };
    const path = options.draftId ? `/drafts/${encodeURIComponent(options.draftId)}` : '/drafts';
    const saved = await this.request<GmailDraft>(options.draftId ? 'PUT' : 'POST', `${path}?uploadType=multipart`, {
      upload: this.mimeUpload(metadata, message),
    });
    return { ...(await this.getDraft(saved.id)), autoCcApplied };
  }

  private async downloadFiles(messageId: string, parts: MailPart[]): Promise<OutgoingFile[]> {
    assertFilesFit(parts.map((p) => p.body?.size ?? 0));
    return Promise.all(
      parts.map(async (part) => ({
        name: fileMeta(part).name,
        contentType: fileMeta(part).contentType,
        content: await this.readFile(messageId, part),
        contentId: isInlineFile(part) ? contentIdOf(part) : undefined,
      }))
    );
  }

  async createDraft(input: DraftInput, autoCcSelf: boolean): Promise<DraftSnapshot> {
    return this.saveDraft(composeNew(input, this.email, autoCcSelf));
  }

  async createReplyDraft(input: ReplyDraftInput, autoCcSelf: boolean): Promise<DraftSnapshot> {
    const original = await this.getFullMessage(input.messageId);
    const reply = composeReply(await this.loadBody(original), input, this.email, autoCcSelf);
    return this.saveDraft(reply, { threadId: original.threadId });
  }

  async createForwardDraft(input: ForwardDraftInput, autoCcSelf: boolean): Promise<DraftSnapshot> {
    const original = await this.getFullMessage(input.messageId);
    const loaded = await this.loadBody(original);
    const files = await this.downloadFiles(original.id, loaded.files);
    return this.saveDraft(composeForward(loaded, files, input, this.email, autoCcSelf));
  }

  async updateDraft(draftId: string, input: Partial<DraftInput>, autoCcSelf: boolean): Promise<DraftSnapshot> {
    const draft = await this.loadDraft(draftId);
    const loaded = await this.loadBody(draft.message);
    const files = await this.downloadFiles(draft.message.id, loaded.files);
    const updated = composeUpdate(this.snapshot(draft, loaded), loaded.payload, files, input, this.email, autoCcSelf);
    return this.saveDraft(updated, { draftId: draft.id, threadId: draft.message.threadId });
  }

  /** Moves the draft to the trash. Gmail's own draft deletion is permanent, which is never offered. */
  async deleteDraft(draftId: string): Promise<void> {
    const draft = await this.loadDraft(draftId);
    await this.request('POST', `/messages/${encodeURIComponent(draft.message.id)}/trash`);
  }

  /**
   * Sends what the reviewer saw. A draft whose parts the snapshot does not all show, such as a
   * differing text version, is rebuilt from the snapshot; Gmail replaces its content while sending.
   */
  async sendDraft(draftId: string): Promise<void> {
    const draft = await this.loadDraft(draftId);
    const { id, message } = draft;
    if (this.unconfirmedSends.has(message.id)) throw sendResultUnknown();
    try {
      if (!hasHiddenAlternatives(message.payload)) {
        await this.request('POST', '/drafts/send', { json: { id }, sending: true });
        return;
      }
      const loaded = await this.loadBody(message);
      const files = await this.downloadFiles(message.id, loaded.files);
      const reviewed = composeUpdate(this.snapshot(draft, loaded), loaded.payload, files, {}, this.email, false);
      await this.request('POST', '/drafts/send?uploadType=multipart', {
        upload: this.mimeUpload({ id, message: { threadId: message.threadId } }, reviewed.message),
        sending: true,
      });
    } catch (err) {
      if (err instanceof AppError && err.code === 'SEND_RESULT_UNKNOWN') this.unconfirmedSends.add(message.id);
      throw err;
    }
  }
}

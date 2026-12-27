import { computeDraftSha256 } from '../security/draft-hash.js';
import {
  AppError,
  type AttachmentContent,
  type AttachmentMeta,
  type DraftAttachmentMeta,
  type DraftInput,
  type DraftSnapshot,
  type FolderInfo,
  type ForwardDraftInput,
  type GraphAppCertAccountConfig,
  type GraphDelegatedOAuthAccountConfig,
  type ListMessagesFilter,
  type ListMessagesResult,
  type MailAddress,
  type MessageDetail,
  type MessageSummary,
  type MoveResult,
  type ReplyDraftInput,
  type UpdateMessagePatch,
  type WellKnownFolderAlias,
} from '../types.js';
import type { AccessTokenProvider } from '../auth/graph-auth.js';
import { MailApiClient } from './api-client.js';
import {
  WELL_KNOWN_FOLDER_TO_GRAPH,
  classifyFolderAlias,
  normalizeGraphFolderId,
  type DestinationClass,
  type MailProvider,
} from './mail-provider.js';
import {
  CursorCodec,
  UNTRUSTED_CONTENT_NOTICE,
  filterByRecipient,
  normalizeTimestamp,
  stripHtmlToText,
  withAutoCc,
} from './shared.js';

/** Graph allows an app 4 concurrent requests per mailbox and answers 429 above that. */
const MAX_CONCURRENT_REQUESTS = 4;
interface GraphRecipient {
  emailAddress?: { name?: string; address?: string };
}

interface GraphMessage {
  id: string;
  conversationId?: string;
  internetMessageId?: string;
  subject?: string;
  from?: GraphRecipient;
  toRecipients?: GraphRecipient[];
  ccRecipients?: GraphRecipient[];
  bccRecipients?: GraphRecipient[];
  replyTo?: GraphRecipient[];
  receivedDateTime?: string;
  createdDateTime?: string;
  lastModifiedDateTime?: string;
  isRead?: boolean;
  isDraft?: boolean;
  hasAttachments?: boolean;
  flag?: { flagStatus?: 'notFlagged' | 'flagged' | 'complete' };
  categories?: string[];
  parentFolderId?: string;
  bodyPreview?: string;
  body?: { contentType?: string; content?: string };
  internetMessageHeaders?: Array<{ name?: string; value?: string }>;
  attachments?: GraphAttachment[];
  'attachments@odata.nextLink'?: string;
}

interface GraphAttachment {
  '@odata.type'?: string;
  id: string;
  name?: string;
  contentType?: string | null;
  size?: number;
  isInline?: boolean;
  lastModifiedDateTime?: string;
}

interface GraphPage<T> {
  value?: T[];
  '@odata.nextLink'?: string;
}

interface CursorPayload {
  url: string;
  to?: string;
}

interface GraphFolder {
  id: string;
  displayName?: string;
  totalItemCount?: number;
  unreadItemCount?: number;
  childFolderCount?: number;
  parentFolderId?: string;
}

function escapeODataString(value: string): string {
  return value.replace(/'/g, "''");
}

function mapDraftAttachment(a: GraphAttachment): DraftAttachmentMeta {
  return {
    id: a.id,
    name: a.name ?? 'unnamed',
    contentType: a.contentType ?? 'application/octet-stream',
    size: a.size ?? 0,
    isInline: Boolean(a.isInline),
    lastModifiedAt: a.lastModifiedDateTime,
  };
}

function mapRecipient(r: GraphRecipient | undefined): MailAddress | null {
  const addr = r?.emailAddress?.address?.trim();
  if (!addr) return null;
  const name = r?.emailAddress?.name?.trim();
  return name ? { address: addr, name } : { address: addr };
}

function mapRecipients(list: GraphRecipient[] | undefined): MailAddress[] {
  return (list ?? []).map(mapRecipient).filter((x): x is MailAddress => x !== null);
}

function toGraphRecipients(emails: string[]): GraphRecipient[] {
  return emails
    .map((e) => e.trim())
    .filter(Boolean)
    .map((address) => ({ emailAddress: { address } }));
}

function mapMessageSummary(m: GraphMessage): MessageSummary {
  return {
    id: m.id,
    conversationId: m.conversationId,
    internetMessageId: m.internetMessageId,
    subject: m.subject ?? '(no subject)',
    from: mapRecipient(m.from),
    to: mapRecipients(m.toRecipients),
    receivedAt: m.receivedDateTime ?? m.createdDateTime ?? '',
    isRead: Boolean(m.isRead),
    isDraft: Boolean(m.isDraft),
    hasAttachments: Boolean(m.hasAttachments),
    flagStatus: m.flag?.flagStatus ?? 'notFlagged',
    categories: m.categories ?? [],
    parentFolderId: m.parentFolderId,
    bodyPreview: m.bodyPreview ?? '',
  };
}

export class GraphMailProvider implements MailProvider {
  readonly accountAlias: string;
  readonly email: string;
  readonly providerType: 'graph_app_cert' | 'graph_delegated_oauth';

  private readonly tokenProvider: AccessTokenProvider;
  private readonly graphBaseUrl: string;
  private readonly mailboxPrefix: string;
  private readonly defaultMaxChars: number;
  private readonly client: MailApiClient;
  private readonly wellKnownIdCache = new Map<string, string>();
  private readonly cursors: CursorCodec<CursorPayload>;

  constructor(
    account: GraphAppCertAccountConfig | GraphDelegatedOAuthAccountConfig,
    tokenProvider: AccessTokenProvider,
    options: { graphBaseUrl: string; defaultMaxChars: number; retryBaseDelayMs?: number }
  ) {
    this.accountAlias = account.alias;
    this.email = account.email;
    this.providerType = account.provider;
    this.tokenProvider = tokenProvider;
    this.graphBaseUrl = options.graphBaseUrl.replace(/\/+$/, '');
    this.defaultMaxChars = options.defaultMaxChars;
    this.cursors = new CursorCodec(account.alias);
    this.client = new MailApiClient({
      service: 'Graph',
      account: account.alias,
      maxConcurrent: MAX_CONCURRENT_REQUESTS,
      collections: ['messages', 'mailFolders'],
      retryBaseDelayMs: options.retryBaseDelayMs,
    });
    // App-only uses /users/{email}; personal MSA delegated OAuth uses /me
    this.mailboxPrefix =
      account.provider === 'graph_delegated_oauth'
        ? '/me'
        : `/users/${encodeURIComponent(account.email)}`;
  }

  private async request<T>(
    method: string,
    relativeUrl: string,
    options?: { body?: unknown; headers?: Record<string, string>; expectEmpty?: boolean; sending?: boolean }
  ): Promise<T> {
    const token = await this.tokenProvider.getAccessToken();
    const url = relativeUrl.startsWith('http')
      ? relativeUrl
      : `${this.graphBaseUrl}${relativeUrl}`;

    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json',
      ...(options?.headers ?? {}),
    };

    const init: RequestInit = { headers };
    if (options?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }

    return this.client.withRequestSlot(async () => {
      const text = await this.client.fetch(method, url, relativeUrl, init, async (res) => {
        if (!options?.expectEmpty) return res.text();
        // Read to the end so that the request is finished before its slot is free. The call already
        // succeeded, so losing the connection now does not matter.
        await res.arrayBuffer().catch(() => {});
        return '';
      }, { sending: options?.sending });
      return text ? (JSON.parse(text) as T) : (undefined as T);
    });
  }

  async healthCheck(): Promise<{ ok: boolean; detail: string }> {
    const ready = this.tokenProvider.checkReadiness();
    // A refused sign-in is tried again, since the reason may be gone. An expired certificate stays expired
    if (!ready.ok && (!ready.expired || ready.expiresAt)) return ready;
    try {
      await this.request<{ id: string }>('GET', `${this.mailboxPrefix}/mailFolders/inbox?$select=id`);
      return { ok: true, detail: 'Connected to Microsoft Graph mailbox' };
    } catch (err) {
      return { ok: false, detail: err instanceof Error ? err.message : String(err) };
    }
  }

  /** All attachments of an expanded message: Graph returns only the first page with the message. */
  private async allAttachments(msg: GraphMessage): Promise<GraphAttachment[]> {
    const moreLink = msg['attachments@odata.nextLink'];
    return [...(msg.attachments ?? []), ...(moreLink ? await this.collectPages<GraphAttachment>(moreLink) : [])];
  }

  /** Follows @odata.nextLink until every item of a collection has been read. */
  private async collectPages<T>(firstUrl: string): Promise<T[]> {
    const items: T[] = [];
    let next: string | undefined = firstUrl;
    while (next) {
      if (next.startsWith('http')) this.assertGraphUrl(next);
      const page: GraphPage<T> = await this.request<GraphPage<T>>('GET', next);
      items.push(...(page.value ?? []));
      next = page['@odata.nextLink'];
    }
    return items;
  }

  private encodeCursor(url: string | undefined, to: string | undefined): string | null {
    return url ? this.cursors.encode({ url, to: to?.trim() || undefined }) : null;
  }

  /** The access token must only ever be sent to the configured Graph endpoint. */
  private assertGraphUrl(url: string): void {
    if (!url.startsWith(`${this.graphBaseUrl}/`)) {
      throw new AppError('INVALID_CURSOR', 'Pagination link does not match configured Graph endpoint.', 400);
    }
  }

  private async wellKnownFolderId(graphName: string): Promise<string> {
    const cached = this.wellKnownIdCache.get(graphName);
    if (cached) return cached;
    const folder = await this.request<GraphFolder>(
      'GET',
      `${this.mailboxPrefix}/mailFolders/${encodeURIComponent(graphName)}?$select=id`
    );
    this.wellKnownIdCache.set(graphName, folder.id);
    return folder.id;
  }

  /**
   * Resolves what a move destination really is. Folder IDs are canonicalized by Graph and the
   * parent chain is walked, so neither raw IDs nor subfolders of Junk/Deleted Items slip past
   * policy. Folders outside the visible tree (e.g. Recoverable Items) are refused: moving there
   * would amount to a hard delete.
   */
  async classifyDestination(folder: string): Promise<DestinationClass> {
    const byAlias = classifyFolderAlias(folder);
    if (byAlias) return byAlias;

    const [junkId, trashId, rootId] = await Promise.all([
      this.wellKnownFolderId('junkemail'),
      this.wellKnownFolderId('deleteditems'),
      this.wellKnownFolderId('msgfolderroot'),
    ]);

    let current = normalizeGraphFolderId(folder);
    for (let depth = 0; depth < 50; depth += 1) {
      const info: GraphFolder = await this.request<GraphFolder>(
        'GET',
        `${this.mailboxPrefix}/mailFolders/${encodeURIComponent(current)}?$select=id,parentFolderId`
      );
      for (const id of [info.id, info.parentFolderId]) {
        if (id === junkId) return 'junk';
        if (id === trashId) return 'trash';
        if (id === rootId) return 'other';
      }
      if (!info.parentFolderId || info.parentFolderId === info.id) break;
      current = info.parentFolderId;
    }
    throw new AppError('INVALID_DESTINATION', `Folder '${folder}' is not a regular mailbox folder.`, 400);
  }

  private async resolveWellKnownMap(): Promise<Map<string, WellKnownFolderAlias>> {
    const reverse = new Map<string, WellKnownFolderAlias>();
    const aliases = Object.keys(WELL_KNOWN_FOLDER_TO_GRAPH) as WellKnownFolderAlias[];

    await Promise.all(
      aliases.map(async (alias) => {
        try {
          reverse.set(await this.wellKnownFolderId(WELL_KNOWN_FOLDER_TO_GRAPH[alias]), alias);
        } catch {
          // Some mailboxes may not have an archive folder yet
        }
      })
    );

    return reverse;
  }

  async listFolders(): Promise<FolderInfo[]> {
    const query = '$top=100&$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount,parentFolderId';
    const [wellKnownReverse, folders] = await Promise.all([
      this.resolveWellKnownMap(),
      this.collectPages<GraphFolder>(`${this.mailboxPrefix}/mailFolders?${query}`),
    ]);

    // `folders` grows while iterating, so every level of the hierarchy is visited
    for (const folder of folders) {
      if ((folder.childFolderCount ?? 0) > 0) {
        folders.push(
          ...(await this.collectPages<GraphFolder>(
            `${this.mailboxPrefix}/mailFolders/${encodeURIComponent(folder.id)}/childFolders?${query}`
          ))
        );
      }
    }

    return folders.map((f) => ({
      id: f.id,
      alias: wellKnownReverse.get(f.id),
      displayName: f.displayName ?? '',
      totalItemCount: f.totalItemCount ?? 0,
      unreadItemCount: f.unreadItemCount ?? 0,
      childFolderCount: f.childFolderCount ?? 0,
      parentFolderId: f.parentFolderId,
    }));
  }

  async listMessages(filter: ListMessagesFilter): Promise<ListMessagesResult> {
    if (filter.cursor) {
      // Security: only cursors issued by this server for this mailbox are accepted
      const cursor = this.cursors.decode(filter.cursor);
      this.assertGraphUrl(cursor.url);
      const data = await this.request<GraphPage<GraphMessage>>('GET', cursor.url);
      return {
        messages: filterByRecipient((data.value ?? []).map(mapMessageSummary), cursor.to),
        nextCursor: this.encodeCursor(data['@odata.nextLink'], cursor.to),
      };
    }

    const folderId = normalizeGraphFolderId(filter.folder);
    const limit = Math.min(Math.max(filter.limit ?? 20, 1), 50);
    const select =
      'id,conversationId,internetMessageId,subject,from,toRecipients,receivedDateTime,isRead,isDraft,hasAttachments,flag,categories,parentFolderId,bodyPreview';

    const params = new URLSearchParams({
      $select: select,
      $top: String(limit),
    });

    const headers: Record<string, string> = {};

    if (filter.query && filter.query.trim()) {
      // Graph does not permit combining $search with $filter or $orderby on messages.
      const escapedSearch = filter.query.trim().replace(/"/g, '\\"');
      params.set('$search', `"${escapedSearch}"`);
      headers.ConsistencyLevel = 'eventual';
    } else {
      const clauses: string[] = [];
      if (filter.from?.trim()) {
        clauses.push(`contains(from/emailAddress/address,'${escapeODataString(filter.from.trim())}')`);
      }
      if (filter.subject?.trim()) {
        clauses.push(`contains(subject,'${escapeODataString(filter.subject.trim())}')`);
      }
      if (filter.unreadOnly === true) {
        clauses.push('isRead eq false');
      }
      if (filter.hasAttachments === true) {
        clauses.push('hasAttachments eq true');
      }
      if (filter.before?.trim()) {
        clauses.unshift(`receivedDateTime le ${normalizeTimestamp(filter.before, 'before')}`);
      }
      if (filter.since?.trim()) {
        clauses.unshift(`receivedDateTime ge ${normalizeTimestamp(filter.since, 'since')}`);
      }
      if (clauses.length > 0) {
        // Graph rejects $filter + $orderby unless the $orderby property comes first in $filter
        if (!clauses[0]!.startsWith('receivedDateTime ')) {
          clauses.unshift('receivedDateTime ge 1900-01-01T00:00:00Z');
        }
        params.set('$filter', clauses.join(' and '));
      }
      params.set('$orderby', 'receivedDateTime desc');
    }

    const path = `${this.mailboxPrefix}/mailFolders/${encodeURIComponent(folderId)}/messages?${params.toString()}`;
    const data = await this.request<GraphPage<GraphMessage>>('GET', path, { headers });

    return {
      // `to` is filtered here because Graph lacks a simple OData contains on recipient collections
      messages: filterByRecipient((data.value ?? []).map(mapMessageSummary), filter.to),
      nextCursor: this.encodeCursor(data['@odata.nextLink'], filter.to),
    };
  }

  async getMessage(
    messageId: string,
    options?: { bodyFormat?: 'text' | 'html'; maxChars?: number; includeHeaders?: boolean }
  ): Promise<MessageDetail> {
    const bodyFormat = options?.bodyFormat ?? 'text';
    const maxChars = Math.min(Math.max(options?.maxChars ?? this.defaultMaxChars, 200), 100_000);
    const selectFields = [
      'id',
      'conversationId',
      'internetMessageId',
      'subject',
      'from',
      'toRecipients',
      'ccRecipients',
      'bccRecipients',
      'replyTo',
      'receivedDateTime',
      'createdDateTime',
      'isRead',
      'isDraft',
      'hasAttachments',
      'flag',
      'categories',
      'parentFolderId',
      'bodyPreview',
      'body',
    ];
    if (options?.includeHeaders) {
      selectFields.push('internetMessageHeaders');
    }

    const headers: Record<string, string> = {};
    if (bodyFormat === 'text') {
      headers.Prefer = 'outlook.body-content-type="text"';
    }

    const msg = await this.request<GraphMessage>(
      'GET',
      `${this.mailboxPrefix}/messages/${encodeURIComponent(messageId)}?$select=${selectFields.join(',')}&$expand=attachments($select=id,name,contentType,size,isInline)`,
      { headers }
    );

    const rawBody = msg.body?.content ?? '';
    const effectiveBody =
      bodyFormat === 'text' && msg.body?.contentType?.toLowerCase() === 'html'
        ? stripHtmlToText(rawBody)
        : rawBody;
    const bodyTruncated = effectiveBody.length > maxChars;
    const truncatedBody = bodyTruncated ? effectiveBody.slice(0, maxChars) : effectiveBody;

    const attachments: AttachmentMeta[] = (await this.allAttachments(msg)).map((a) => ({
      id: a.id,
      name: a.name ?? 'unnamed',
      contentType: a.contentType ?? 'application/octet-stream',
      size: a.size ?? 0,
      isInline: Boolean(a.isInline),
    }));

    return {
      ...mapMessageSummary(msg),
      cc: mapRecipients(msg.ccRecipients),
      bcc: mapRecipients(msg.bccRecipients),
      replyTo: mapRecipients(msg.replyTo),
      bodyFormat,
      body: truncatedBody,
      bodyTruncated,
      attachments,
      internetMessageHeaders: options?.includeHeaders
        ? (msg.internetMessageHeaders ?? []).map((h) => ({ name: h.name ?? '', value: h.value ?? '' }))
        : undefined,
      untrustedContentNotice: UNTRUSTED_CONTENT_NOTICE,
    };
  }

  async getAttachment(messageId: string, attachmentId: string, maxBytes: number): Promise<AttachmentContent> {
    const url = `${this.mailboxPrefix}/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(attachmentId)}`;
    const meta = await this.request<GraphAttachment>('GET', `${url}?$select=id,name,contentType,size,isInline`);
    const name = meta.name ?? 'unnamed';
    const tooLarge = (size: string) =>
      new AppError('ATTACHMENT_TOO_LARGE', `Attachment '${name}' is ${size}, exceeding max limit of ${maxBytes} bytes.`, 413);

    if ((meta.size ?? 0) > maxBytes) {
      throw tooLarge(`${meta.size} bytes`);
    }
    if (meta['@odata.type']?.endsWith('referenceAttachment')) {
      throw new AppError(
        'ATTACHMENT_TYPE_UNSUPPORTED',
        `Attachment '${name}' is a link to a cloud file and has no downloadable content.`,
        415
      );
    }

    // $value returns raw bytes for files and MIME content for attached Outlook items (e.g. emails)
    const token = await this.tokenProvider.getAccessToken();
    const init = { headers: { Authorization: `Bearer ${token}` } };
    const content = await this.client.withRequestSlot(() =>
      this.client.fetch('GET', `${this.graphBaseUrl}${url}/$value`, 'attachment', init, async (res) => {
        const chunks: Uint8Array[] = [];
        let received = 0;
        for await (const chunk of res.body ?? []) {
          received += chunk.byteLength;
          if (received > maxBytes) throw tooLarge(`more than ${maxBytes} bytes`);
          chunks.push(chunk);
        }
        return Buffer.concat(chunks);
      })
    );

    const isItem = meta['@odata.type']?.endsWith('itemAttachment');
    return {
      id: meta.id,
      name,
      contentType: meta.contentType ?? (isItem ? 'message/rfc822' : 'application/octet-stream'),
      size: content.byteLength,
      isInline: Boolean(meta.isInline),
      contentBytesBase64: content.toString('base64'),
    };
  }

  async moveMessage(messageId: string, destinationFolder: string): Promise<MoveResult> {
    const graphDest = normalizeGraphFolderId(destinationFolder);
    const before = await this.request<{ parentFolderId?: string }>(
      'GET',
      `${this.mailboxPrefix}/messages/${encodeURIComponent(messageId)}?$select=parentFolderId`
    ).catch((err: unknown) => {
      if (err instanceof AppError && err.code === 'MESSAGE_NOT_FOUND') throw err;
      return { parentFolderId: undefined };
    });

    const moved = await this.request<GraphMessage>(
      'POST',
      `${this.mailboxPrefix}/messages/${encodeURIComponent(messageId)}/move`,
      { body: { destinationId: graphDest } }
    );

    return {
      oldMessageId: messageId,
      newMessageId: moved.id,
      fromFolderId: before.parentFolderId,
      toFolderId: moved.parentFolderId ?? graphDest,
      destination: destinationFolder,
    };
  }

  async updateMessage(messageId: string, patch: UpdateMessagePatch): Promise<void> {
    const body: Record<string, unknown> = {};
    if (patch.isRead !== undefined) body.isRead = patch.isRead;
    if (patch.flagStatus !== undefined) body.flag = { flagStatus: patch.flagStatus };
    if (patch.categories !== undefined) body.categories = patch.categories;

    await this.request('PATCH', `${this.mailboxPrefix}/messages/${encodeURIComponent(messageId)}`, {
      body,
    });
  }

  private toDraftSnapshot(msg: GraphMessage, attachments: DraftAttachmentMeta[]): DraftSnapshot {
    const to = mapRecipients(msg.toRecipients).map((r) => r.address);
    const cc = mapRecipients(msg.ccRecipients).map((r) => r.address);
    const bcc = mapRecipients(msg.bccRecipients).map((r) => r.address);
    const bodyType: 'text' | 'html' =
      msg.body?.contentType?.toLowerCase() === 'html' ? 'html' : 'text';
    const body = msg.body?.content ?? '';
    const subject = msg.subject ?? '';
    const from = mapRecipient(msg.from)?.address ?? this.email;
    const replyTo = mapRecipients(msg.replyTo).map((r) => r.address);

    return {
      draftId: msg.id,
      account: this.accountAlias,
      from,
      ...(replyTo.length > 0 ? { replyTo } : {}),
      to,
      cc,
      bcc,
      subject,
      body,
      bodyType,
      attachments,
      autoCcApplied: false,
      contentSha256: computeDraftSha256({
        account: this.accountAlias,
        to,
        cc,
        bcc,
        subject,
        bodyType,
        body,
        attachments,
        from: from.toLowerCase() === this.email.toLowerCase() ? undefined : from,
        replyTo,
      }),
      createdAt: msg.createdDateTime,
      lastModifiedAt: msg.lastModifiedDateTime,
    };
  }

  async createDraft(input: DraftInput, autoCcSelf: boolean): Promise<DraftSnapshot> {
    const ccResult = withAutoCc(this.email, input.cc, autoCcSelf);
    const bodyType = input.bodyType ?? 'text';

    const created = await this.request<GraphMessage>('POST', `${this.mailboxPrefix}/messages`, {
      body: {
        subject: input.subject,
        body: {
          contentType: bodyType === 'html' ? 'HTML' : 'Text',
          content: input.body,
        },
        toRecipients: toGraphRecipients(input.to),
        ccRecipients: toGraphRecipients(ccResult.list),
        bccRecipients: toGraphRecipients(input.bcc ?? []),
      },
    });

    // Re-read so the hash covers the same representation send_draft will verify later
    const latest = await this.getDraft(created.id);
    return { ...latest, autoCcApplied: ccResult.applied };
  }

  async createReplyDraft(input: ReplyDraftInput, autoCcSelf: boolean): Promise<DraftSnapshot> {
    const action = input.replyAll ? 'createReplyAll' : 'createReply';
    const created = await this.request<GraphMessage>(
      'POST',
      `${this.mailboxPrefix}/messages/${encodeURIComponent(input.messageId)}/${action}`,
      { body: { comment: input.comment } }
    );

    let autoCcApplied = false;
    if (autoCcSelf) {
      const existingCc = mapRecipients(created.ccRecipients).map((r) => r.address);
      const ccResult = withAutoCc(this.email, existingCc, true);
      if (ccResult.applied) {
        await this.request('PATCH', `${this.mailboxPrefix}/messages/${encodeURIComponent(created.id)}`, {
          body: { ccRecipients: toGraphRecipients(ccResult.list) },
        });
        autoCcApplied = true;
      }
    }

    const latest = await this.getDraft(created.id);
    return { ...latest, autoCcApplied };
  }

  async createForwardDraft(input: ForwardDraftInput, autoCcSelf: boolean): Promise<DraftSnapshot> {
    const created = await this.request<GraphMessage>(
      'POST',
      `${this.mailboxPrefix}/messages/${encodeURIComponent(input.messageId)}/createForward`,
      {
        body: {
          comment: input.comment ?? '',
          toRecipients: toGraphRecipients(input.to),
        },
      }
    );

    const existingCc = mapRecipients(created.ccRecipients).map((r) => r.address);
    const mergedCc = [...new Set([...existingCc, ...(input.cc ?? [])])];
    const ccResult = withAutoCc(this.email, mergedCc, autoCcSelf);

    if (ccResult.list.length !== existingCc.length) {
      await this.request('PATCH', `${this.mailboxPrefix}/messages/${encodeURIComponent(created.id)}`, {
        body: { ccRecipients: toGraphRecipients(ccResult.list) },
      });
    }

    const latest = await this.getDraft(created.id);
    return { ...latest, autoCcApplied: ccResult.applied };
  }

  async getDraft(draftId: string): Promise<DraftSnapshot> {
    const msg = await this.request<GraphMessage>(
      'GET',
      `${this.mailboxPrefix}/messages/${encodeURIComponent(draftId)}?$select=id,isDraft,subject,from,replyTo,toRecipients,ccRecipients,bccRecipients,body,createdDateTime,lastModifiedDateTime&$expand=attachments($select=id,name,contentType,size,isInline,lastModifiedDateTime)`
    );
    if (!msg.isDraft) {
      throw new AppError('NOT_A_DRAFT', `Message '${draftId}' is not a draft.`, 400);
    }
    return this.toDraftSnapshot(msg, (await this.allAttachments(msg)).map(mapDraftAttachment));
  }

  async updateDraft(draftId: string, input: Partial<DraftInput>, autoCcSelf: boolean): Promise<DraftSnapshot> {
    const existing = await this.getDraft(draftId);
    const patch: Record<string, unknown> = {};
    if (input.subject !== undefined) patch.subject = input.subject;
    if (input.to !== undefined) patch.toRecipients = toGraphRecipients(input.to);
    if (input.bcc !== undefined) patch.bccRecipients = toGraphRecipients(input.bcc);

    let autoCcApplied = false;
    if (input.cc !== undefined || autoCcSelf) {
      const ccResult = withAutoCc(this.email, input.cc ?? existing.cc, autoCcSelf);
      patch.ccRecipients = toGraphRecipients(ccResult.list);
      autoCcApplied = ccResult.applied;
    }

    if (input.body !== undefined || input.bodyType !== undefined) {
      const nextType = input.bodyType ?? existing.bodyType;
      patch.body = {
        contentType: nextType === 'html' ? 'HTML' : 'Text',
        content: input.body ?? existing.body,
      };
    }

    await this.request('PATCH', `${this.mailboxPrefix}/messages/${encodeURIComponent(draftId)}`, {
      body: patch,
    });

    const latest = await this.getDraft(draftId);
    return { ...latest, autoCcApplied };
  }

  async deleteDraft(draftId: string): Promise<void> {
    // Safety: verify target is actually a draft before removing it
    await this.getDraft(draftId);
    // DELETE would remove one that is already in the trash from the visible mailbox
    await this.request('POST', `${this.mailboxPrefix}/messages/${encodeURIComponent(draftId)}/move`, {
      body: { destinationId: 'deleteditems' },
    });
  }

  async sendDraft(draftId: string): Promise<void> {
    await this.request('POST', `${this.mailboxPrefix}/messages/${encodeURIComponent(draftId)}/send`, {
      expectEmpty: true,
      sending: true,
    });
  }
}

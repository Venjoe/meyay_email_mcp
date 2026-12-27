import type {
  AccountProviderType,
  AttachmentContent,
  DraftInput,
  DraftSnapshot,
  FolderInfo,
  ForwardDraftInput,
  ListMessagesFilter,
  ListMessagesResult,
  MessageDetail,
  MoveResult,
  ReplyDraftInput,
  UpdateMessagePatch,
  WellKnownFolderAlias,
} from '../types.js';

export const WELL_KNOWN_FOLDER_TO_GRAPH: Record<WellKnownFolderAlias, string> = {
  inbox: 'inbox',
  junk: 'junkemail',
  trash: 'deleteditems',
  drafts: 'drafts',
  sent: 'sentitems',
  archive: 'archive',
};

const FOLDER_INPUT_MAP: Record<string, string> = {
  inbox: 'inbox',
  junk: 'junkemail',
  junkemail: 'junkemail',
  spam: 'junkemail',
  'junk email': 'junkemail',
  trash: 'deleteditems',
  deleted: 'deleteditems',
  deleteditems: 'deleteditems',
  'deleted items': 'deleteditems',
  drafts: 'drafts',
  sent: 'sentitems',
  sentitems: 'sentitems',
  'sent items': 'sentitems',
  archive: 'archive',
};

export function normalizeGraphFolderId(folder: string | undefined): string {
  if (!folder || !folder.trim()) return 'inbox';
  const lowered = folder.trim().toLowerCase();
  return FOLDER_INPUT_MAP[lowered] ?? folder.trim();
}

/** What moving a message into a folder means for policy: spam, soft delete, or ordinary filing. */
export type DestinationClass = 'junk' | 'trash' | 'other';

/**
 * Classifies a destination from its name alone. Returns null for anything that is not a
 * recognized alias (e.g. an opaque folder ID), which must be resolved against the mailbox.
 */
export function classifyFolderAlias(folder: string): DestinationClass | null {
  const normalized = normalizeGraphFolderId(folder);
  if (normalized === 'junkemail') return 'junk';
  if (normalized === 'deleteditems') return 'trash';
  return Object.values(WELL_KNOWN_FOLDER_TO_GRAPH).includes(normalized) ? 'other' : null;
}

export interface MailProvider {
  readonly accountAlias: string;
  readonly email: string;
  readonly providerType: AccountProviderType;

  healthCheck(): Promise<{ ok: boolean; detail: string }>;
  /** Signs in to the server that sends, where that is a separate one. */
  verifySending?(): Promise<void>;
  /** Closes open connections after the running operations, when the account is removed or changed. */
  close?(): Promise<void>;
  listFolders(): Promise<FolderInfo[]>;
  listMessages(filter: ListMessagesFilter): Promise<ListMessagesResult>;
  getMessage(
    messageId: string,
    options?: { bodyFormat?: 'text' | 'html'; maxChars?: number; includeHeaders?: boolean }
  ): Promise<MessageDetail>;
  getAttachment(messageId: string, attachmentId: string, maxBytes: number): Promise<AttachmentContent>;
  /** Resolves aliases, folder IDs, and nested folders. Must throw rather than guess when unresolvable. */
  classifyDestination(folder: string): Promise<DestinationClass>;
  moveMessage(messageId: string, destinationFolder: string): Promise<MoveResult>;
  updateMessage(messageId: string, patch: UpdateMessagePatch): Promise<void>;
  createDraft(input: DraftInput, autoCcSelf: boolean): Promise<DraftSnapshot>;
  createReplyDraft(input: ReplyDraftInput, autoCcSelf: boolean): Promise<DraftSnapshot>;
  createForwardDraft(input: ForwardDraftInput, autoCcSelf: boolean): Promise<DraftSnapshot>;
  getDraft(draftId: string): Promise<DraftSnapshot>;
  updateDraft(draftId: string, input: Partial<DraftInput>, autoCcSelf: boolean): Promise<DraftSnapshot>;
  deleteDraft(draftId: string): Promise<void>;
  /**
   * Resolves only when the message was accepted for at least one recipient. Throws
   * SEND_RESULT_UNKNOWN when that is unclear; MailService then keeps the same content from being resent.
   */
  sendDraft(draftId: string): Promise<{ rejectedRecipients: string[] } | void>;
}

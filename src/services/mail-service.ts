import { withFileLock } from '../auth/file-lock.js';
import { assertAccountAccess, assertScope, canAccessAccount, hasScope } from '../auth/rbac.js';
import type { AuditStore } from '../db/audit-store.js';
import type { DraftStore } from '../db/draft-store.js';
import type { PolicyStore } from '../db/policy-store.js';
import type { DestinationClass, MailProvider } from '../providers/mail-provider.js';
import { analyzeMessageSecurity, parseAuthSignals } from '../security/analyzer.js';
import { computeSendFingerprint } from '../security/draft-hash.js';
import {
  AppError,
  type AccountConfig,
  type AuditRecord,
  type ClientPrincipal,
  type DraftInput,
  type DraftSnapshot,
  type ForwardDraftInput,
  type ListMessagesFilter,
  type MoveResult,
  type PolicyListType,
  type PolicyMatchField,
  type PolicyRule,
  type ReplyDraftInput,
  type SecurityAnalysisResult,
  type UpdateMessagePatch,
} from '../types.js';
import type { AccountSource } from './account-registry.js';
import { KeyedLock } from './keyed-lock.js';

export interface MailServiceOptions {
  accounts: AccountSource;
  policyStore: PolicyStore;
  auditStore: AuditStore;
  draftStore: DraftStore;
  /** Start of the names of lock files that all servers with the same database share. */
  lockPath?: string;
  maxBatchSize: number;
  maxAttachmentBytes: number;
  defaultDailySendLimit: number;
}

export interface SendResult {
  ok: true;
  draftId: string;
  verifiedSha256: string;
  cc: string[];
  /** Recipients the mail server refused while accepting the message for the others. */
  rejectedRecipients?: string[];
  auditId: number;
}

/** Which server's authentication results to trust. Any IMAP server may pass on forged ones. */
function authservIdOf(config: AccountConfig): string | null | undefined {
  return config.provider === 'imap_password' ? (config.trustedAuthservId ?? null) : undefined;
}

export class MailService {
  private readonly accounts: AccountSource;
  private readonly policyStore: PolicyStore;
  private readonly auditStore: AuditStore;
  private readonly draftStore: DraftStore;
  private readonly maxBatchSize: number;
  private readonly maxAttachmentBytes: number;
  private readonly defaultDailySendLimit: number;
  private readonly draftLock = new KeyedLock();
  private readonly lockPath?: string;

  constructor(options: MailServiceOptions) {
    this.accounts = options.accounts;
    this.policyStore = options.policyStore;
    this.auditStore = options.auditStore;
    this.draftStore = options.draftStore;
    this.lockPath = options.lockPath;
    this.maxBatchSize = options.maxBatchSize;
    this.maxAttachmentBytes = options.maxAttachmentBytes;
    this.defaultDailySendLimit = options.defaultDailySendLimit;
  }

  /** Whether the account still has this connection: it may have been removed, disabled or changed meanwhile. */
  private isCurrent(account: string, provider: MailProvider): boolean {
    this.accounts.list();
    return this.accounts.provider(account) === provider;
  }

  private assertCurrent(account: string, provider: MailProvider): void {
    if (this.isCurrent(account, provider)) return;
    throw new AppError('ACCOUNT_CHANGED', `The account '${account}' was changed or removed. Nothing was done.`, 409);
  }

  /** A removed account must not leave records behind. */
  private rememberDraft(principal: ClientPrincipal, account: AccountConfig, provider: MailProvider, draft: DraftSnapshot): void {
    if (!this.isCurrent(account.alias, provider)) return;
    this.draftStore.upsert({
      account: account.alias,
      draftId: draft.draftId,
      contentSha256: draft.contentSha256,
      createdBy: principal.clientId,
      autoCcApplied: draft.autoCcApplied,
    });
  }

  /** Serializes draft edits, deletes, and sends per account (see sendDraft), also with other servers. */
  private lockDrafts<T>(account: string, provider: MailProvider, task: () => Promise<T>): Promise<T> {
    const run = async () => {
      this.assertCurrent(account, provider);
      return task();
    };
    return this.draftLock.run(account, () =>
      this.lockPath
        ? withFileLock(`${this.lockPath}.${account.toLowerCase()}`, run, {
            code: 'DRAFTS_BUSY',
            message: `Another server is changing or sending a draft of '${account}'. Nothing was done. Try again.`,
          })
        : run()
    );
  }

  private resolveAccount(principal: ClientPrincipal, accountAlias: string): {
    config: AccountConfig;
    provider: MailProvider;
  } {
    const key = accountAlias.trim().toLowerCase();
    const config = this.accounts.list().find((account) => account.alias.toLowerCase() === key);
    if (!config) {
      throw new AppError('ACCOUNT_NOT_FOUND', `Unknown account alias '${accountAlias}'.`, 404);
    }
    if (!config.enabled) {
      throw new AppError('ACCOUNT_DISABLED', `Account '${config.alias}' is disabled.`, 403);
    }
    assertAccountAccess(principal, config.alias);
    const provider = this.accounts.provider(config.alias);
    if (!provider) {
      throw new AppError('PROVIDER_UNAVAILABLE', `Mail provider for '${config.alias}' is not initialized.`, 503);
    }
    return { config, provider };
  }

  visibleAccounts(principal: ClientPrincipal): AccountConfig[] {
    return this.accounts.list().filter((account) => canAccessAccount(principal, account.alias));
  }

  async listAccounts(principal: ClientPrincipal) {
    const visible = this.visibleAccounts(principal);
    return Promise.all(
      visible.map(async (acc) => {
        const provider = this.accounts.provider(acc.alias);
        const health = acc.enabled && provider ? await provider.healthCheck() : { ok: false, detail: 'Disabled' };
        return {
          alias: acc.alias,
          email: acc.email,
          displayName: acc.displayName,
          provider: acc.provider,
          enabled: acc.enabled,
          autoCcSelf: acc.autoCcSelf,
          dailySendLimit: acc.dailySendLimit || this.defaultDailySendLimit,
          health,
          grantedScopes: [...principal.scopes],
        };
      })
    );
  }

  async listFolders(principal: ClientPrincipal, accountAlias: string) {
    assertScope(principal, 'mail:read');
    const { provider } = this.resolveAccount(principal, accountAlias);
    return provider.listFolders();
  }

  async listMessages(principal: ClientPrincipal, accountAlias: string, filter: ListMessagesFilter) {
    assertScope(principal, 'mail:read');
    const { provider } = this.resolveAccount(principal, accountAlias);
    return provider.listMessages(filter);
  }

  async getMessage(
    principal: ClientPrincipal,
    accountAlias: string,
    messageId: string,
    options?: { bodyFormat?: 'text' | 'html'; maxChars?: number; includeHeaders?: boolean }
  ) {
    assertScope(principal, 'mail:read');
    const { provider } = this.resolveAccount(principal, accountAlias);
    return provider.getMessage(messageId, options);
  }

  async getAttachment(principal: ClientPrincipal, accountAlias: string, messageId: string, attachmentId: string) {
    assertScope(principal, 'mail:read');
    const { provider } = this.resolveAccount(principal, accountAlias);
    return provider.getAttachment(messageId, attachmentId, this.maxAttachmentBytes);
  }

  async analyzeMessage(
    principal: ClientPrincipal,
    accountAlias: string,
    messageId: string
  ): Promise<SecurityAnalysisResult> {
    assertScope(principal, 'mail:analyze');
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    const detail = await provider.getMessage(messageId, {
      bodyFormat: 'html',
      maxChars: 50_000,
      includeHeaders: true,
    });
    const policyMatch = this.policyStore.evaluate({
      account: config.alias,
      fromAddress: detail.from?.address,
      replyToAddresses: detail.replyTo,
      subject: detail.subject,
    });
    return analyzeMessageSecurity(config.alias, detail, policyMatch, authservIdOf(config));
  }

  async batchAnalyzeMessages(
    principal: ClientPrincipal,
    accountAlias: string,
    messageIds: string[]
  ): Promise<SecurityAnalysisResult[]> {
    assertScope(principal, 'mail:analyze');
    if (messageIds.length > this.maxBatchSize) {
      throw new AppError(
        'BATCH_LIMIT_EXCEEDED',
        `Batch size ${messageIds.length} exceeds limit of ${this.maxBatchSize}.`,
        400
      );
    }
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    const results: SecurityAnalysisResult[] = [];
    for (const id of messageIds) {
      this.assertCurrent(config.alias, provider);
      results.push(await this.analyzeMessage(principal, accountAlias, id));
    }
    return results;
  }

  /** Single policy gate for every operation that changes a message's folder, including undo. */
  private async enforceMovePolicy(
    principal: ClientPrincipal,
    config: AccountConfig,
    provider: MailProvider,
    messageId: string,
    destinationFolder: string,
    destinationClass: DestinationClass,
    options: { overrideWhitelist: boolean; action: string }
  ): Promise<void> {
    if (destinationClass === 'other') return;
    if (destinationClass === 'trash') assertScope(principal, 'mail:trash');

    const detail = await provider.getMessage(messageId, {
      bodyFormat: 'text',
      maxChars: 500,
      includeHeaders: true,
    });
    const policyMatch = this.policyStore.evaluate({
      account: config.alias,
      fromAddress: detail.from?.address,
      replyToAddresses: detail.replyTo,
      subject: detail.subject,
    });

    if (policyMatch.outcome !== 'allowlist') return;

    // Crucial spoofing exception: protect only senders whose From domain was positively
    // authenticated. A missing or inconclusive verdict is not proof of identity.
    const auth = parseAuthSignals(detail.internetMessageHeaders ?? [], authservIdOf(config));
    const authFailed = auth.dmarc === 'fail' || auth.spf === 'fail' || auth.dkim === 'fail';
    if (authFailed || !auth.fromDomainVerified) return;

    if (options.overrideWhitelist) {
      assertScope(principal, 'mail:move:override_whitelist');
      return;
    }

    this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: options.action,
      oldMessageId: messageId,
      toFolder: destinationFolder,
      status: 'blocked',
      details: {
        reason: 'allowlist_protected',
        from: detail.from?.address,
        matchedRuleIds: policyMatch.matchedAllowlist.map((r) => r.id),
      },
    });

    throw new AppError(
      'ALLOWLIST_PROTECTED',
      `Refusing to move message from allowlisted verified sender '${detail.from?.address ?? 'unknown'}' to '${destinationFolder}'. Authorized admin clients must pass overrideWhitelist=true.`,
      403
    );
  }

  async moveMessage(
    principal: ClientPrincipal,
    accountAlias: string,
    messageId: string,
    destinationFolder: string,
    options?: { overrideWhitelist?: boolean }
  ): Promise<MoveResult & { auditId: number }> {
    assertScope(principal, 'mail:move');
    const { provider } = this.resolveAccount(principal, accountAlias);
    const destinationClass = await provider.classifyDestination(destinationFolder);
    return this.moveClassified(principal, accountAlias, provider, messageId, destinationFolder, destinationClass, options);
  }

  private async moveClassified(
    principal: ClientPrincipal,
    accountAlias: string,
    provider: MailProvider,
    messageId: string,
    destinationFolder: string,
    destinationClass: DestinationClass,
    options?: { overrideWhitelist?: boolean }
  ): Promise<MoveResult & { auditId: number }> {
    const { config } = this.resolveAccount(principal, accountAlias);
    // The class of the destination belongs to the mailbox that was asked for it
    this.assertCurrent(config.alias, provider);
    await this.enforceMovePolicy(principal, config, provider, messageId, destinationFolder, destinationClass, {
      overrideWhitelist: Boolean(options?.overrideWhitelist),
      action: 'move_message',
    });

    const moved = await provider.moveMessage(messageId, destinationFolder);
    const audit = this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'move_message',
      oldMessageId: moved.oldMessageId,
      newMessageId: moved.newMessageId,
      fromFolder: moved.fromFolderId,
      toFolder: moved.toFolderId,
      status: 'ok',
      details: { destination: destinationFolder },
    });

    return { ...moved, auditId: audit.id };
  }

  async batchMoveMessages(
    principal: ClientPrincipal,
    accountAlias: string,
    messageIds: string[],
    destinationFolder: string,
    options?: { overrideWhitelist?: boolean }
  ) {
    assertScope(principal, 'mail:move');
    if (messageIds.length > this.maxBatchSize) {
      throw new AppError(
        'BATCH_LIMIT_EXCEEDED',
        `Batch size ${messageIds.length} exceeds limit of ${this.maxBatchSize}.`,
        400
      );
    }

    // Resolve the shared destination once instead of once per message
    const { provider } = this.resolveAccount(principal, accountAlias);
    const destinationClass = await provider.classifyDestination(destinationFolder);

    const succeeded: Array<MoveResult & { auditId: number }> = [];
    const failed: Array<{ messageId: string; code: string; message: string }> = [];

    for (const id of messageIds) {
      try {
        succeeded.push(
          await this.moveClassified(principal, accountAlias, provider, id, destinationFolder, destinationClass, options)
        );
      } catch (err) {
        if (err instanceof AppError) {
          failed.push({ messageId: id, code: err.code, message: err.message });
        } else {
          failed.push({
            messageId: id,
            code: 'INTERNAL_ERROR',
            message: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }

    return { succeeded, failed };
  }

  /**
   * Soft delete ONLY: moves message to Deleted Items (trash).
   * Permanent deletion is intentionally NOT exposed by this MCP server.
   */
  async trashMessage(
    principal: ClientPrincipal,
    accountAlias: string,
    messageId: string,
    options?: { overrideWhitelist?: boolean }
  ): Promise<MoveResult & { auditId: number }> {
    assertScope(principal, 'mail:trash');
    const { config, provider } = this.resolveAccount(principal, accountAlias);

    await this.enforceMovePolicy(principal, config, provider, messageId, 'trash', 'trash', {
      overrideWhitelist: Boolean(options?.overrideWhitelist),
      action: 'delete_message_to_trash',
    });

    const moved = await provider.moveMessage(messageId, 'trash');
    const audit = this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'delete_message_to_trash',
      oldMessageId: moved.oldMessageId,
      newMessageId: moved.newMessageId,
      fromFolder: moved.fromFolderId,
      toFolder: moved.toFolderId,
      status: 'ok',
      details: { softDeleteOnly: true },
    });

    return { ...moved, auditId: audit.id };
  }

  async updateMessage(
    principal: ClientPrincipal,
    accountAlias: string,
    messageId: string,
    patch: UpdateMessagePatch
  ): Promise<{ ok: true; auditId: number }> {
    assertScope(principal, 'mail:update');
    const { config, provider } = this.resolveAccount(principal, accountAlias);

    await provider.updateMessage(messageId, patch);
    const audit = this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'update_message',
      oldMessageId: messageId,
      status: 'ok',
      details: { ...patch },
    });
    return { ok: true, auditId: audit.id };
  }

  async createDraft(principal: ClientPrincipal, accountAlias: string, input: DraftInput): Promise<DraftSnapshot> {
    assertScope(principal, 'draft:write');
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    const draft = await provider.createDraft(input, config.autoCcSelf);
    this.rememberDraft(principal, config, provider, draft);
    this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'create_draft',
      newMessageId: draft.draftId,
      status: 'ok',
      details: {
        toCount: draft.to.length,
        ccCount: draft.cc.length,
        autoCcApplied: draft.autoCcApplied,
        contentSha256: draft.contentSha256,
      },
    });
    return draft;
  }

  async createReplyDraft(
    principal: ClientPrincipal,
    accountAlias: string,
    input: ReplyDraftInput
  ): Promise<DraftSnapshot> {
    assertScope(principal, 'draft:write');
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    const draft = await provider.createReplyDraft(input, config.autoCcSelf);
    this.rememberDraft(principal, config, provider, draft);
    this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'create_reply_draft',
      oldMessageId: input.messageId,
      newMessageId: draft.draftId,
      status: 'ok',
      details: {
        replyAll: Boolean(input.replyAll),
        autoCcApplied: draft.autoCcApplied,
        contentSha256: draft.contentSha256,
      },
    });
    return draft;
  }

  async createForwardDraft(
    principal: ClientPrincipal,
    accountAlias: string,
    input: ForwardDraftInput
  ): Promise<DraftSnapshot> {
    assertScope(principal, 'draft:write');
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    const draft = await provider.createForwardDraft(input, config.autoCcSelf);
    this.rememberDraft(principal, config, provider, draft);
    this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'create_forward_draft',
      oldMessageId: input.messageId,
      newMessageId: draft.draftId,
      status: 'ok',
      details: {
        toCount: draft.to.length,
        autoCcApplied: draft.autoCcApplied,
        contentSha256: draft.contentSha256,
      },
    });
    return draft;
  }

  async getDraft(principal: ClientPrincipal, accountAlias: string, draftId: string): Promise<DraftSnapshot> {
    assertScope(principal, 'mail:read');
    const { provider } = this.resolveAccount(principal, accountAlias);
    return provider.getDraft(draftId);
  }

  async updateDraft(
    principal: ClientPrincipal,
    accountAlias: string,
    draftId: string,
    input: Partial<DraftInput>
  ): Promise<DraftSnapshot> {
    assertScope(principal, 'draft:write');
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    const draft = await this.lockDrafts(config.alias, provider, async () => {
      const updated = await provider.updateDraft(draftId, input, config.autoCcSelf);
      if (updated.draftId !== draftId) this.draftStore.markReplaced(config.alias, draftId);
      return updated;
    });
    this.rememberDraft(principal, config, provider, draft);
    this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'update_draft',
      oldMessageId: draftId,
      newMessageId: draft.draftId,
      status: 'ok',
      details: { contentSha256: draft.contentSha256 },
    });
    return draft;
  }

  async deleteDraft(principal: ClientPrincipal, accountAlias: string, draftId: string): Promise<{ ok: true }> {
    assertScope(principal, 'draft:write');
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    await this.lockDrafts(config.alias, provider, () => provider.deleteDraft(draftId));
    this.draftStore.remove(config.alias, draftId);
    this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'delete_draft',
      oldMessageId: draftId,
      status: 'ok',
    });
    return { ok: true };
  }

  /**
   * Two-phase send: ONLY sends an existing draft and requires exact SHA-256 verification.
   * Also enforces per-account daily send limits and auto-CC self policy.
   *
   * The limit check, hash check, send, and accounting run under a per-account lock shared with
   * update_draft/delete_draft, so concurrent requests can neither exceed the limit nor swap the
   * draft between verification and send. Graph offers no conditional send, so an edit made
   * outside this server (e.g. in Outlook) within that last round trip cannot be detected.
   */
  async sendDraft(
    principal: ClientPrincipal,
    accountAlias: string,
    draftId: string,
    expectedSha256: string
  ): Promise<SendResult> {
    assertScope(principal, 'draft:send');
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    return this.lockDrafts(config.alias, provider, () =>
      this.verifyAndSendDraft(principal, config, provider, draftId, expectedSha256)
    );
  }

  private async verifyAndSendDraft(
    principal: ClientPrincipal,
    config: AccountConfig,
    provider: MailProvider,
    draftId: string,
    expectedSha256: string
  ): Promise<SendResult> {
    const latest = await provider.getDraft(draftId);
    if (latest.contentSha256.toLowerCase() !== expectedSha256.trim().toLowerCase()) {
      this.auditStore.record({
        clientId: principal.clientId,
        account: config.alias,
        action: 'send_draft',
        oldMessageId: draftId,
        status: 'blocked',
        details: {
          reason: 'draft_hash_mismatch',
          expectedSha256,
          actualSha256: latest.contentSha256,
        },
      });
      throw new AppError(
        'DRAFT_HASH_MISMATCH',
        'Draft content does not match expectedSha256. Re-read the draft, confirm changes with the user, and retry with the latest contentSha256.',
        409
      );
    }

    // Mail that could not be moved out of the drafts folder after sending
    if (this.draftStore.get(config.alias, draftId)?.sentAt) {
      throw new AppError('ALREADY_SENT', 'This draft was already sent. It was not sent again.', 409);
    }

    if (this.draftStore.isReplaced(config.alias, draftId)) {
      throw new AppError('DRAFT_REPLACED', 'update_draft saved a newer version of this draft. Send that one.', 409);
    }

    // Going by content and not by draft ID, the block survives a move and ends with any real edit,
    // wherever it was made
    const fingerprint = computeSendFingerprint(latest);
    if (this.draftStore.isUnconfirmedSend(fingerprint)) {
      this.auditStore.record({
        clientId: principal.clientId,
        account: config.alias,
        action: 'send_draft',
        oldMessageId: draftId,
        status: 'blocked',
        details: { reason: 'earlier_send_unconfirmed', verifiedSha256: latest.contentSha256 },
      });
      throw new AppError(
        'SEND_BLOCKED',
        'An earlier attempt to send this content was not confirmed, so it may already be out. It was not sent again. Check the sent folder and ask the user; to send it anyway, change its text, recipients or attachment names and get the new version approved.',
        409
      );
    }

    const limit = config.dailySendLimit || this.defaultDailySendLimit;
    const dayStart = new Date();
    dayStart.setUTCHours(0, 0, 0, 0);
    const sentToday = this.auditStore.countSentSince(config.alias, dayStart.toISOString());
    if (sentToday >= limit) {
      this.auditStore.record({
        clientId: principal.clientId,
        account: config.alias,
        action: 'send_draft',
        oldMessageId: draftId,
        status: 'blocked',
        details: { reason: 'daily_send_limit_reached', sentToday, limit },
      });
      throw new AppError(
        'DAILY_SEND_LIMIT_REACHED',
        `Account '${config.alias}' reached daily send limit (${sentToday}/${limit}).`,
        429
      );
    }

    if (config.autoCcSelf) {
      const selfLower = config.email.toLowerCase();
      if (!latest.cc.some((addr) => addr.toLowerCase() === selfLower)) {
        throw new AppError(
          'AUTO_CC_SELF_MISSING',
          `Account '${config.alias}' requires self-CC (${config.email}) before sending. Update the draft to include it.`,
          400
        );
      }
    }

    let rejectedRecipients: string[] = [];
    // Recorded beforehand, because this process can be ended before it knows the result
    this.draftStore.addUnconfirmedSend(fingerprint);
    const audit = this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'send_draft',
      oldMessageId: draftId,
      status: 'error',
      details: { reason: 'send_result_unknown', verifiedSha256: latest.contentSha256 },
    });
    try {
      rejectedRecipients = (await provider.sendDraft(draftId))?.rejectedRecipients ?? [];
    } catch (err) {
      // The message may be out, so what was recorded stays
      if (err instanceof AppError && err.code === 'SEND_RESULT_UNKNOWN') {
        // An edit made elsewhere just before the sending may have gone out instead. If the draft
        // cannot be read now, only the approved content is blocked.
        const current = await provider.getDraft(draftId).catch(() => null);
        if (current) this.draftStore.addUnconfirmedSend(computeSendFingerprint(current));
      } else {
        this.draftStore.removeUnconfirmedSend(fingerprint);
        this.auditStore.discard(audit.id);
      }
      throw err;
    }
    this.draftStore.markSent({
      account: config.alias,
      draftId,
      contentSha256: latest.contentSha256,
      sentBy: principal.clientId,
    });
    this.draftStore.removeUnconfirmedSend(fingerprint);

    this.auditStore.finish(audit.id, 'ok', {
      verifiedSha256: latest.contentSha256,
      toCount: latest.to.length,
      ccCount: latest.cc.length,
      attachmentCount: latest.attachments.length,
      ...(rejectedRecipients.length > 0 ? { rejectedCount: rejectedRecipients.length } : {}),
    });

    return {
      ok: true,
      draftId,
      verifiedSha256: latest.contentSha256,
      cc: latest.cc,
      ...(rejectedRecipients.length > 0 ? { rejectedRecipients } : {}),
      auditId: audit.id,
    };
  }

  listPolicyRules(principal: ClientPrincipal, filter?: { account?: string; listType?: PolicyListType }): PolicyRule[] {
    assertScope(principal, 'policy:read');
    if (filter?.account) {
      assertAccountAccess(principal, filter.account);
    }
    return this.policyStore
      .listRules(filter)
      .filter((rule) => rule.accountScope === 'global' || canAccessAccount(principal, rule.accountScope));
  }

  /** Global rules affect every mailbox, so managing them requires access to every mailbox. */
  private assertPolicyScopeAccess(principal: ClientPrincipal, accountScope: string): void {
    if (accountScope !== 'global') {
      assertAccountAccess(principal, accountScope);
    } else if (!principal.accounts.includes('*')) {
      throw new AppError(
        'FORBIDDEN_ACCOUNT',
        `Client '${principal.clientId}' needs access to all accounts ('*') to manage global rules. Use an account-scoped rule instead.`,
        403
      );
    }
  }

  addPolicyRule(
    principal: ClientPrincipal,
    input: {
      listType: PolicyListType;
      accountScope: string;
      matchField: PolicyMatchField;
      pattern: string;
      reason?: string;
    }
  ): PolicyRule {
    assertScope(principal, 'policy:write');
    const accountScope = input.accountScope.trim().toLowerCase() || 'global';
    this.assertPolicyScopeAccess(principal, accountScope);
    const rule = this.policyStore.addRule({
      ...input,
      accountScope,
      createdBy: principal.clientId,
    });
    this.auditStore.record({
      clientId: principal.clientId,
      account: rule.accountScope,
      action: `add_${input.listType}_rule`,
      status: 'ok',
      details: { ruleId: rule.id, matchField: rule.matchField, pattern: rule.pattern, reason: rule.reason },
    });
    return rule;
  }

  removePolicyRule(principal: ClientPrincipal, ruleId: number): { ok: boolean; deletedRuleId: number } {
    assertScope(principal, 'policy:write');
    const existing = this.policyStore.getRuleById(ruleId);
    if (!existing) {
      throw new AppError('RULE_NOT_FOUND', `Policy rule ${ruleId} not found.`, 404);
    }
    this.assertPolicyScopeAccess(principal, existing.accountScope);
    const deleted = this.policyStore.removeRule(ruleId);
    this.auditStore.record({
      clientId: principal.clientId,
      account: existing.accountScope,
      action: `remove_${existing.listType}_rule`,
      status: deleted ? 'ok' : 'error',
      details: { ruleId, matchField: existing.matchField, pattern: existing.pattern },
    });
    return { ok: deleted, deletedRuleId: ruleId };
  }

  listAuditLogs(
    principal: ClientPrincipal,
    filter?: { account?: string; action?: string; clientId?: string; limit?: number }
  ): AuditRecord[] {
    assertScope(principal, 'audit:read');
    if (filter?.account) {
      assertAccountAccess(principal, filter.account);
    }
    return this.auditStore.list({
      ...filter,
      accounts: principal.accounts.includes('*') ? undefined : [...principal.accounts, 'global'],
    });
  }

  async undoMove(
    principal: ClientPrincipal,
    auditId: number,
    options?: { overrideWhitelist?: boolean }
  ): Promise<MoveResult & { undoAuditId: number }> {
    assertScope(principal, 'audit:undo');
    const record = this.auditStore.getById(auditId);
    if (!record) {
      throw new AppError('AUDIT_NOT_FOUND', `Audit record ${auditId} not found.`, 404);
    }
    if (record.action !== 'move_message' && record.action !== 'delete_message_to_trash') {
      throw new AppError('AUDIT_NOT_UNDOABLE', `Audit record ${auditId} (${record.action}) cannot be undone.`, 400);
    }
    if (record.status !== 'ok' || !record.newMessageId || !record.fromFolder) {
      throw new AppError(
        'AUDIT_MISSING_MOVE_METADATA',
        `Audit record ${auditId} does not contain reversible move metadata.`,
        400
      );
    }

    const { config, provider } = this.resolveAccount(principal, record.account);
    const destinationClass = await provider.classifyDestination(record.fromFolder);
    await this.enforceMovePolicy(
      principal,
      config,
      provider,
      record.newMessageId,
      record.fromFolder,
      destinationClass,
      { overrideWhitelist: Boolean(options?.overrideWhitelist), action: 'undo_move' }
    );
    const moved = await provider.moveMessage(record.newMessageId, record.fromFolder);
    const undoAudit = this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'undo_move',
      oldMessageId: moved.oldMessageId,
      newMessageId: moved.newMessageId,
      fromFolder: moved.fromFolderId,
      toFolder: moved.toFolderId,
      status: 'ok',
      details: { revertedAuditId: auditId },
    });

    return { ...moved, undoAuditId: undoAudit.id };
  }

  canSendDraft(principal: ClientPrincipal): boolean {
    return hasScope(principal, 'draft:send');
  }
}

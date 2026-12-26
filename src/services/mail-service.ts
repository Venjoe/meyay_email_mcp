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
import { KeyedLock } from './keyed-lock.js';

export interface MailServiceOptions {
  accounts: AccountConfig[];
  providers: Map<string, MailProvider>;
  policyStore: PolicyStore;
  auditStore: AuditStore;
  draftStore: DraftStore;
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
  private readonly accountsByAlias = new Map<string, AccountConfig>();
  private readonly providers: Map<string, MailProvider>;
  private readonly policyStore: PolicyStore;
  private readonly auditStore: AuditStore;
  private readonly draftStore: DraftStore;
  private readonly maxBatchSize: number;
  private readonly maxAttachmentBytes: number;
  private readonly defaultDailySendLimit: number;
  /** Serializes moves and draft edits, deletes, and sends per account (see sendDraft). */
  private readonly draftLock = new KeyedLock();
  /**
   * Fingerprints of mail that may already be out. Going by content and not by draft ID, the block
   * survives a move and ends with any real edit, wherever it was made.
   */
  private readonly unconfirmedSends = new Set<string>();
  /** Drafts whose content was not read again after an unconfirmed send: draft ID to account alias. */
  private readonly unreadUnconfirmedDrafts = new Map<string, string>();

  constructor(options: MailServiceOptions) {
    for (const acc of options.accounts) {
      this.accountsByAlias.set(acc.alias.toLowerCase(), acc);
    }
    this.providers = options.providers;
    this.policyStore = options.policyStore;
    this.auditStore = options.auditStore;
    this.draftStore = options.draftStore;
    this.maxBatchSize = options.maxBatchSize;
    this.maxAttachmentBytes = options.maxAttachmentBytes;
    this.defaultDailySendLimit = options.defaultDailySendLimit;
  }

  private resolveAccount(principal: ClientPrincipal, accountAlias: string): {
    config: AccountConfig;
    provider: MailProvider;
  } {
    const key = accountAlias.trim().toLowerCase();
    const config = this.accountsByAlias.get(key);
    if (!config) {
      throw new AppError('ACCOUNT_NOT_FOUND', `Unknown account alias '${accountAlias}'.`, 404);
    }
    if (!config.enabled) {
      throw new AppError('ACCOUNT_DISABLED', `Account '${config.alias}' is disabled.`, 403);
    }
    assertAccountAccess(principal, config.alias);
    const provider = this.providers.get(config.alias.toLowerCase());
    if (!provider) {
      throw new AppError('PROVIDER_UNAVAILABLE', `Mail provider for '${config.alias}' is not initialized.`, 503);
    }
    return { config, provider };
  }

  async listAccounts(principal: ClientPrincipal) {
    const visible = [...this.accountsByAlias.values()].filter((a) => canAccessAccount(principal, a.alias));
    return Promise.all(
      visible.map(async (acc) => {
        const provider = this.providers.get(acc.alias.toLowerCase());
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
    const results: SecurityAnalysisResult[] = [];
    for (const id of messageIds) {
      results.push(await this.analyzeMessage(principal, accountAlias, id));
    }
    return results;
  }

  private async move(config: AccountConfig, provider: MailProvider, messageId: string, folder: string): Promise<MoveResult> {
    return this.draftLock.run(config.alias, async () => {
      await this.blockUnreadDrafts(config, provider);
      return provider.moveMessage(messageId, folder);
    });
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
    return this.moveClassified(principal, accountAlias, messageId, destinationFolder, destinationClass, options);
  }

  private async moveClassified(
    principal: ClientPrincipal,
    accountAlias: string,
    messageId: string,
    destinationFolder: string,
    destinationClass: DestinationClass,
    options?: { overrideWhitelist?: boolean }
  ): Promise<MoveResult & { auditId: number }> {
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    await this.enforceMovePolicy(principal, config, provider, messageId, destinationFolder, destinationClass, {
      overrideWhitelist: Boolean(options?.overrideWhitelist),
      action: 'move_message',
    });

    const moved = await this.move(config, provider, messageId, destinationFolder);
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
          await this.moveClassified(principal, accountAlias, id, destinationFolder, destinationClass, options)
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

    const moved = await this.move(config, provider, messageId, 'trash');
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
    this.draftStore.upsert({
      account: config.alias,
      draftId: draft.draftId,
      contentSha256: draft.contentSha256,
      createdBy: principal.clientId,
      autoCcApplied: draft.autoCcApplied,
    });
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
    this.draftStore.upsert({
      account: config.alias,
      draftId: draft.draftId,
      contentSha256: draft.contentSha256,
      createdBy: principal.clientId,
      autoCcApplied: draft.autoCcApplied,
    });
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
    this.draftStore.upsert({
      account: config.alias,
      draftId: draft.draftId,
      contentSha256: draft.contentSha256,
      createdBy: principal.clientId,
      autoCcApplied: draft.autoCcApplied,
    });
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
    const { config, provider } = this.resolveAccount(principal, accountAlias);
    if ([...this.unreadUnconfirmedDrafts.values()].includes(config.alias)) {
      await this.draftLock.run(config.alias, () => this.blockUnreadDrafts(config, provider));
    }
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
    const draft = await this.draftLock.run(config.alias, async () => {
      await this.blockUnreadDrafts(config, provider);
      return provider.updateDraft(draftId, input, config.autoCcSelf);
    });
    this.draftStore.upsert({
      account: config.alias,
      draftId: draft.draftId,
      contentSha256: draft.contentSha256,
      createdBy: principal.clientId,
      autoCcApplied: draft.autoCcApplied,
    });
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
    await this.draftLock.run(config.alias, async () => {
      await this.blockUnreadDrafts(config, provider);
      await provider.deleteDraft(draftId);
    });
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
    return this.draftLock.run(config.alias, () =>
      this.verifyAndSendDraft(principal, config, provider, draftId, expectedSha256)
    );
  }

  /**
   * What was sent may not be what was read before, so the first content seen since then counts.
   * Runs before drafts are read, changed or moved: afterwards it is too late to tell what may be
   * out. All drafts of the account are looked at, since one draft can have several IDs.
   */
  private async blockUnreadDrafts(config: AccountConfig, provider: MailProvider): Promise<void> {
    for (const [draftId, alias] of this.unreadUnconfirmedDrafts) {
      if (alias !== config.alias) continue;
      try {
        this.unconfirmedSends.add(computeSendFingerprint(await provider.getDraft(draftId)));
      } catch (err) {
        const status = err instanceof AppError ? err.statusCode : 0;
        // The server refuses to handle this draft, so it cannot be sent as it is
        if (status === 422) continue;
        // Anything but a draft that is gone may be over soon
        if (![400, 404, 410].includes(status)) throw err;
      }
      this.unreadUnconfirmedDrafts.delete(draftId);
    }
  }

  private async verifyAndSendDraft(
    principal: ClientPrincipal,
    config: AccountConfig,
    provider: MailProvider,
    draftId: string,
    expectedSha256: string
  ): Promise<SendResult> {
    await this.blockUnreadDrafts(config, provider);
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

    const fingerprint = computeSendFingerprint(latest);
    if (this.unconfirmedSends.has(fingerprint)) {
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
    try {
      rejectedRecipients = (await provider.sendDraft(draftId))?.rejectedRecipients ?? [];
    } catch (err) {
      // The message may be out, which must stay traceable
      if (err instanceof AppError && err.code === 'SEND_RESULT_UNKNOWN') {
        this.unconfirmedSends.add(fingerprint);
        this.auditStore.record({
          clientId: principal.clientId,
          account: config.alias,
          action: 'send_draft',
          oldMessageId: draftId,
          status: 'error',
          details: { reason: 'send_result_unknown', verifiedSha256: latest.contentSha256 },
        });
        // An edit made elsewhere just before the sending may have gone out instead
        this.unreadUnconfirmedDrafts.set(latest.draftId, config.alias);
        await this.blockUnreadDrafts(config, provider).catch(() => undefined);
      }
      throw err;
    }
    this.draftStore.markSent(config.alias, draftId, principal.clientId);

    const audit = this.auditStore.record({
      clientId: principal.clientId,
      account: config.alias,
      action: 'send_draft',
      oldMessageId: draftId,
      status: 'ok',
      details: {
        verifiedSha256: latest.contentSha256,
        toCount: latest.to.length,
        ccCount: latest.cc.length,
        attachmentCount: latest.attachments.length,
        ...(rejectedRecipients.length > 0 ? { rejectedCount: rejectedRecipients.length } : {}),
      },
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
    const moved = await this.move(config, provider, record.newMessageId, record.fromFolder);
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

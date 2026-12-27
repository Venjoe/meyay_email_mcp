import type { AccountStore } from '../db/account-store.js';
import { testConnection, type Connection } from '../providers/create.js';
import type { MailProvider } from '../providers/mail-provider.js';
import { AppError, type AccountConfig } from '../types.js';

/** Where MailService finds the accounts, which can change at any time. */
export interface AccountSource {
  list(): AccountConfig[];
  provider(alias: string): MailProvider | undefined;
}

/**
 * The accounts of the database with their connections. It compares both with every use, so changes by the CLI
 * or another server count at once. Operations that are already running finish on the old connection.
 */
export class AccountRegistry implements AccountSource {
  private readonly store: AccountStore;
  private readonly connect: (account: AccountConfig) => Connection;
  private readonly connections = new Map<string, Connection & { version: string }>();

  constructor(store: AccountStore, connect: (account: AccountConfig) => Connection) {
    this.store = store;
    this.connect = connect;
  }

  list(): AccountConfig[] {
    const stored = this.store.listStored();
    const versions = new Map(stored.filter((s) => s.config.enabled).map((s) => [s.config.alias.toLowerCase(), s.version]));
    for (const [alias, connection] of this.connections) {
      if (versions.get(alias) === connection.version) continue;
      this.connections.delete(alias);
      void connection.provider.close?.();
    }
    for (const { config, version } of stored) {
      const alias = config.alias.toLowerCase();
      if (config.enabled && !this.connections.has(alias)) this.connections.set(alias, { ...this.connect(config), version });
    }
    return stored.map((s) => s.config);
  }

  provider(alias: string): MailProvider | undefined {
    return this.connections.get(alias.toLowerCase())?.provider;
  }

  /** All accounts, also disabled ones, for people who manage them. */
  describe() {
    return this.store.listStored().map(({ config, version }) => ({
      account: config,
      version,
      signIn: this.connect(config).checkReadiness(),
    }));
  }

  /** Signs in anew, so the result does not depend on an open connection or an earlier failure. */
  async test(alias: string, seenVersion?: string): Promise<{ ok: boolean; detail: string }> {
    const { config, version } = this.store.getStored(alias);
    if (seenVersion !== undefined && version !== seenVersion) {
      throw new AppError('ACCOUNT_CHANGED', `'${config.alias}' was changed or replaced meanwhile. Nothing was done.`, 409);
    }
    return testConnection(this.connect(config));
  }

  /** The enabled accounts, and whether their sign-in is stored. */
  readiness() {
    const accounts = this.list()
      .filter((account) => account.enabled)
      .map((account) => ({
        alias: account.alias,
        provider: account.provider,
        ...this.connections.get(account.alias.toLowerCase())!.checkReadiness(),
      }));
    return { ok: accounts.every((account) => account.ok), accounts };
  }
}

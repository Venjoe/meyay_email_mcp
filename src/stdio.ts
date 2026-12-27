import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { JSONRPCMessage, RequestId } from '@modelcontextprotocol/sdk/types.js';
import { defaultHome } from './home.js';
import { createEmailMcpServer } from './mcp/server.js';
import type { MailService } from './services/mail-service.js';
import { setUp } from './setup.js';

/** Clients built with the MCP SDK drop the connection at messages over 10 MiB, and base64 adds a third. */
const MAX_ATTACHMENT_BYTES = 7 * 1024 * 1024;

/** Runs `check` before every request, answers those it refuses, and knows when all work is done. */
class CheckedStdio implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: (message: JSONRPCMessage) => void;
  /** Called whenever nothing is running any more. */
  onidle?: () => void;
  private readonly inner = new StdioServerTransport();
  private readonly pending = new Set<RequestId>();
  private running = 0;
  private readonly check: () => void;

  constructor(check: () => void) {
    this.check = check;
  }

  get idle(): boolean {
    return this.pending.size === 0 && this.running === 0;
  }

  /** Counts operations of their own, because they go on after the client has cancelled the request. */
  track(mailService: MailService): MailService {
    return new Proxy(mailService, {
      get: (target, name) => {
        const value: unknown = Reflect.get(target, name, target);
        if (typeof value !== 'function') return value;
        return (...args: unknown[]) => {
          const result: unknown = value.apply(target, args);
          if (!(result instanceof Promise)) return result;
          this.running += 1;
          const done = () => {
            this.running -= 1;
            if (this.idle) this.onidle?.();
          };
          result.then(done, done);
          return result;
        };
      },
    });
  }

  async start(): Promise<void> {
    this.inner.onclose = () => this.onclose?.();
    this.inner.onerror = (error) => this.onerror?.(error);
    this.inner.onmessage = (message) => this.receive(message);
    await this.inner.start();
  }

  private receive(message: JSONRPCMessage): void {
    if ('method' in message && 'id' in message) {
      this.pending.add(message.id);
      try {
        this.check();
      } catch (err) {
        const error = { code: -32001, message: err instanceof Error ? err.message : String(err) };
        void this.send({ jsonrpc: '2.0', id: message.id, error });
        return;
      }
    }
    this.onmessage?.(message);
    // Cancelled requests get no answer
    if ('method' in message && message.method === 'notifications/cancelled') this.settle(message.params?.requestId as RequestId);
  }

  private settle(id: RequestId): void {
    if (this.pending.delete(id) && this.idle) this.onidle?.();
  }

  async send(message: JSONRPCMessage): Promise<void> {
    await this.inner.send(message);
    if (!('method' in message) && message.id !== undefined) this.settle(message.id);
  }

  async close(): Promise<void> {
    await this.inner.close();
  }
}

async function main() {
  // Only protocol messages may appear on stdout
  console.log = console.info = console.debug = console.error;
  const clientId = process.argv[2];
  if (!clientId) {
    throw new Error('Usage: stdio <clientId>, with the name of an API key that sets the permissions. Create one with `key add`.');
  }
  // The client chooses the working directory, for example a project with files of its own or of someone else
  if (!process.env.EMAIL_MCP_HOME?.trim()) process.env.EMAIL_MCP_HOME = defaultHome();
  const { db, mailService, authenticator } = setUp({ maxAttachmentBytes: MAX_ATTACHMENT_BYTES });

  // Tools are registered once. Their calls read the rights from this object, which every request renews.
  const principal = authenticator.authenticateLocalClient(clientId, false);
  const transport = new CheckedStdio(() => Object.assign(principal, authenticator.authenticateLocalClient(clientId)));

  let stopping = false;
  let exiting = false;
  const exit = () => {
    if (exiting) return;
    exiting = true;
    db.close();
    // Pipes can be asynchronous: the last answer has to get out first
    process.stdout.write('', () => process.exit(0));
  };
  const stop = () => {
    if (stopping) return;
    stopping = true;
    if (transport.idle) return exit();
    transport.onidle = exit;
    // A draft can wait a minute for its lock before it is sent
    setTimeout(() => process.exit(1), 90_000).unref();
  };
  process.stdin.on('end', stop);
  process.stdin.on('close', stop);
  // The client is gone
  process.stdout.on('error', () => process.exit(1));
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK'] as const) {
    if (signal !== 'SIGBREAK' || process.platform === 'win32') process.on(signal, stop);
  }

  await createEmailMcpServer(transport.track(mailService), principal).connect(transport);
}

main().catch((err) => {
  console.error(JSON.stringify({ event: 'server_start_failed', detail: err instanceof Error ? err.message : String(err) }));
  process.exit(1);
});

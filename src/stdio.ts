import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { JSONRPCMessage, RequestId } from '@modelcontextprotocol/sdk/types.js';
import { defaultHome } from './home.js';
import { createEmailMcpServer } from './mcp/server.js';
import { setUp } from './setup.js';

/** Runs `check` before every request, answers those it refuses, and knows when all are answered. */
class CheckedStdio implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: (message: JSONRPCMessage) => void;
  /** Called whenever no request is waiting for its answer any more. */
  onidle?: () => void;
  private readonly inner = new StdioServerTransport();
  private readonly pending = new Set<RequestId>();
  private readonly check: () => void;

  constructor(check: () => void) {
    this.check = check;
  }

  get idle(): boolean {
    return this.pending.size === 0;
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
  const { db, mailService, authenticator } = setUp();

  // Tools are registered once. Their calls read the rights from this object, which every request renews.
  const principal = authenticator.authenticateLocalClient(clientId, false);
  const transport = new CheckedStdio(() => Object.assign(principal, authenticator.authenticateLocalClient(clientId)));

  let stopping = false;
  const exit = () => {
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

  await createEmailMcpServer(mailService, principal).connect(transport);
}

main().catch((err) => {
  console.error(JSON.stringify({ event: 'server_start_failed', detail: err instanceof Error ? err.message : String(err) }));
  process.exit(1);
});

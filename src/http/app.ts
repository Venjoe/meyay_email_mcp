import express, { type NextFunction, type Request, type Response } from 'express';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { normalizeClientIp } from '../auth/password.js';
import type { RbacAuthenticator } from '../auth/rbac.js';
import type { AdminStore } from '../db/admin-store.js';
import type { AuditStore } from '../db/audit-store.js';
import { createEmailMcpServer } from '../mcp/server.js';
import type { MailService } from '../services/mail-service.js';
import type { AccountAdmin } from '../services/account-admin.js';
import type { SignIns } from '../services/sign-in.js';
import type { AccountRegistry } from '../services/account-registry.js';
import { AppError } from '../types.js';
import { createAdminRouter } from './admin-routes.js';

export interface HttpAppOptions {
  authenticator: RbacAuthenticator;
  mailService: MailService;
  allowedCorsOrigins: string[];
  readinessCheck: () => { ok: boolean; accounts: Array<{ alias: string; provider: string; ok: boolean; detail: string }> };
  admin?: {
    enabled: boolean;
    adminStore: AdminStore;
    auditStore: AuditStore;
    accounts: AccountRegistry;
    accountAdmin: (actor: string) => AccountAdmin;
    signIns: SignIns;
    defaultBindIp: string;
    defaultPort: number;
    defaultListenHost?: string;
    envFilePath?: string;
    sessionTtlHours: number;
  };
}

export function createHttpApp(options: HttpAppOptions) {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));
  // The default handler would log and return the message, which quotes the body and so perhaps a password
  app.use((err: { status?: number }, _req: Request, res: Response, _next: NextFunction) => {
    const message = 'The request body could not be read.';
    res.status(err.status ?? 400).json({ jsonrpc: '2.0', error: { code: -32700, message }, id: null, code: 'INVALID_BODY', message });
  });

  // Minimal explicit CORS (disabled by default for server-to-server MCP security)
  if (options.allowedCorsOrigins.length > 0) {
    const allowed = new Set(options.allowedCorsOrigins);
    app.use((req, res, next) => {
      const origin = req.headers.origin;
      if (origin && allowed.has(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Mcp-Session-Id, X-CSRF-Token');
        res.setHeader('Access-Control-Allow-Methods', 'POST, GET, PUT, PATCH, DELETE, OPTIONS');
      }
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
      next();
    });
  }

  app.get('/health', (_req: Request, res: Response) => {
    const readiness = options.readinessCheck();
    res.status(readiness.ok ? 200 : 503).json({
      status: readiness.ok ? 'ok' : 'degraded',
      service: 'meyay-email-mcp',
      accounts: readiness.accounts,
      timestamp: new Date().toISOString(),
    });
  });

  if (options.admin?.enabled) {
    app.use(
      '/admin',
      createAdminRouter({
        adminStore: options.admin.adminStore,
        auditStore: options.admin.auditStore,
        accounts: options.admin.accounts,
        accountAdmin: options.admin.accountAdmin,
        signIns: options.admin.signIns,
        defaultBindIp: options.admin.defaultBindIp,
        defaultPort: options.admin.defaultPort,
        defaultListenHost: options.admin.defaultListenHost,
        envFilePath: options.admin.envFilePath,
        sessionTtlHours: options.admin.sessionTtlHours,
      })
    );
  }

  app.post('/mcp', async (req: Request, res: Response) => {
    const clientIp = normalizeClientIp(req.socket.remoteAddress ?? req.ip ?? '');
    let principal;
    try {
      principal = options.authenticator.authenticateAuthorizationHeader(req.headers.authorization, clientIp);
    } catch (err) {
      const status = err instanceof AppError ? err.statusCode : 401;
      const message = err instanceof Error ? err.message : 'Unauthorized';
      res.status(status).json({
        jsonrpc: '2.0',
        error: { code: -32001, message },
        id: null,
      });
      return;
    }

    const mcpServer = createEmailMcpServer(options.mailService, principal);
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined, // Stateless mode: safe for multi-bot scaling
    });

    res.on('close', () => {
      transport.close().catch(() => {});
      mcpServer.close().catch(() => {});
    });

    try {
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: '2.0',
          error: {
            code: -32603,
            message: err instanceof Error ? err.message : 'Internal server error',
          },
          id: null,
        });
      }
    }
  });

  // Explicit 405 for stateless GET/DELETE on /mcp
  app.get('/mcp', (_req: Request, res: Response) => {
    res.status(405).json({
      jsonrpc: '2.0',
      error: { code: -32000, message: 'Method not allowed in stateless MCP mode.' },
      id: null,
    });
  });

  app.delete('/mcp', (_req: Request, res: Response) => {
    res.status(405).json({
      jsonrpc: '2.0',
      error: { code: -32000, message: 'Method not allowed in stateless MCP mode.' },
      id: null,
    });
  });

  return app;
}

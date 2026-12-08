import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createBackendAuditorMcpServer } from '@backend-auditor/mcp-server';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { ApiKeyStore, type KeyStoreLike } from './keys.js';
import { MongoApiKeyStore } from './mongo-store.js';

export const GATEWAY_VERSION = '0.1.0';
export * from './keys.js';
export * from './mongo-store.js';

export interface GatewayServerOptions {
  port?: number;
  host?: string;
  keyStore?: KeyStoreLike;
  mongoUrl?: string;
}

export interface RunningGateway {
  server: http.Server;
  url: string;
  port: number;
  keyStore: KeyStoreLike;
  storageMode: 'mongodb' | 'memory';
  close: () => Promise<void>;
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

export function loadDotEnvIfPresent(envPath = path.resolve(process.cwd(), '.env')): void {
  if (fs.existsSync(envPath) && typeof process.loadEnvFile === 'function') {
    try {
      process.loadEnvFile(envPath);
    } catch {
      // ignore invalid .env
    }
  }
}

export async function startGatewayServer(
  options: GatewayServerOptions = {},
): Promise<RunningGateway> {
  let keyStore: KeyStoreLike;
  let storageMode: 'mongodb' | 'memory' = 'memory';

  if (options.keyStore) {
    keyStore = options.keyStore;
    storageMode = options.keyStore instanceof MongoApiKeyStore ? 'mongodb' : 'memory';
  } else if (options.mongoUrl) {
    const mongoStore = new MongoApiKeyStore({ mongoUrl: options.mongoUrl });
    await mongoStore.connect();
    keyStore = mongoStore;
    storageMode = 'mongodb';
  } else {
    keyStore = new ApiKeyStore();
  }

  const sessions = new Map<
    string,
    { projectId: string; transport: StreamableHTTPServerTransport }
  >();

  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);

      // Reject query-string tokens per Claude connector & security requirements
      if (
        reqUrl.searchParams.has('key') ||
        reqUrl.searchParams.has('token') ||
        reqUrl.searchParams.has('api_key')
      ) {
        sendJson(res, 400, {
          error: 'API keys in URL query parameters are forbidden. Use Authorization: Bearer <key>.',
        });
        return;
      }

      if (reqUrl.pathname === '/health' && req.method === 'GET') {
        sendJson(res, 200, {
          ok: true,
          service: 'backend-auditor-gateway',
          version: GATEWAY_VERSION,
          storageMode,
        });
        return;
      }

      if (reqUrl.pathname !== '/mcp') {
        sendJson(res, 404, { error: 'Not found' });
        return;
      }

      const authRecord = await keyStore.authenticateBearerHeader(req.headers.authorization);
      if (!authRecord) {
        sendJson(res, 401, { error: 'Unauthorized: invalid or revoked Bearer token' });
        return;
      }

      const sessionIdHeader = req.headers['mcp-session-id'];
      const sessionId = typeof sessionIdHeader === 'string' ? sessionIdHeader : undefined;

      if (sessionId) {
        const existing = sessions.get(sessionId);
        if (!existing || existing.projectId !== authRecord.projectId) {
          sendJson(res, 404, { error: 'Session not found for this project' });
          return;
        }
        await existing.transport.handleRequest(req, res);
        return;
      }

      // Stateless or new session scoped strictly to authRecord.projectId & projectRoot
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => crypto.randomUUID(),
        onsessioninitialized: (sid) => {
          sessions.set(sid, { projectId: authRecord.projectId, transport });
        },
      });

      transport.onclose = () => {
        if (transport.sessionId) {
          sessions.delete(transport.sessionId);
        }
      };

      const mcpServer = createBackendAuditorMcpServer({
        projectRoot: authRecord.projectRoot,
        enableAuditLog: false,
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res);
    } catch (err) {
      if (!res.headersSent) {
        sendJson(res, 500, {
          error: err instanceof Error ? err.message : 'Internal gateway error',
        });
      }
    }
  });

  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 0;

  await new Promise<void>((resolve) => {
    server.listen(port, host, () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const url = `http://${host}:${actualPort}`;

  return {
    server,
    url,
    port: actualPort,
    keyStore,
    storageMode,
    close: async () => {
      for (const s of sessions.values()) {
        await s.transport.close();
      }
      sessions.clear();
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      if (keyStore.close) {
        await keyStore.close();
      }
    },
  };
}

export async function startGatewayFromEnv(): Promise<RunningGateway> {
  loadDotEnvIfPresent();
  const host = process.env.HOST ?? '0.0.0.0';
  const port = Number(process.env.PORT ?? 8787);
  const mongoUrl = process.env.MONGODB_URL;
  return startGatewayServer({ host, port, mongoUrl });
}

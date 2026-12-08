import path from 'node:path';
import { ApiKeyStore, startGatewayServer } from '@backend-auditor/gateway';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const REPO_ROOT = path.resolve(import.meta.dirname, '../..');
const EXPRESS_FIXTURE = path.join(REPO_ROOT, 'fixtures/express-vuln');

describe('E2E M10: Hosted Gateway over Streamable HTTP with Bearer auth', () => {
  const keyStore = new ApiKeyStore();
  let gateway: Awaited<ReturnType<typeof startGatewayServer>>;
  let issued: ReturnType<ApiKeyStore['generateKey']>;

  beforeAll(async () => {
    issued = keyStore.generateKey('proj-express-1', EXPRESS_FIXTURE, 'ci-e2e');
    gateway = await startGatewayServer({ keyStore, port: 0, host: '127.0.0.1' });
  });

  afterAll(async () => {
    await gateway.close();
  });

  it('serves /health and rejects query-string keys and invalid Bearer tokens', async () => {
    const healthResp = await fetch(`${gateway.url}/health`);
    expect(healthResp.status).toBe(200);
    const healthJson = (await healthResp.json()) as { ok: boolean };
    expect(healthJson.ok).toBe(true);

    // Query string token must be rejected
    const qsResp = await fetch(`${gateway.url}/mcp?key=${issued.plaintextKey}`, { method: 'POST' });
    expect(qsResp.status).toBe(400);

    // Missing auth must be rejected
    const unauthResp = await fetch(`${gateway.url}/mcp`, { method: 'POST' });
    expect(unauthResp.status).toBe(401);

    // Wrong auth must be rejected
    const badAuthResp = await fetch(`${gateway.url}/mcp`, {
      method: 'POST',
      headers: { Authorization: 'Bearer ba_live_0000' },
    });
    expect(badAuthResp.status).toBe(401);
  });

  it('connects a real MCP StreamableHTTP client, calls tools, and enforces key rotation/revocation', async () => {
    const transport = new StreamableHTTPClientTransport(new URL(`${gateway.url}/mcp`), {
      requestInit: {
        headers: {
          Authorization: `Bearer ${issued.plaintextKey}`,
        },
      },
    });
    const client = new Client({ name: 'gateway-e2e-client', version: '1.0.0' });
    await client.connect(transport);

    const tools = await client.listTools();
    expect(tools.tools.length).toBe(12);

    const res = await client.callTool({ name: 'discover_apis', arguments: {} });
    const parsed = JSON.parse((res.content as Array<{ text: string }>)[0]?.text ?? '{}');
    expect(parsed.counts.total).toBe(11);

    await client.close();

    // Rotate key -> old key rejected, new key accepted
    const rotated = keyStore.rotateKey(issued.record.keyId);
    expect(rotated).not.toBeNull();
    expect(keyStore.authenticateBearerHeader(`Bearer ${issued.plaintextKey}`)).toBeNull();
    expect(keyStore.authenticateBearerHeader(`Bearer ${rotated?.plaintextKey}`)?.projectId).toBe(
      'proj-express-1',
    );

    // Revoke rotated key -> rejected with 401 over HTTP
    if (rotated) {
      keyStore.revokeKey(rotated.record.keyId);
      const afterRevoke = await fetch(`${gateway.url}/mcp`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${rotated.plaintextKey}` },
      });
      expect(afterRevoke.status).toBe(401);
    }
  });
});

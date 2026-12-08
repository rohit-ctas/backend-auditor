import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { discoverApis, verifyEndpointLive, writeAuditConfig } from '@backend-auditor/core';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const REPO_ROOT = path.resolve(import.meta.dirname, '../..');
const EXPRESS_FIXTURE = path.join(REPO_ROOT, 'fixtures/express-vuln');

describe('E2E M11: Staging-only Live GET verification with method & write-call guards', () => {
  let tmpProject: string;
  let stagingServer: http.Server;
  let stagingUrl: string;

  beforeAll(async () => {
    tmpProject = fs.mkdtempSync(path.join(os.tmpdir(), 'ba-live-e2e-'));
    fs.cpSync(EXPRESS_FIXTURE, tmpProject, { recursive: true });

    // Add a GET route that mutates DB so we can verify the static write-call guard blocks it!
    const appPath = path.join(tmpProject, 'src/app.js');
    const appCode = fs.readFileSync(appPath, 'utf8');
    fs.writeFileSync(
      appPath,
      `${appCode}\napp.get('/api/mutating-get', async (req, res) => {\n  await db.audit.create({ data: { hit: true } });\n  res.json({ mutated: true });\n});\n`,
    );

    const fakeStripeKey = ['sk', 'test', 'shouldBeRedacted1234567890'].join('_');
    stagingServer = http.createServer((req, res) => {
      if (req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', api_key: fakeStripeKey }));
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => {
      stagingServer.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = stagingServer.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    stagingUrl = `http://127.0.0.1:${port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      stagingServer.close((err) => (err ? reject(err) : resolve()));
    });
    fs.rmSync(tmpProject, { recursive: true, force: true });
  });

  it('refuses live calls when disabled, then enforces host/method/write-call guards when enabled', async () => {
    const discovery = await discoverApis(tmpProject);
    const healthEp = discovery.endpoints.find((e) => e.method === 'GET' && e.path === '/health');
    const postOrdersEp = discovery.endpoints.find(
      (e) => e.method === 'POST' && e.path === '/api/orders',
    );
    const mutatingGetEp = discovery.endpoints.find(
      (e) => e.method === 'GET' && e.path === '/api/mutating-get',
    );

    expect(healthEp).toBeDefined();
    expect(postOrdersEp).toBeDefined();
    expect(mutatingGetEp).toBeDefined();
    if (!healthEp || !postOrdersEp || !mutatingGetEp) {
      throw new Error('Expected test endpoints not discovered');
    }

    // 1. Disabled by default
    const disabledRes = await verifyEndpointLive(tmpProject, {
      endpointId: healthEp.id,
      baseUrl: stagingUrl,
    });
    expect(disabledRes.executed).toBe(false);
    expect(disabledRes.skippedReason).toContain('disabled by default');

    // Enable staging live verification
    writeAuditConfig(tmpProject, {
      liveVerification: {
        enabled: true,
        allowedBaseUrls: [stagingUrl],
        rateLimitPerMinute: 30,
        requestBudget: 10,
      },
    });

    // 2. Production host refused
    const prodRes = await verifyEndpointLive(tmpProject, {
      endpointId: healthEp.id,
      baseUrl: 'https://api.production.example.com',
    });
    expect(prodRes.executed).toBe(false);
    expect(prodRes.skippedReason).toContain('production-looking host');

    // 3. Unlisted host refused
    const unlistedRes = await verifyEndpointLive(tmpProject, {
      endpointId: healthEp.id,
      baseUrl: 'http://127.0.0.1:65432',
    });
    expect(unlistedRes.executed).toBe(false);
    expect(unlistedRes.skippedReason).toContain('not in liveVerification.allowedBaseUrls');

    // 4. POST method blocked by HTTP method guard
    const postRes = await verifyEndpointLive(tmpProject, {
      endpointId: postOrdersEp.id,
      baseUrl: stagingUrl,
    });
    expect(postRes.executed).toBe(false);
    expect(postRes.skippedReason).toContain('HTTP method guard blocked');

    // 5. GET handler with DB create() blocked by static write-call guard
    const mutatingRes = await verifyEndpointLive(tmpProject, {
      endpointId: mutatingGetEp.id,
      baseUrl: stagingUrl,
    });
    expect(mutatingRes.executed).toBe(false);
    expect(mutatingRes.skippedReason).toContain('Static write-call guard blocked');

    // 6. Safe GET /health executes live and redacts secrets in response preview
    const okRes = await verifyEndpointLive(tmpProject, {
      endpointId: healthEp.id,
      baseUrl: stagingUrl,
    });
    expect(okRes.executed).toBe(true);
    expect(okRes.statusCode).toBe(200);
    expect(okRes.bodyPreview).toContain('ok');
    expect(okRes.bodyPreview).not.toContain(['sk', 'test', 'shouldBeRedacted1234567890'].join('_'));
  });
});

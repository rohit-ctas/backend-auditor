import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { getProjectOverview } from '../detect/index.js';
import { discoverApis } from './index.js';

const FIXTURES_DIR = path.resolve(import.meta.dirname, '../../../../fixtures');

function simplifyInventory(endpoints: Awaited<ReturnType<typeof discoverApis>>['endpoints']) {
  return endpoints.map((e) => ({
    method: e.method,
    path: e.path,
    status: e.status,
    framework: e.framework,
    file: e.handler.file,
    middlewares: e.middlewareChain.map((m) => ({ name: m.name, kind: m.kind })),
    ...(e.documentedIn ? { documentedIn: e.documentedIn } : {}),
    ...(e.publicDecorator ? { publicDecorator: e.publicDecorator } : {}),
  }));
}

describe('M2 & M4 Multi-framework API discovery & OpenAPI reconciliation', () => {
  it('detects express-vuln overview and matches golden inventory', async () => {
    const root = path.join(FIXTURES_DIR, 'express-vuln');
    const overview = await getProjectOverview(root, { checkScanners: false });
    expect(overview.frameworks).toEqual(['express']);
    expect(overview.dbLibraries).toContain('pg');
    expect(overview.docFiles).toEqual(['openapi.yaml']);
    expect(overview.envFiles).toEqual(['.env']);

    const discovery = await discoverApis(root);
    const actual = simplifyInventory(discovery.endpoints);
    const expected = JSON.parse(
      fs.readFileSync(path.join(root, 'expected-inventory.json'), 'utf8'),
    );
    expect(actual).toEqual(expected);

    // Verify middleware ordering: /health is before app.use(requireAuth), /api/me is after
    const health = discovery.endpoints.find((e) => e.path === '/health');
    const me = discovery.endpoints.find((e) => e.path === '/api/me');
    expect(health?.middlewareChain.some((m) => m.kind === 'auth')).toBe(false);
    expect(health?.middlewareChain.some((m) => m.name === 'express.json')).toBe(true);
    expect(me?.middlewareChain.some((m) => m.name === 'requireAuth' && m.kind === 'auth')).toBe(
      true,
    );
    expect(discovery.counts.byStatus.unresolved_dynamic).toBe(1);
    expect(discovery.counts.byStatus.documented_only).toBe(1);
  });

  it('detects nest-vuln overview and matches golden inventory', async () => {
    const root = path.join(FIXTURES_DIR, 'nest-vuln');
    const overview = await getProjectOverview(root, { checkScanners: false });
    expect(overview.frameworks).toEqual(['nestjs']);
    expect(overview.dbLibraries).toContain('@prisma/client');
    expect(overview.docFiles).toEqual(['openapi.json']);

    const discovery = await discoverApis(root);
    const actual = simplifyInventory(discovery.endpoints);
    const expected = JSON.parse(
      fs.readFileSync(path.join(root, 'expected-inventory.json'), 'utf8'),
    );
    expect(actual).toEqual(expected);
  });

  it('detects fastify-vuln overview and matches golden inventory', async () => {
    const root = path.join(FIXTURES_DIR, 'fastify-vuln');
    const overview = await getProjectOverview(root, { checkScanners: false });
    expect(overview.frameworks).toEqual(['fastify']);
    expect(overview.dbLibraries).toContain('mongoose');
    expect(overview.docFiles).toEqual(['openapi.yaml']);

    const discovery = await discoverApis(root);
    const actual = simplifyInventory(discovery.endpoints);
    const expected = JSON.parse(
      fs.readFileSync(path.join(root, 'expected-inventory.json'), 'utf8'),
    );
    expect(actual).toEqual(expected);
  });
});

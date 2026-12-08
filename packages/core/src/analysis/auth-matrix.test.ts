import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { getAuthMatrix } from './auth-matrix.js';
import { searchJailedCode } from './search.js';

const FIXTURES_DIR = path.resolve(import.meta.dirname, '../../../../fixtures');

describe('M5 Auth coverage matrix & ownership indicators', () => {
  it('classifies express-vuln protected, public, unknown, and BOLA indicators accurately', async () => {
    const root = path.join(FIXTURES_DIR, 'express-vuln');
    const matrix = await getAuthMatrix(root);

    const byKey = new Map(matrix.entries.map((e) => [`${e.method} ${e.path}`, e]));

    expect(byKey.get('GET /health')?.authStatus).toBe('public');
    expect(byKey.get('POST /api/users/register')?.authStatus).toBe('public');
    expect(byKey.get('GET /api/me')?.authStatus).toBe('protected');
    expect(byKey.get('GET /api/orders')?.authStatus).toBe('protected');

    // Seeded unprotected admin routes must be unknown + needsReview
    const delAdmin = byKey.get('DELETE /api/admin/users/:id');
    expect(delAdmin?.authStatus).toBe('unknown');
    expect(delAdmin?.needsReview).toBe(true);

    const adminStats = byKey.get('GET /api/admin/stats');
    expect(adminStats?.authStatus).toBe('unknown');
    expect(adminStats?.needsReview).toBe(true);

    // Seeded BOLA on GET /api/users/:id vs ownership check on PATCH /api/users/:id/profile
    const getUser = byKey.get('GET /api/users/:id');
    expect(getUser?.authStatus).toBe('protected');
    expect(getUser?.ownershipIndicator?.suspectedBola).toBe(true);
    expect(getUser?.ownershipIndicator?.confidence).toBe('medium');

    const patchProfile = byKey.get('PATCH /api/users/:id/profile');
    expect(patchProfile?.authStatus).toBe('protected');
    expect(patchProfile?.ownershipIndicator?.suspectedBola).toBe(false);
  });

  it('classifies nest-vuln guards, @Public(), unprotected admin, and BOLA', async () => {
    const root = path.join(FIXTURES_DIR, 'nest-vuln');
    const matrix = await getAuthMatrix(root);
    const byKey = new Map(matrix.entries.map((e) => [`${e.method} ${e.path}`, e]));

    expect(byKey.get('GET /api/v1/users/public/directory')?.authStatus).toBe('public');
    expect(byKey.get('GET /api/v1/users/:id')?.authStatus).toBe('protected');
    expect(byKey.get('GET /api/v1/users/:id')?.ownershipIndicator?.suspectedBola).toBe(true);
    expect(byKey.get('PATCH /api/v1/users/:id')?.ownershipIndicator?.suspectedBola).toBe(false);
    expect(byKey.get('DELETE /api/v1/admin/users/:id')?.authStatus).toBe('unknown');
    expect(byKey.get('DELETE /api/v1/admin/users/:id')?.needsReview).toBe(true);
  });

  it('classifies fastify-vuln encapsulated hooks, preHandler, unprotected purge, and BOLA', async () => {
    const root = path.join(FIXTURES_DIR, 'fastify-vuln');
    const matrix = await getAuthMatrix(root);
    const byKey = new Map(matrix.entries.map((e) => [`${e.method} ${e.path}`, e]));

    expect(byKey.get('GET /health')?.authStatus).toBe('public');
    expect(byKey.get('GET /api/orders')?.authStatus).toBe('protected');
    expect(byKey.get('GET /api/orders/:id')?.authStatus).toBe('protected');
    expect(byKey.get('GET /api/orders/:id')?.ownershipIndicator?.suspectedBola).toBe(true);
    expect(byKey.get('POST /api/payments')?.authStatus).toBe('protected');
    expect(byKey.get('DELETE /api/admin/purge')?.authStatus).toBe('unknown');
    expect(byKey.get('DELETE /api/admin/purge')?.needsReview).toBe(true);
  });

  it('searchJailedCode redacts secrets in search results', () => {
    const root = path.join(FIXTURES_DIR, 'express-vuln');
    const res = searchJailedCode(root, 'FALLBACK_API_TOKEN');
    expect(res.totalMatches).toBeGreaterThan(0);
    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain('ghp_fixtureSecretToken1234567890abcdef');
  });
});

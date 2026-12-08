import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runScanSync } from './jobs.js';

const FIXTURES_DIR = path.resolve(import.meta.dirname, '../../../../fixtures');

describe('M6 Scanner wrappers & secret redaction', () => {
  it('runs secrets scan without exposing raw secrets in output (test 5.6(5))', async () => {
    const root = path.join(FIXTURES_DIR, 'express-vuln');
    const job = await runScanSync(root, 'secrets');
    expect(job.status).toBe('completed');
    const serialized = JSON.stringify(job);
    expect(serialized).not.toContain('ghp_fixtureSecretToken1234567890abcdef');
    expect(serialized).not.toContain('fixture_super_secret_jwt_key_99999');
    expect(serialized).not.toContain('fixture_db_pass_123');
    expect(serialized).not.toContain(`sk_${'test_51ABCdefGHIjklMNOpqrSTUvwx'}`);
    expect(job.result?.findings.length).toBeGreaterThanOrEqual(1);
    expect(job.result?.findings[0]?.location.snippet).toContain('[REDACTED');
  });

  it('degrades gracefully on deps and sast scans when optional binaries are missing', async () => {
    const root = path.join(FIXTURES_DIR, 'express-vuln');
    const depsJob = await runScanSync(root, 'deps');
    expect(['completed', 'skipped']).toContain(depsJob.status);
    expect(depsJob.result?.notes.length).toBeGreaterThan(0);

    const sastJob = await runScanSync(root, 'sast');
    expect(['completed', 'skipped']).toContain(sastJob.status);
    expect(sastJob.result?.notes.length).toBeGreaterThan(0);
  });
});

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { EvidenceVerificationError, verifyFindingEvidence } from '../findings/verifier.js';
import { SafetyError } from '../safety/index.js';
import { generateReport } from './generators.js';
import { saveFinding, writeReportFile } from './store.js';

const FIXTURES_DIR = path.resolve(import.meta.dirname, '../../../../fixtures');

describe('M7 Findings evidence verifier, store, and reports (MD/JSON/HTML/SARIF)', () => {
  let tmpProject: string;

  beforeEach(() => {
    tmpProject = fs.mkdtempSync(path.join(os.tmpdir(), 'ba-m7-'));
    fs.cpSync(path.join(FIXTURES_DIR, 'express-vuln'), tmpProject, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(tmpProject, { recursive: true, force: true });
  });

  it('verifies valid finding evidence and rejects wrong lines or hallucinated snippets', () => {
    const valid = verifyFindingEvidence(tmpProject, {
      title: 'Unprotected admin user deletion',
      severity: 'critical',
      category: 'security',
      confidence: 'high',
      verification: 'static',
      location: {
        file: 'src/routes/admin.js',
        startLine: 8,
        endLine: 11,
        snippet: "adminRouter.delete('/users/:id', async (req, res) => {",
      },
      evidence: 'No auth middleware precedes adminRouter.delete.',
      impact: 'Any anonymous caller can delete users.',
      recommendation: 'Add requireAuth and requireAdmin middleware.',
      cwe: ['CWE-306'],
      owasp: ['API5:2023'],
      source: 'claude',
    });

    expect(valid.id).toHaveLength(16);
    saveFinding(tmpProject, valid);

    // Wrong snippet -> rejected
    expect(() =>
      verifyFindingEvidence(tmpProject, {
        title: 'Hallucinated finding',
        severity: 'high',
        category: 'security',
        confidence: 'high',
        verification: 'static',
        location: {
          file: 'src/routes/admin.js',
          startLine: 8,
          endLine: 11,
          snippet: 'thisCodeDoesNotExistAnywhere();',
        },
        evidence: 'fake',
        impact: 'fake',
        recommendation: 'fake',
        source: 'claude',
      }),
    ).toThrow(EvidenceVerificationError);

    // Out-of-bounds line -> rejected
    expect(() =>
      verifyFindingEvidence(tmpProject, {
        title: 'Bad line range',
        severity: 'high',
        category: 'security',
        confidence: 'high',
        verification: 'static',
        location: {
          file: 'src/routes/admin.js',
          startLine: 999,
          endLine: 1005,
          snippet: 'adminRouter',
        },
        evidence: 'fake',
        impact: 'fake',
        recommendation: 'fake',
        source: 'claude',
      }),
    ).toThrow(EvidenceVerificationError);
  });

  it('forbids writing reports into project src/ directory', () => {
    expect(() =>
      writeReportFile(tmpProject, 'evil.md', 'nope', path.join(tmpProject, 'src')),
    ).toThrow(SafetyError);
  });

  it('generates valid Markdown, JSON, self-contained HTML, and SARIF 2.1.0 reports', async () => {
    const f1 = verifyFindingEvidence(tmpProject, {
      title: 'Unprotected admin delete endpoint',
      severity: 'critical',
      category: 'security',
      confidence: 'high',
      verification: 'static',
      location: {
        file: 'src/routes/admin.js',
        startLine: 8,
        endLine: 11,
        snippet: "adminRouter.delete('/users/:id', async (req, res) => {",
      },
      evidence: 'Missing auth middleware.',
      impact: 'Unauthorized user deletion.',
      recommendation: 'Attach requireAuth and requireAdmin.',
      cwe: ['CWE-306'],
      owasp: ['API5:2023'],
      source: 'claude',
    });
    const f2 = verifyFindingEvidence(tmpProject, {
      title: 'Possible low confidence check',
      severity: 'low',
      category: 'quality',
      confidence: 'low',
      verification: 'static',
      location: {
        file: 'src/app.js',
        startLine: 9,
        endLine: 11,
        snippet: "app.get('/health', (req, res) => {",
      },
      evidence: 'Health endpoint is unauthenticated (likely intentional).',
      impact: 'Minor info exposure.',
      recommendation: 'Confirm health payload contains no sensitive info.',
      source: 'claude',
    });
    saveFinding(tmpProject, f1);
    saveFinding(tmpProject, f2);

    const md = await generateReport(tmpProject, { format: 'md' });
    expect(md.content).toContain('## 2. Coverage and Limitations');
    expect(md.content).toContain('## 6. Needs Review — Low Confidence (1)');
    expect(md.writtenPath).toContain('.backend-auditor/reports/audit-report.md');

    const json = await generateReport(tmpProject, { format: 'json' });
    const parsedJson = JSON.parse(json.content);
    expect(parsedJson.findings).toHaveLength(1);
    expect(parsedJson.needsReviewFindings).toHaveLength(1);

    const html = await generateReport(tmpProject, { format: 'html' });
    expect(html.content).toContain('<!doctype html>');
    expect(html.content).not.toContain('https://'); // self-contained, no external requests

    const sarif = await generateReport(tmpProject, { format: 'sarif' });
    const parsedSarif = JSON.parse(sarif.content);
    expect(parsedSarif.version).toBe('2.1.0');
    expect(parsedSarif.$schema).toContain('sarif-schema-2.1.0.json');
    expect(parsedSarif.runs[0].tool.driver.name).toBe('backend-auditor');
    expect(parsedSarif.runs[0].results).toHaveLength(2);
    expect(parsedSarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      'src/routes/admin.js',
    );
  });
});

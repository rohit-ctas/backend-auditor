import crypto from 'node:crypto';
import type { Finding } from '../findings/types.js';
import {
  createFsJail,
  execGuard,
  listJailedFiles,
  readJailedSourceInternal,
  redactSecrets,
} from '../safety/index.js';
import type { ScanOutput } from './types.js';

interface GitleaksItem {
  RuleID?: string;
  Description?: string;
  File?: string;
  StartLine?: number;
  EndLine?: number;
  Match?: string;
}

function runBuiltInSecretHygieneScan(projectRoot: string): Finding[] {
  const jail = createFsJail(projectRoot);
  const files = listJailedFiles(jail);
  const findings: Finding[] = [];

  for (const rel of files) {
    if (rel === 'expected-inventory.json' || rel.endsWith('.lock')) continue;
    try {
      const { content } = readJailedSourceInternal(jail, rel);
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const rawLine = lines[i] ?? '';
        const redactedLine = redactSecrets(rawLine);
        if (redactedLine !== rawLine && redactedLine.includes('[REDACTED:')) {
          const lineNum = i + 1;
          const id = crypto
            .createHash('sha256')
            .update(`engine-secret|${rel}|${lineNum}`)
            .digest('hex')
            .slice(0, 16);
          findings.push({
            id,
            title: 'Hardcoded secret or credential detected in source',
            severity: 'high',
            category: 'secret',
            confidence: 'high',
            verification: 'static',
            location: {
              file: rel,
              startLine: lineNum,
              endLine: lineNum,
              snippet: redactedLine.trim(),
            },
            evidence: `Secret pattern matched and redacted at ${rel}:${lineNum}`,
            impact:
              'Exposed credentials in source code can grant unauthorized access to external services or tokens.',
            recommendation:
              'Move the credential to environment variables or a secret manager and rotate the exposed key.',
            cwe: ['CWE-798'],
            owasp: ['API8:2023'],
            source: 'engine',
          });
        }
      }
    } catch {
      // skip
    }
  }

  return findings;
}

export async function runSecretsScan(projectRoot: string): Promise<ScanOutput> {
  const res = await execGuard(
    'gitleaks',
    ['detect', '--source', '.', '--no-git', '--report-format', 'json', '--report-path', '-'],
    projectRoot,
    { timeoutMs: 60_000 },
  );

  if (res.binaryNotFound) {
    const builtIn = runBuiltInSecretHygieneScan(projectRoot);
    return {
      kind: 'secrets',
      scannerUsed: 'engine-secret-redactor',
      degraded: true,
      findings: builtIn,
      notes: [
        'gitleaks binary not found on PATH; ran built-in redacted secret pattern scan. Install gitleaks for deeper entropy/rule checks.',
      ],
    };
  }

  const findings: Finding[] = [];
  const notes: string[] = [];
  try {
    const items = JSON.parse(res.stdout || '[]') as GitleaksItem[];
    for (const item of items) {
      const file = item.File ?? 'unknown';
      const startLine = item.StartLine ?? 1;
      const endLine = item.EndLine ?? startLine;
      const ruleId = item.RuleID ?? 'secret-detected';
      const id = crypto
        .createHash('sha256')
        .update(`gitleaks|${ruleId}|${file}|${startLine}`)
        .digest('hex')
        .slice(0, 16);

      findings.push({
        id,
        title: `Secret detected (${ruleId})`,
        severity: 'high',
        category: 'secret',
        confidence: 'high',
        verification: 'static',
        location: {
          file,
          startLine,
          endLine,
          // Always ensure raw secret never leaves the machine unredacted
          snippet: redactSecrets((item.Match ?? '').trim() || '[REDACTED:SECRET]'),
        },
        evidence: item.Description ?? `gitleaks rule ${ruleId} matched`,
        impact: 'Hardcoded secrets in repositories can be leaked and abused.',
        recommendation: 'Remove from code, inject via environment/secret manager, and rotate.',
        cwe: ['CWE-798'],
        source: 'gitleaks',
      });
    }
  } catch {
    notes.push('gitleaks output was not valid JSON.');
  }

  return {
    kind: 'secrets',
    scannerUsed: 'gitleaks',
    degraded: false,
    findings,
    notes,
  };
}

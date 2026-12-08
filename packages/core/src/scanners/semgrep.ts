import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Finding } from '../findings/types.js';
import {
  createFsJail,
  execGuard,
  listJailedFiles,
  readJailedSourceInternal,
  redactSecrets,
} from '../safety/index.js';
import type { ScanOutput } from './types.js';

interface SemgrepJsonOutput {
  results?: Array<{
    check_id?: string;
    path?: string;
    start?: { line?: number };
    end?: { line?: number };
    extra?: {
      message?: string;
      severity?: string;
      lines?: string;
      metadata?: { cwe?: string[]; owasp?: string[] };
    };
  }>;
}

function mapSemgrepSeverity(sev?: string): Finding['severity'] {
  switch (sev?.toUpperCase()) {
    case 'ERROR':
      return 'high';
    case 'WARNING':
      return 'medium';
    default:
      return 'low';
  }
}

function runBaselineSastFallback(projectRoot: string): Finding[] {
  const jail = createFsJail(projectRoot);
  const files = listJailedFiles(jail, {
    extensions: ['.ts', '.mts', '.cts', '.js', '.mjs', '.cjs'],
  });
  const findings: Finding[] = [];

  const checks: Array<{
    title: string;
    regex: RegExp;
    severity: Finding['severity'];
    cwe: string[];
    owasp: string[];
    impact: string;
    rec: string;
  }> = [
    {
      title: 'Dangerous dynamic code evaluation (eval / new Function)',
      regex: /\b(?:eval\s*\(|new\s+Function\s*\()/,
      severity: 'high',
      cwe: ['CWE-95'],
      owasp: ['API8:2023'],
      impact: 'Allows arbitrary code execution if user-controlled data reaches the expression.',
      rec: 'Remove eval() / new Function() and replace with safe parsing or explicit dispatch.',
    },
    {
      title: 'Potential SQL injection via interpolated query string',
      regex: /\.\s*(?:query|execute|\$queryRawUnsafe)\s*\(\s*`[^`]*\$\{/,
      severity: 'critical',
      cwe: ['CWE-89'],
      owasp: ['API8:2023'],
      impact: 'Untrusted input interpolated into SQL can alter query logic or exfiltrate data.',
      rec: 'Use parameterized queries or ORM query builders with bound parameters.',
    },
  ];

  for (const rel of files) {
    try {
      const { content } = readJailedSourceInternal(jail, rel);
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const lineText = lines[i] ?? '';
        for (const chk of checks) {
          if (chk.regex.test(lineText)) {
            const lineNum = i + 1;
            const id = crypto
              .createHash('sha256')
              .update(`engine-sast|${chk.title}|${rel}|${lineNum}`)
              .digest('hex')
              .slice(0, 16);
            findings.push({
              id,
              title: chk.title,
              severity: chk.severity,
              category: 'security',
              confidence: 'medium',
              verification: 'static',
              location: {
                file: rel,
                startLine: lineNum,
                endLine: lineNum,
                snippet: redactSecrets(lineText.trim()),
              },
              evidence: `Matched baseline static rule in ${rel}:${lineNum}`,
              impact: chk.impact,
              recommendation: chk.rec,
              cwe: chk.cwe,
              owasp: chk.owasp,
              source: 'engine',
            });
          }
        }
      }
    } catch {
      // skip
    }
  }

  return findings;
}

function resolveRulesPath(): string {
  const currentDir =
    typeof __dirname !== 'undefined' ? __dirname : path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(currentDir, '../../rules/node-security.yaml'),
    path.resolve(currentDir, '../rules/node-security.yaml'),
    path.resolve(currentDir, '../packages/core/rules/node-security.yaml'),
  ];
  for (const cand of candidates) {
    if (fs.existsSync(cand)) {
      return cand;
    }
  }
  return candidates[0] as string;
}

export async function runSastScan(projectRoot: string): Promise<ScanOutput> {
  const rulesPath = resolveRulesPath();
  const res = await execGuard(
    'semgrep',
    ['scan', '--json', '--config', rulesPath, '.'],
    projectRoot,
    { timeoutMs: 90_000 },
  );

  if (res.binaryNotFound) {
    const fallbackFindings = runBaselineSastFallback(projectRoot);
    return {
      kind: 'sast',
      scannerUsed: 'engine-baseline-sast',
      degraded: true,
      findings: fallbackFindings,
      notes: [
        'semgrep binary not found on PATH; ran built-in baseline SAST checks instead. Install semgrep for full SAST coverage.',
      ],
    };
  }

  const findings: Finding[] = [];
  const notes: string[] = [];
  try {
    const parsed = JSON.parse(res.stdout || '{}') as SemgrepJsonOutput;
    for (const item of parsed.results ?? []) {
      const file = item.path ?? 'unknown';
      const startLine = item.start?.line ?? 1;
      const endLine = item.end?.line ?? startLine;
      const title = item.check_id ?? 'Semgrep finding';
      const id = crypto
        .createHash('sha256')
        .update(`semgrep|${title}|${file}|${startLine}`)
        .digest('hex')
        .slice(0, 16);

      findings.push({
        id,
        title,
        severity: mapSemgrepSeverity(item.extra?.severity),
        category: 'security',
        confidence: 'medium',
        verification: 'static',
        location: {
          file,
          startLine,
          endLine,
          snippet: redactSecrets((item.extra?.lines ?? '').trim() || '(see file location)'),
        },
        evidence: item.extra?.message ?? title,
        impact: item.extra?.message ?? 'Flagged by Semgrep static analysis rule.',
        recommendation: 'Review the flagged code path and apply input validation or safe APIs.',
        cwe: item.extra?.metadata?.cwe,
        owasp: item.extra?.metadata?.owasp,
        source: 'semgrep',
      });
    }
  } catch {
    notes.push('Failed to parse Semgrep JSON output.');
  }

  if (res.timedOut) notes.push('Semgrep timed out; partial results may be missing.');

  return {
    kind: 'sast',
    scannerUsed: 'semgrep',
    degraded: false,
    findings,
    notes,
  };
}

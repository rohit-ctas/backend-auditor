import crypto from 'node:crypto';
import type { Finding } from '../findings/types.js';
import { createFsJail, execGuard, listJailedFiles } from '../safety/index.js';
import type { ScanOutput } from './types.js';

interface OsvOutput {
  results?: Array<{
    source?: { path?: string };
    packages?: Array<{
      package?: { name?: string; version?: string };
      vulnerabilities?: Array<{
        id?: string;
        summary?: string;
        severity?: Array<{ score?: string; type?: string }>;
      }>;
    }>;
  }>;
}

interface NpmAuditOutput {
  vulnerabilities?: Record<
    string,
    {
      name?: string;
      severity?: string;
      via?: Array<string | { title?: string; url?: string; cwe?: string[] }>;
      fixAvailable?: boolean | { name?: string; version?: string };
    }
  >;
}

function mapNpmSeverity(sev?: string): Finding['severity'] {
  switch (sev?.toLowerCase()) {
    case 'critical':
      return 'critical';
    case 'high':
      return 'high';
    case 'moderate':
      return 'medium';
    case 'low':
      return 'low';
    default:
      return 'info';
  }
}

export async function runDepsScan(projectRoot: string): Promise<ScanOutput> {
  const osvRes = await execGuard('osv-scanner', ['scan', '--format', 'json', '.'], projectRoot, {
    timeoutMs: 90_000,
  });

  if (!osvRes.binaryNotFound) {
    const findings: Finding[] = [];
    const notes: string[] = [];
    try {
      const parsed = JSON.parse(osvRes.stdout || '{}') as OsvOutput;
      for (const result of parsed.results ?? []) {
        const sourceFile = result.source?.path ?? 'package-lock.json';
        for (const pkg of result.packages ?? []) {
          const pkgName = pkg.package?.name ?? 'unknown';
          const pkgVersion = pkg.package?.version ?? 'unknown';
          for (const vuln of pkg.vulnerabilities ?? []) {
            const vulnId = vuln.id ?? 'OSV-UNKNOWN';
            const id = crypto
              .createHash('sha256')
              .update(`osv|${vulnId}|${pkgName}|${pkgVersion}`)
              .digest('hex')
              .slice(0, 16);
            findings.push({
              id,
              title: `${vulnId}: Vulnerable dependency ${pkgName}@${pkgVersion}`,
              severity: 'high',
              category: 'dependency',
              confidence: 'high',
              verification: 'static',
              location: {
                file: sourceFile,
                startLine: 1,
                endLine: 1,
                snippet: `${pkgName}@${pkgVersion}`,
              },
              evidence: vuln.summary ?? `Reported by OSV-Scanner (${vulnId})`,
              impact: `Known vulnerability ${vulnId} in ${pkgName}@${pkgVersion}.`,
              recommendation: `Upgrade ${pkgName} to a patched version.`,
              source: 'osv',
            });
          }
        }
      }
    } catch {
      notes.push('Failed to parse osv-scanner JSON output.');
    }

    return {
      kind: 'deps',
      scannerUsed: 'osv-scanner',
      degraded: false,
      findings,
      notes,
    };
  }

  // Graceful fallback: npm audit --json (requires lockfile)
  const jail = createFsJail(projectRoot);
  const files = listJailedFiles(jail);
  const hasLockfile = files.includes('package-lock.json') || files.includes('npm-shrinkwrap.json');

  if (!hasLockfile) {
    return {
      kind: 'deps',
      scannerUsed: 'none',
      degraded: true,
      findings: [],
      notes: [
        'osv-scanner binary not found on PATH, and no package-lock.json exists for npm audit --json fallback.',
      ],
    };
  }

  const npmRes = await execGuard('npm', ['audit', '--json'], projectRoot, { timeoutMs: 60_000 });
  const findings: Finding[] = [];
  const notes: string[] = ['osv-scanner binary not found on PATH; used npm audit --json fallback.'];

  if (!npmRes.binaryNotFound && npmRes.stdout.trim()) {
    try {
      const parsed = JSON.parse(npmRes.stdout) as NpmAuditOutput;
      for (const [name, info] of Object.entries(parsed.vulnerabilities ?? {})) {
        const advisory = Array.isArray(info.via)
          ? info.via.find((v) => typeof v === 'object' && v !== null)
          : undefined;
        const titleText =
          typeof advisory === 'object' && advisory?.title
            ? advisory.title
            : `Vulnerable dependency ${name}`;
        const id = crypto
          .createHash('sha256')
          .update(`npm-audit|${name}|${titleText}`)
          .digest('hex')
          .slice(0, 16);

        findings.push({
          id,
          title: `${name}: ${titleText}`,
          severity: mapNpmSeverity(info.severity),
          category: 'dependency',
          confidence: 'high',
          verification: 'static',
          location: {
            file: 'package-lock.json',
            startLine: 1,
            endLine: 1,
            snippet: `"${name}"`,
          },
          evidence: `Reported by npm audit --json (${info.severity ?? 'unknown'} severity)`,
          impact: titleText,
          recommendation: `Update ${name} to a non-vulnerable version.`,
          cwe: typeof advisory === 'object' ? advisory?.cwe : undefined,
          source: 'osv',
        });
      }
    } catch {
      notes.push('npm audit --json produced non-JSON output.');
    }
  }

  return {
    kind: 'deps',
    scannerUsed: 'npm-audit-fallback',
    degraded: true,
    findings,
    notes,
  };
}

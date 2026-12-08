import { getAuthMatrix } from '../analysis/auth-matrix.js';
import { getProjectOverview } from '../detect/index.js';
import { discoverApis } from '../discovery/index.js';
import type { Finding } from '../findings/types.js';
import { redactObject } from '../safety/index.js';
import { loadFindings, writeReportFile } from './store.js';

export type ReportFormat = 'md' | 'json' | 'html' | 'sarif';

export interface GenerateReportOptions {
  format: ReportFormat;
  endpointId?: string;
  outDir?: string;
  writeToDisk?: boolean;
}

export interface GeneratedReport {
  format: ReportFormat;
  content: string;
  writtenPath?: string;
  summary: {
    endpoints: number;
    findings: number;
    needsReviewFindings: number;
  };
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function mapSeverityToSarifLevel(sev: Finding['severity']): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

function buildSarifReport(findings: Finding[]): string {
  const rulesMap = new Map<
    string,
    { id: string; name: string; shortDescription: { text: string }; help: { text: string } }
  >();

  const results = findings.map((f) => {
    const ruleId = `BA-${f.category.toUpperCase()}-${f.id.slice(0, 6)}`;
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        help: { text: `${f.evidence}\n\nRecommendation: ${f.recommendation}` },
      });
    }

    return {
      ruleId,
      level: mapSeverityToSarifLevel(f.severity),
      message: {
        text: `${f.title} (${f.confidence} confidence): ${f.evidence}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: f.location.file,
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine: Math.max(1, f.location.startLine),
              endLine: Math.max(1, f.location.endLine),
              snippet: { text: f.location.snippet },
            },
          },
        },
      ],
      properties: {
        severity: f.severity,
        confidence: f.confidence,
        category: f.category,
        cwe: f.cwe ?? [],
        owasp: f.owasp ?? [],
        source: f.source,
      },
    };
  });

  const sarif = {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'backend-auditor',
            version: '0.1.0',
            informationUri: 'https://github.com/your-org/backend-auditor',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export async function generateReport(
  projectRoot: string,
  options: GenerateReportOptions,
): Promise<GeneratedReport> {
  const overview = await getProjectOverview(projectRoot, { checkScanners: false });
  const discovery = await discoverApis(projectRoot);
  const authMatrix = await getAuthMatrix(projectRoot);
  const allFindings = redactObject(loadFindings(projectRoot));

  const endpoints = options.endpointId
    ? discovery.endpoints.filter((e) => e.id === options.endpointId)
    : discovery.endpoints;
  const matrixEntries = options.endpointId
    ? authMatrix.entries.filter((e) => e.endpointId === options.endpointId)
    : authMatrix.entries;
  const findings = options.endpointId
    ? allFindings.filter((f) => f.endpointId === options.endpointId)
    : allFindings;

  const primaryFindings = findings.filter((f) => f.confidence !== 'low');
  const needsReviewFindings = findings.filter((f) => f.confidence === 'low');

  let content: string;

  if (options.format === 'json') {
    content = JSON.stringify(
      {
        generatedAt: new Date().toISOString(),
        scope: {
          projectName: overview.name,
          projectRoot: overview.root,
          frameworks: overview.frameworks,
          language: overview.language,
          dbLibraries: overview.dbLibraries,
          docFiles: overview.docFiles,
          endpointFilter: options.endpointId ?? null,
        },
        coverageAndLimitations: discovery.limitations,
        inventoryCounts: discovery.counts,
        endpoints,
        authMatrix: matrixEntries,
        findings: primaryFindings,
        needsReviewFindings,
      },
      null,
      2,
    );
  } else if (options.format === 'sarif') {
    content = buildSarifReport(findings);
  } else if (options.format === 'html') {
    const rows = endpoints
      .map(
        (ep) =>
          `<tr><td><code>${escapeHtml(ep.method)}</code></td><td><code>${escapeHtml(ep.path)}</code></td><td>${escapeHtml(ep.status)}</td><td>${escapeHtml(ep.framework)}</td><td><code>${escapeHtml(ep.handler.file)}:${ep.handler.line}</code></td></tr>`,
      )
      .join('\n');

    const authRows = matrixEntries
      .map(
        (a) =>
          `<tr><td><code>${escapeHtml(a.method)} ${escapeHtml(a.path)}</code></td><td><strong>${escapeHtml(a.authStatus)}</strong></td><td>${a.needsReview ? 'Yes' : 'No'}</td><td>${escapeHtml(a.reviewReason ?? '-')}</td></tr>`,
      )
      .join('\n');

    const renderFindingCards = (list: Finding[]) =>
      list.length === 0
        ? '<p>None recorded.</p>'
        : list
            .map(
              (f) => `<div class="card">
  <h3>[${escapeHtml(f.severity.toUpperCase())}] ${escapeHtml(f.title)}</h3>
  <p><strong>Location:</strong> <code>${escapeHtml(f.location.file)}:${f.location.startLine}-${f.location.endLine}</code> | <strong>Confidence:</strong> ${escapeHtml(f.confidence)} | <strong>Source:</strong> ${escapeHtml(f.source)}</p>
  <pre><code>${escapeHtml(f.location.snippet)}</code></pre>
  <p><strong>Evidence:</strong> ${escapeHtml(f.evidence)}</p>
  <p><strong>Impact:</strong> ${escapeHtml(f.impact)}</p>
  <p><strong>Recommendation:</strong> ${escapeHtml(f.recommendation)}</p>
</div>`,
            )
            .join('\n');

    content = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Backend Auditor Report${overview.name ? ` - ${escapeHtml(overview.name)}` : ''}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 1100px; line-height: 1.5; color: #111; padding: 0 1rem; }
  h1, h2 { border-bottom: 1px solid #ddd; padding-bottom: 0.3rem; }
  table { border-collapse: collapse; width: 100%; margin: 1rem 0; font-size: 0.92rem; }
  th, td { border: 1px solid #ddd; padding: 0.5rem; text-align: left; }
  th { background: #f5f5f5; }
  pre { background: #f6f8fa; padding: 0.75rem; overflow-x: auto; border-radius: 4px; }
  .card { border: 1px solid #ddd; border-radius: 6px; padding: 1rem; margin: 1rem 0; }
</style>
</head>
<body>
<h1>Backend Auditor Security &amp; API Coverage Report</h1>
<h2>1. Scope</h2>
<ul>
  <li><strong>Project:</strong> ${escapeHtml(overview.name ?? 'unknown')}</li>
  <li><strong>Frameworks:</strong> ${escapeHtml(overview.frameworks.join(', '))}</li>
  <li><strong>Language:</strong> ${escapeHtml(overview.language)}</li>
  <li><strong>DB Libraries:</strong> ${escapeHtml(overview.dbLibraries.join(', ') || 'none detected')}</li>
</ul>
<h2>2. Coverage and Limitations</h2>
<ul>${discovery.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('') || '<li>No static discovery limitations reported.</li>'}</ul>
<h2>3. API Inventory (${endpoints.length})</h2>
<table><thead><tr><th>Method</th><th>Path</th><th>Status</th><th>Framework</th><th>Handler</th></tr></thead><tbody>${rows}</tbody></table>
<h2>4. Auth Coverage Matrix</h2>
<table><thead><tr><th>Endpoint</th><th>Auth Status</th><th>Needs Review</th><th>Notes</th></tr></thead><tbody>${authRows}</tbody></table>
<h2>5. Verified Findings (${primaryFindings.length})</h2>
${renderFindingCards(primaryFindings)}
<h2>6. Needs Review (Low Confidence) (${needsReviewFindings.length})</h2>
${renderFindingCards(needsReviewFindings)}
</body>
</html>`;
  } else {
    // Markdown
    const lines: string[] = [
      `# Backend Auditor Report${overview.name ? ` — ${overview.name}` : ''}`,
      '',
      '## 1. Scope',
      `- **Frameworks:** ${overview.frameworks.join(', ')}`,
      `- **Language:** ${overview.language}`,
      `- **DB Libraries:** ${overview.dbLibraries.join(', ') || 'none detected'}`,
      `- **Docs:** ${overview.docFiles.join(', ') || 'none detected'}`,
      '',
      '## 2. Coverage and Limitations',
      ...(discovery.limitations.length > 0
        ? discovery.limitations.map((l) => `- ${l}`)
        : ['- All discovered endpoints resolved statically.']),
      '',
      `## 3. API Inventory (${endpoints.length})`,
      '| Method | Path | Status | Framework | Location |',
      '|---|---|---|---|---|',
      ...endpoints.map(
        (ep) =>
          `| ${ep.method} | \`${ep.path}\` | ${ep.status} | ${ep.framework} | \`${ep.handler.file}:${ep.handler.line}\` |`,
      ),
      '',
      '## 4. Auth Coverage Matrix',
      '| Endpoint | Auth Status | Needs Review | Details |',
      '|---|---|---|---|',
      ...matrixEntries.map(
        (a) =>
          `| \`${a.method} ${a.path}\` | **${a.authStatus}** | ${a.needsReview ? 'YES' : 'no'} | ${a.reviewReason ?? '-'} |`,
      ),
      '',
      `## 5. Findings (${primaryFindings.length})`,
      ...(primaryFindings.length === 0
        ? ['_No medium/high-confidence findings recorded._']
        : primaryFindings.flatMap((f) => [
            `### [${f.severity.toUpperCase()}] ${f.title}`,
            `- **File:** \`${f.location.file}:${f.location.startLine}-${f.location.endLine}\``,
            `- **Confidence:** ${f.confidence} | **Category:** ${f.category} | **Source:** ${f.source}`,
            `- **Evidence:** ${f.evidence}`,
            `- **Impact:** ${f.impact}`,
            `- **Recommendation:** ${f.recommendation}`,
            '```',
            f.location.snippet,
            '```',
            '',
          ])),
      `## 6. Needs Review — Low Confidence (${needsReviewFindings.length})`,
      ...(needsReviewFindings.length === 0
        ? ['_None._']
        : needsReviewFindings.flatMap((f) => [
            `### [${f.severity.toUpperCase()}] ${f.title}`,
            `- **File:** \`${f.location.file}:${f.location.startLine}-${f.location.endLine}\``,
            `- **Evidence:** ${f.evidence}`,
            '',
          ])),
      '## 7. Per-API Details',
      ...endpoints.flatMap((ep) => [
        `### \`${ep.method} ${ep.path}\` (\`${ep.id}\`)`,
        `- **Status:** ${ep.status}`,
        `- **Middleware:** ${ep.middlewareChain.map((m) => `${m.name} (${m.kind})`).join(', ') || 'none'}`,
        ...(ep.notes.length > 0 ? [`- **Notes:** ${ep.notes.join('; ')}`] : []),
        '',
      ]),
    ];
    content = lines.join('\n');
  }

  let writtenPath: string | undefined;
  if (options.writeToDisk !== false) {
    const ext = options.format === 'sarif' ? 'sarif.json' : options.format;
    const suffix = options.endpointId ? `-${options.endpointId}` : '';
    writtenPath = writeReportFile(
      projectRoot,
      `audit-report${suffix}.${ext}`,
      content,
      options.outDir,
    );
  }

  return {
    format: options.format,
    content,
    ...(writtenPath ? { writtenPath } : {}),
    summary: {
      endpoints: endpoints.length,
      findings: primaryFindings.length,
      needsReviewFindings: needsReviewFindings.length,
    },
  };
}

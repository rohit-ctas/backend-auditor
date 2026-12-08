import {
  discoverApis,
  generateReport,
  getAuthMatrix,
  getProjectOverview,
  loadFindings,
  type ProjectConfig,
  type ReportFormat,
  writeAuditConfig,
} from '@backend-auditor/core';
import { startStdioMcpServer } from '@backend-auditor/mcp-server';

export const CLI_VERSION = '0.1.0';

export interface ParsedCliArgs {
  command: string;
  root: string;
  format: ReportFormat;
  out?: string;
  endpointId?: string;
  auth?: string[];
}

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  const args = [...argv];
  const command = args[0] && !args[0].startsWith('-') ? (args.shift() as string) : 'help';
  let root = process.cwd();
  let format: ReportFormat = 'md';
  let out: string | undefined;
  let endpointId: string | undefined;
  let auth: string[] | undefined;

  for (let i = 0; i < args.length; i++) {
    const cur = args[i];
    const next = args[i + 1];
    if ((cur === '--root' || cur === '-r') && next) {
      root = next;
      i += 1;
    } else if ((cur === '--format' || cur === '-f') && next) {
      if (next === 'md' || next === 'json' || next === 'html' || next === 'sarif') {
        format = next;
      }
      i += 1;
    } else if ((cur === '--out' || cur === '-o') && next) {
      out = next;
      i += 1;
    } else if (cur === '--endpoint' && next) {
      endpointId = next;
      i += 1;
    } else if (cur === '--auth' && next) {
      auth = next
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      i += 1;
    }
  }

  return { command, root, format, out, endpointId, auth };
}

export async function runInitCommand(root: string, explicitAuth?: string[]): Promise<string> {
  const discovery = await discoverApis(root);
  const inferredAuth = new Set<string>(explicitAuth ?? []);

  for (const ep of discovery.endpoints) {
    for (const mw of ep.middlewareChain) {
      if (mw.kind === 'auth') {
        inferredAuth.add(mw.name);
      }
    }
  }

  const config: ProjectConfig = {
    authMiddleware: Array.from(inferredAuth),
    publicDecorators: ['Public', 'SkipAuth', 'AllowAnonymous'],
    liveVerification: {
      enabled: false,
      allowedBaseUrls: [],
      rateLimitPerMinute: 30,
      requestBudget: 25,
    },
  };

  return writeAuditConfig(root, config);
}

export async function runDoctorCommand(root: string): Promise<{
  nodeVersion: string;
  nodeOk: boolean;
  overview: Awaited<ReturnType<typeof getProjectOverview>>;
}> {
  const major = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
  const overview = await getProjectOverview(root, { checkScanners: true });
  return {
    nodeVersion: process.versions.node,
    nodeOk: major >= 22,
    overview,
  };
}

export async function runStatusCommand(root: string) {
  const overview = await getProjectOverview(root, { checkScanners: false });
  const discovery = await discoverApis(root);
  const auth = await getAuthMatrix(root);
  const findings = loadFindings(root);
  return { overview, discovery, auth, findings };
}

export async function runReportCommand(
  root: string,
  format: ReportFormat,
  outDir?: string,
  endpointId?: string,
) {
  return generateReport(root, { format, outDir, endpointId, writeToDisk: true });
}

export async function runServeCommand(root: string) {
  return startStdioMcpServer(root);
}

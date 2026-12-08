import fs from 'node:fs';
import path from 'node:path';
import type { ProjectConfig } from '../detect/index.js';
import type { Finding } from '../findings/types.js';
import { createFsJail, redactObject, SafetyError } from '../safety/index.js';

const AUDIT_DIR_NAME = '.backend-auditor';

function resolveAuditDir(projectRoot: string): string {
  const jail = createFsJail(projectRoot);
  return path.join(jail.root, AUDIT_DIR_NAME);
}

function assertSafeOutDir(projectRoot: string, outDir: string): string {
  const jail = createFsJail(projectRoot);
  const resolvedOut = path.resolve(outDir);
  const rel = path.relative(jail.root, resolvedOut);
  const isInsideProject = !rel.startsWith('..') && !path.isAbsolute(rel);

  if (isInsideProject) {
    const firstSeg = rel.split(path.sep)[0];
    if (firstSeg !== AUDIT_DIR_NAME) {
      throw new SafetyError(
        'WRITE_OUTSIDE_STORE',
        `Writing inside project directory '${rel}' is forbidden; only '${AUDIT_DIR_NAME}/' or an external --out directory is permitted.`,
      );
    }
  }
  return resolvedOut;
}

export function ensureAuditStoreDir(projectRoot: string): string {
  const dir = resolveAuditDir(projectRoot);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function writeAuditConfig(projectRoot: string, config: ProjectConfig): string {
  const dir = ensureAuditStoreDir(projectRoot);
  const cfgPath = path.join(dir, 'backend-auditor.config.json');
  fs.writeFileSync(cfgPath, `${JSON.stringify(config, null, 2)}\n`, 'utf8');
  return cfgPath;
}

export function appendAuditLog(
  projectRoot: string,
  entry: { tool: string; timestamp: string; summary?: string },
): void {
  const dir = ensureAuditStoreDir(projectRoot);
  const logPath = path.join(dir, 'audit.log.jsonl');
  const clean = redactObject(entry);
  fs.appendFileSync(logPath, `${JSON.stringify(clean)}\n`, 'utf8');
}

export function loadFindings(projectRoot: string): Finding[] {
  const dir = resolveAuditDir(projectRoot);
  const filePath = path.join(dir, 'findings.json');
  if (!fs.existsSync(filePath)) return [];
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as Finding[]) : [];
  } catch {
    return [];
  }
}

function dedupeAndMergeFindings(existing: Finding[], incoming: Finding[]): Finding[] {
  const map = new Map<string, Finding>();
  for (const f of existing) {
    map.set(f.id, f);
  }
  for (const f of incoming) {
    map.set(f.id, redactObject(f));
  }
  return Array.from(map.values());
}

export function saveFinding(projectRoot: string, finding: Finding): Finding[] {
  const dir = ensureAuditStoreDir(projectRoot);
  const existing = loadFindings(projectRoot);
  const merged = dedupeAndMergeFindings(existing, [finding]);
  fs.writeFileSync(path.join(dir, 'findings.json'), `${JSON.stringify(merged, null, 2)}\n`, 'utf8');
  return merged;
}

export function saveFindingsBatch(projectRoot: string, findings: Finding[]): Finding[] {
  const dir = ensureAuditStoreDir(projectRoot);
  const existing = loadFindings(projectRoot);
  const merged = dedupeAndMergeFindings(existing, findings);
  fs.writeFileSync(path.join(dir, 'findings.json'), `${JSON.stringify(merged, null, 2)}\n`, 'utf8');
  return merged;
}

export function writeReportFile(
  projectRoot: string,
  filename: string,
  content: string,
  customOutDir?: string,
): string {
  const safeName = path.basename(filename);
  const targetDir = customOutDir
    ? assertSafeOutDir(projectRoot, customOutDir)
    : path.join(ensureAuditStoreDir(projectRoot), 'reports');
  fs.mkdirSync(targetDir, { recursive: true });
  const fullPath = path.join(targetDir, safeName);
  fs.writeFileSync(fullPath, content, 'utf8');
  return fullPath;
}

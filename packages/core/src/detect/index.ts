import {
  type AllowedBinary,
  checkScannerAvailable,
  createFsJail,
  listJailedFiles,
  readJailedSourceInternal,
} from '../safety/index.js';

export type DetectedFramework = 'express' | 'nestjs' | 'fastify' | 'unknown';
export type DetectedLanguage = 'typescript' | 'javascript' | 'mixed';

export interface ProjectConfig {
  authMiddleware?: string[];
  publicDecorators?: string[];
  liveVerification?: {
    enabled?: boolean;
    allowedBaseUrls?: string[];
    rateLimitPerMinute?: number;
    requestBudget?: number;
    headers?: Record<string, string>;
  };
}

export interface ProjectOverview {
  root: string;
  name?: string;
  frameworks: DetectedFramework[];
  language: DetectedLanguage;
  dbLibraries: string[];
  docFiles: string[];
  envFiles: string[];
  sourceFileCount: number;
  configFound: boolean;
  configPath?: string;
  config: ProjectConfig;
  scanners: Record<AllowedBinary, { available: boolean; version?: string }>;
}

const KNOWN_DB_LIBS = [
  'prisma',
  '@prisma/client',
  'typeorm',
  'mongoose',
  'sequelize',
  'knex',
  'drizzle-orm',
  'pg',
  'mysql2',
  'sqlite3',
  'better-sqlite3',
  'mongodb',
  '@supabase/supabase-js',
  'redis',
  'ioredis',
];

function collectDepsFromPackageJson(content: string): {
  name?: string;
  deps: Set<string>;
} {
  try {
    const parsed = JSON.parse(content) as {
      name?: string;
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const deps = new Set<string>([
      ...Object.keys(parsed.dependencies ?? {}),
      ...Object.keys(parsed.devDependencies ?? {}),
    ]);
    return { name: parsed.name, deps };
  } catch {
    return { deps: new Set<string>() };
  }
}

export function loadProjectConfig(projectRoot: string): {
  found: boolean;
  path?: string;
  config: ProjectConfig;
} {
  const jail = createFsJail(projectRoot);
  const candidates = [
    '.backend-auditor/backend-auditor.config.json',
    'backend-auditor.config.json',
  ];
  // Note: .backend-auditor is excluded from listJailedFiles, so check via resolveInsideRoot safely
  for (const rel of candidates) {
    try {
      const { content } = readJailedSourceInternal(jail, rel);
      const parsed = JSON.parse(content) as ProjectConfig;
      return { found: true, path: rel, config: parsed };
    } catch {
      // ignore missing/invalid config
    }
  }
  return { found: false, config: {} };
}

export async function getProjectOverview(
  projectRoot: string,
  opts?: { checkScanners?: boolean },
): Promise<ProjectOverview> {
  const jail = createFsJail(projectRoot);
  const allFiles = listJailedFiles(jail, { includeEnvFiles: true });

  const pkgFiles = allFiles.filter((f) => f === 'package.json' || f.endsWith('/package.json'));
  const allDeps = new Set<string>();
  let projectName: string | undefined;

  for (const pkgFile of pkgFiles) {
    try {
      const { content } = readJailedSourceInternal(jail, pkgFile);
      const { name, deps } = collectDepsFromPackageJson(content);
      if (pkgFile === 'package.json' && name) projectName = name;
      for (const d of deps) allDeps.add(d);
    } catch {
      // skip unreadable package.json
    }
  }

  const frameworks: DetectedFramework[] = [];
  if (allDeps.has('@nestjs/core') || allDeps.has('@nestjs/common')) {
    frameworks.push('nestjs');
  }
  if (allDeps.has('express')) {
    frameworks.push('express');
  }
  if (allDeps.has('fastify')) {
    frameworks.push('fastify');
  }
  if (frameworks.length === 0) {
    frameworks.push('unknown');
  }

  const tsFiles = allFiles.filter((f) => /\.(ts|mts|cts)$/.test(f) && !f.endsWith('.d.ts'));
  const jsFiles = allFiles.filter((f) => /\.(js|mjs|cjs)$/.test(f));

  let language: DetectedLanguage = 'javascript';
  if (tsFiles.length > 0 && jsFiles.length > 0) {
    language = 'mixed';
  } else if (tsFiles.length > 0 || allFiles.includes('tsconfig.json')) {
    language = 'typescript';
  }

  const dbLibraries = KNOWN_DB_LIBS.filter((lib) => allDeps.has(lib));

  const docFiles = allFiles.filter((f) => {
    const lower = f.toLowerCase();
    return (
      /(?:^|\/)(?:openapi|swagger)(?:[-_.].+)?\.(?:ya?ml|json)$/.test(lower) ||
      lower.endsWith('.openapi.yaml') ||
      lower.endsWith('.openapi.yml') ||
      lower.endsWith('.openapi.json')
    );
  });

  const envFiles = allFiles.filter((f) => {
    const base = f.split('/').pop() ?? '';
    return base === '.env' || base.startsWith('.env.');
  });

  const cfg = loadProjectConfig(projectRoot);

  const shouldCheckScanners = opts?.checkScanners ?? true;
  const scanners: Record<AllowedBinary, { available: boolean; version?: string }> =
    shouldCheckScanners
      ? {
          semgrep: await checkScannerAvailable('semgrep', jail.root),
          'osv-scanner': await checkScannerAvailable('osv-scanner', jail.root),
          gitleaks: await checkScannerAvailable('gitleaks', jail.root),
          npm: await checkScannerAvailable('npm', jail.root),
        }
      : {
          semgrep: { available: false },
          'osv-scanner': { available: false },
          gitleaks: { available: false },
          npm: { available: false },
        };

  return {
    root: jail.root,
    name: projectName,
    frameworks,
    language,
    dbLibraries,
    docFiles,
    envFiles,
    sourceFileCount: tsFiles.length + jsFiles.length,
    configFound: cfg.found,
    configPath: cfg.path,
    config: cfg.config,
    scanners,
  };
}

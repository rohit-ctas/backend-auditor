import crypto from 'node:crypto';
import path from 'node:path';
import { type Node, Project, ScriptTarget, type SourceFile, SyntaxKind } from 'ts-morph';
import { type FsJail, listJailedFiles, readJailedSourceInternal } from '../safety/index.js';
import type { MiddlewareKind, MiddlewareRef } from './types.js';

export function createJailedTsMorphProject(jail: FsJail): {
  project: Project;
  sourceFiles: SourceFile[];
} {
  const project = new Project({
    useInMemoryFileSystem: true,
    compilerOptions: {
      allowJs: true,
      target: ScriptTarget.ES2023,
    },
  });

  const relPaths = listJailedFiles(jail, {
    extensions: ['.ts', '.mts', '.cts', '.js', '.mjs', '.cjs'],
  });

  const sourceFiles: SourceFile[] = [];
  for (const rel of relPaths) {
    try {
      const { content } = readJailedSourceInternal(jail, rel);
      const sf = project.createSourceFile(`/${rel}`, content, { overwrite: true });
      sourceFiles.push(sf);
    } catch {
      // skip unreadable files
    }
  }

  return { project, sourceFiles };
}

export function sfRelPath(sf: SourceFile): string {
  const p = sf.getFilePath();
  return p.startsWith('/') ? p.slice(1) : p;
}

export function normalizeRoutePath(...segments: string[]): string {
  const combined = segments
    .filter((s) => s !== undefined && s !== '')
    .join('/')
    .replace(/\/+/g, '/');
  if (!combined) return '/';
  let normalized = combined.startsWith('/') ? combined : `/${combined}`;
  if (normalized.length > 1 && normalized.endsWith('/')) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

export function normalizePathForOpenApiMatch(routePath: string): string {
  return normalizeRoutePath(routePath).replace(/\{([^}]+)\}/g, ':$1');
}

export function computeEndpointId(
  method: string,
  routePath: string,
  file: string,
  line: number,
): string {
  const raw = `${method.toUpperCase()}|${normalizeRoutePath(routePath)}|${file}|${line}`;
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16);
}

const DEFAULT_AUTH_HINTS = [
  'auth',
  'jwt',
  'session',
  'passport',
  'protect',
  'verifytoken',
  'verifyjwt',
  'requirelogin',
  'requireuser',
  'requireadmin',
  'requireauth',
  'authenticate',
  'isauthenticated',
  'ensureauth',
  'authguard',
  'jwtauthguard',
  'rolesguard',
  'rbac',
  'acl',
  'guard',
];

const VALIDATION_HINTS = ['validate', 'zod', 'joi', 'yup', 'celebrate', 'schema', 'dto', 'pipe'];
const RATELIMIT_HINTS = ['ratelimit', 'limiter', 'throttle', 'slowdown'];
const CORS_HINTS = ['cors'];

export function classifyMiddlewareName(
  name: string,
  configuredAuthNames: string[] = [],
): MiddlewareKind {
  const lower = name.toLowerCase();
  for (const cfg of configuredAuthNames) {
    if (lower === cfg.toLowerCase() || lower.includes(cfg.toLowerCase())) {
      return 'auth';
    }
  }
  if (DEFAULT_AUTH_HINTS.some((h) => lower.includes(h))) return 'auth';
  if (VALIDATION_HINTS.some((h) => lower.includes(h))) return 'validation';
  if (RATELIMIT_HINTS.some((h) => lower.includes(h))) return 'ratelimit';
  if (CORS_HINTS.some((h) => lower.includes(h))) return 'cors';
  if (
    lower === 'express.json' ||
    lower === 'json' ||
    lower === 'urlencoded' ||
    lower === 'morgan' ||
    lower === 'helmet'
  ) {
    return 'other';
  }
  return 'unknown';
}

export function makeMiddlewareRef(
  name: string,
  file?: string,
  line?: number,
  configuredAuthNames: string[] = [],
): MiddlewareRef {
  return {
    name,
    ...(file ? { file } : {}),
    ...(line !== undefined ? { line } : {}),
    kind: classifyMiddlewareName(name, configuredAuthNames),
  };
}

export function extractStringLiteral(node: Node | undefined): string | null {
  if (!node) return null;
  if (
    node.isKind(SyntaxKind.StringLiteral) ||
    node.isKind(SyntaxKind.NoSubstitutionTemplateLiteral)
  ) {
    return node.getLiteralValue();
  }
  return null;
}

export function resolveImportFile(
  currentFileRel: string,
  moduleSpecifier: string,
  sourceFilesByPath: Map<string, SourceFile>,
): SourceFile | undefined {
  if (!moduleSpecifier.startsWith('.')) return undefined;
  const dir = path.posix.dirname(currentFileRel);
  const rawJoined = path.posix.normalize(path.posix.join(dir, moduleSpecifier));
  const stripped = rawJoined.replace(/\.(?:js|mjs|cjs|ts|mts|cts)$/, '');

  const candidates = [
    rawJoined,
    `${stripped}.ts`,
    `${stripped}.js`,
    `${stripped}.mts`,
    `${stripped}.mjs`,
    `${stripped}/index.ts`,
    `${stripped}/index.js`,
  ];

  for (const cand of candidates) {
    const found = sourceFilesByPath.get(cand);
    if (found) return found;
  }
  return undefined;
}

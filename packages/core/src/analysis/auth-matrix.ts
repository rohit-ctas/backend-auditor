import { discoverApis, type Endpoint, type MiddlewareRef } from '../discovery/index.js';
import { createFsJail, readJailedSourceInternal } from '../safety/index.js';

export type AuthCoverageStatus = 'protected' | 'public' | 'unknown';

export interface OwnershipIndicator {
  checked: boolean;
  suspectedBola: boolean;
  confidence: 'medium';
  reason: string;
}

export interface AuthMatrixEntry {
  endpointId: string;
  method: string;
  path: string;
  framework: Endpoint['framework'];
  discoveryStatus: Endpoint['status'];
  authStatus: AuthCoverageStatus;
  authEvidence: MiddlewareRef[];
  allMiddleware: MiddlewareRef[];
  needsReview: boolean;
  reviewReason?: string;
  ownershipIndicator?: OwnershipIndicator;
  handler: Endpoint['handler'];
}

export interface AuthMatrixResult {
  projectRoot: string;
  entries: AuthMatrixEntry[];
  summary: {
    total: number;
    protected: number;
    public: number;
    unknown: number;
    needsReview: number;
    suspectedBola: number;
  };
}

const PUBLIC_CONVENTION_REGEX =
  /^\/(?:health|healthz|ready|readyz|livez|ping|metrics|docs|swagger|openapi|login|signin|register|signup|auth\/login|auth\/register|auth\/refresh|api\/(?:health|login|register|auth\/login|auth\/register|.*\/register|public\/.*)|.*\/public\/.*)$/i;

const SENSITIVE_OR_ADMIN_PATH_REGEX =
  /\/(?:admin|internal|billing|payment|payments|purge|delete|export|users|accounts|orders|roles|permissions|settings)(?:\/|$)/i;

const PARAM_ID_REGEX =
  /\/:(?:id|userId|accountId|orderId|itemId|docId|recordId)\b|\{(?:id|userId|accountId|orderId)\}/i;

const DB_LOOKUP_REGEX =
  /\.(?:findUnique|findFirst|findById|findByPk|findOne|find|update|updateOne|delete|deleteOne|destroy|remove)\s*\(|\b(?:SELECT|UPDATE|DELETE)\b/i;

const USER_OWNERSHIP_REGEX =
  /\b(?:req\.user|request\.user|ctx\.user|currentUser|session\.user|user\.id|userId\s*===|!==\s*req\.user|req\.auth)\b/;

function extractHandlerSlice(
  fileCache: Map<string, string[]>,
  jailRoot: string,
  file: string,
  startLine: number,
  endLine?: number,
): string {
  if (file === 'openapi.yaml' || file === 'openapi.json' || file === 'runtime-observer') {
    return '';
  }
  let lines = fileCache.get(file);
  if (!lines) {
    try {
      const jail = createFsJail(jailRoot);
      const { content } = readJailedSourceInternal(jail, file);
      lines = content.split(/\r?\n/);
      fileCache.set(file, lines);
    } catch {
      return '';
    }
  }
  const from = Math.max(0, startLine - 1);
  const to = Math.min(lines.length, endLine ?? startLine + 40);
  return lines.slice(from, to).join('\n');
}

function analyzeOwnership(ep: Endpoint, handlerCode: string): OwnershipIndicator | undefined {
  if (!PARAM_ID_REGEX.test(ep.path)) return undefined;
  if (!handlerCode) return undefined;

  const hasDbLookup = DB_LOOKUP_REGEX.test(handlerCode);
  if (!hasDbLookup) return undefined;

  const hasUserCompare = USER_OWNERSHIP_REGEX.test(handlerCode);
  if (!hasUserCompare) {
    return {
      checked: true,
      suspectedBola: true,
      confidence: 'medium',
      reason:
        'Route accepts an :id parameter and performs a database operation without an obvious comparison to the authenticated user (BOLA/IDOR candidate — read handler to verify).',
    };
  }

  return {
    checked: true,
    suspectedBola: false,
    confidence: 'medium',
    reason: 'Authenticated user reference detected alongside parameterized database lookup.',
  };
}

export async function getAuthMatrix(
  projectRoot: string,
  filter?: { authStatus?: AuthCoverageStatus; onlyNeedsReview?: boolean },
): Promise<AuthMatrixResult> {
  const discovery = await discoverApis(projectRoot);
  const fileCache = new Map<string, string[]>();

  const entries: AuthMatrixEntry[] = discovery.endpoints.map((ep) => {
    const authEvidence = ep.middlewareChain.filter((m) => m.kind === 'auth');
    let authStatus: AuthCoverageStatus = 'unknown';

    if (authEvidence.length > 0 && !ep.publicDecorator) {
      authStatus = 'protected';
    } else if (ep.publicDecorator || PUBLIC_CONVENTION_REGEX.test(ep.path)) {
      authStatus = 'public';
    } else {
      authStatus = 'unknown';
    }

    const isWriteMethod = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(ep.method);
    const isSensitivePath = SENSITIVE_OR_ADMIN_PATH_REGEX.test(ep.path);
    const isUnresolved =
      ep.status === 'unresolved_dynamic' ||
      ep.status === 'static_partial' ||
      ep.status === 'documented_only';

    let needsReview = false;
    const reasons: string[] = [];

    if (
      authStatus !== 'protected' &&
      (isSensitivePath || isWriteMethod) &&
      !PUBLIC_CONVENTION_REGEX.test(ep.path)
    ) {
      needsReview = true;
      reasons.push(
        `Sensitive or mutating endpoint (${ep.method} ${ep.path}) has authStatus='${authStatus}'`,
      );
    }
    if (isUnresolved) {
      needsReview = true;
      reasons.push(`Endpoint discovery status is '${ep.status}'`);
    }

    const handlerCode = extractHandlerSlice(
      fileCache,
      discovery.projectRoot,
      ep.handler.file,
      ep.handler.line,
      ep.handler.endLine,
    );
    const ownershipIndicator = analyzeOwnership(ep, handlerCode);
    if (ownershipIndicator?.suspectedBola) {
      needsReview = true;
      reasons.push(ownershipIndicator.reason);
    }

    return {
      endpointId: ep.id,
      method: ep.method,
      path: ep.path,
      framework: ep.framework,
      discoveryStatus: ep.status,
      authStatus,
      authEvidence,
      allMiddleware: ep.middlewareChain,
      needsReview,
      ...(reasons.length > 0 ? { reviewReason: reasons.join('; ') } : {}),
      ...(ownershipIndicator ? { ownershipIndicator } : {}),
      handler: ep.handler,
    };
  });

  const summary = {
    total: entries.length,
    protected: entries.filter((e) => e.authStatus === 'protected').length,
    public: entries.filter((e) => e.authStatus === 'public').length,
    unknown: entries.filter((e) => e.authStatus === 'unknown').length,
    needsReview: entries.filter((e) => e.needsReview).length,
    suspectedBola: entries.filter((e) => e.ownershipIndicator?.suspectedBola).length,
  };

  let filtered = entries;
  if (filter?.authStatus) {
    filtered = filtered.filter((e) => e.authStatus === filter.authStatus);
  }
  if (filter?.onlyNeedsReview) {
    filtered = filtered.filter((e) => e.needsReview);
  }

  return {
    projectRoot: discovery.projectRoot,
    entries: filtered,
    summary,
  };
}

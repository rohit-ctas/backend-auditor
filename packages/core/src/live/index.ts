import { loadProjectConfig } from '../detect/index.js';
import { discoverApis } from '../discovery/index.js';
import {
  createFsJail,
  readJailedSourceInternal,
  redactObject,
  redactSecrets,
} from '../safety/index.js';

const ALLOWED_LIVE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

const WRITE_CALL_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'ORM/DB mutation call',
    regex:
      /\.\s*(?:create|createMany|update|updateMany|upsert|delete|deleteMany|destroy|save|insert|insertMany|remove|findOneAndUpdate|findByIdAndUpdate|findOneAndDelete|bulkWrite)\s*\(/,
  },
  {
    label: 'Raw SQL mutation statement',
    regex:
      /\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|TRUNCATE\s+)\b/i,
  },
  {
    label: 'Outbound HTTP call',
    regex:
      /\b(?:fetch|got)\s*\(|\baxios\.\s*(?:get|post|put|patch|delete|request)\b|\bhttps?\.\s*request\b/,
  },
  {
    label: 'Queue/event publish call',
    regex: /\.\s*(?:publish|sendToQueue|enqueue|produce|emitEvent)\s*\(/,
  },
];

export interface LiveVerifyRequest {
  endpointId: string;
  baseUrl: string;
  pathParams?: Record<string, string>;
  queryParams?: Record<string, string>;
}

export interface LiveVerifyResult {
  executed: boolean;
  endpointId: string;
  method: string;
  url?: string;
  skippedReason?: string;
  statusCode?: number;
  headers?: Record<string, string>;
  bodyPreview?: string;
  redirectLocation?: string;
  budgetRemaining?: number;
}

const sessionRequestCounts = new Map<
  string,
  { count: number; windowStart: number; total: number }
>();

function detectWriteCallsInHandler(
  projectRoot: string,
  file: string,
  startLine: number,
  endLine?: number,
): string | null {
  if (file === 'openapi.yaml' || file === 'openapi.json' || file === 'runtime-observer') {
    return 'Handler source file is not statically verifiable (documented/runtime-only).';
  }
  try {
    const jail = createFsJail(projectRoot);
    const { content } = readJailedSourceInternal(jail, file);
    const lines = content.split(/\r?\n/);
    const slice = lines.slice(Math.max(0, startLine - 1), endLine ?? startLine + 50).join('\n');
    for (const pat of WRITE_CALL_PATTERNS) {
      if (pat.regex.test(slice)) {
        return `Static write-call guard blocked live request: detected ${pat.label} in handler ${file}:${startLine}.`;
      }
    }
    return null;
  } catch {
    return 'Could not read handler source to verify read-only eligibility.';
  }
}

function isProductionLikeHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower === '127.0.0.1' || lower === '::1') return false;
  return /(?:^|\.)prod(?:uction)?(?:\.|$)|^api\.(?!.*(?:staging|dev|test|qa|sandbox))/i.test(lower);
}

export async function verifyEndpointLive(
  projectRoot: string,
  req: LiveVerifyRequest,
): Promise<LiveVerifyResult> {
  const { config } = loadProjectConfig(projectRoot);
  const liveCfg = config.liveVerification;

  if (!liveCfg?.enabled) {
    return {
      executed: false,
      endpointId: req.endpointId,
      method: 'UNKNOWN',
      skippedReason:
        'Live endpoint verification is disabled by default. Enable liveVerification.enabled and allowedBaseUrls in .backend-auditor/backend-auditor.config.json for staging environments.',
    };
  }

  const allowedUrls = liveCfg.allowedBaseUrls ?? [];
  if (allowedUrls.length === 0) {
    return {
      executed: false,
      endpointId: req.endpointId,
      method: 'UNKNOWN',
      skippedReason: 'No allowedBaseUrls configured for live verification.',
    };
  }

  let parsedBase: URL;
  try {
    parsedBase = new URL(req.baseUrl);
  } catch {
    return {
      executed: false,
      endpointId: req.endpointId,
      method: 'UNKNOWN',
      skippedReason: `Invalid baseUrl: ${req.baseUrl}`,
    };
  }

  if (isProductionLikeHost(parsedBase.hostname)) {
    return {
      executed: false,
      endpointId: req.endpointId,
      method: 'UNKNOWN',
      skippedReason: `Refused production-looking host '${parsedBase.hostname}'. Live verification is staging-only.`,
    };
  }

  const normalizedOrigin = parsedBase.origin;
  const originAllowed = allowedUrls.some((u) => {
    try {
      return new URL(u).origin === normalizedOrigin;
    } catch {
      return false;
    }
  });
  if (!originAllowed) {
    return {
      executed: false,
      endpointId: req.endpointId,
      method: 'UNKNOWN',
      skippedReason: `Origin '${normalizedOrigin}' is not in liveVerification.allowedBaseUrls.`,
    };
  }

  const discovery = await discoverApis(projectRoot);
  const ep = discovery.endpoints.find((e) => e.id === req.endpointId);
  if (!ep) {
    return {
      executed: false,
      endpointId: req.endpointId,
      method: 'UNKNOWN',
      skippedReason: `Endpoint '${req.endpointId}' not found in project inventory.`,
    };
  }

  if (!ALLOWED_LIVE_METHODS.has(ep.method.toUpperCase())) {
    return {
      executed: false,
      endpointId: ep.id,
      method: ep.method,
      skippedReason: `HTTP method guard blocked '${ep.method}'. Only GET, HEAD, and OPTIONS are ever sent live; POST/PUT/PATCH/DELETE are static-only.`,
    };
  }

  if (ep.status === 'unresolved_dynamic' || ep.status === 'static_partial') {
    return {
      executed: false,
      endpointId: ep.id,
      method: ep.method,
      skippedReason: `Endpoint path '${ep.path}' is not fully resolved (${ep.status}).`,
    };
  }

  const writeReason = detectWriteCallsInHandler(
    projectRoot,
    ep.handler.file,
    ep.handler.line,
    ep.handler.endLine,
  );
  if (writeReason) {
    return {
      executed: false,
      endpointId: ep.id,
      method: ep.method,
      skippedReason: writeReason,
    };
  }

  // Enforce request budget & rate limit
  const budget = liveCfg.requestBudget ?? 25;
  const rateLimit = liveCfg.rateLimitPerMinute ?? 30;
  const now = Date.now();
  const state = sessionRequestCounts.get(projectRoot) ?? {
    count: 0,
    windowStart: now,
    total: 0,
  };
  if (now - state.windowStart > 60_000) {
    state.count = 0;
    state.windowStart = now;
  }
  if (state.total >= budget) {
    return {
      executed: false,
      endpointId: ep.id,
      method: ep.method,
      skippedReason: `Live request budget exhausted (${budget} requests).`,
      budgetRemaining: 0,
    };
  }
  if (state.count >= rateLimit) {
    return {
      executed: false,
      endpointId: ep.id,
      method: ep.method,
      skippedReason: `Live rate limit reached (${rateLimit} requests/minute).`,
      budgetRemaining: budget - state.total,
    };
  }

  // Build URL with substituted path params
  let targetPath = ep.path;
  for (const [k, v] of Object.entries(req.pathParams ?? {})) {
    targetPath = targetPath.replace(`:${k}`, encodeURIComponent(v));
    targetPath = targetPath.replace(`{${k}}`, encodeURIComponent(v));
  }
  if (/[:{}]/.test(targetPath)) {
    return {
      executed: false,
      endpointId: ep.id,
      method: ep.method,
      skippedReason: `Missing pathParams for route parameters in '${targetPath}'.`,
    };
  }

  const finalUrl = new URL(targetPath, normalizedOrigin);
  for (const [k, v] of Object.entries(req.queryParams ?? {})) {
    finalUrl.searchParams.set(k, v);
  }

  state.count += 1;
  state.total += 1;
  sessionRequestCounts.set(projectRoot, state);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);

  try {
    const resp = await fetch(finalUrl.toString(), {
      method: ep.method.toUpperCase(),
      headers: liveCfg.headers ?? {},
      redirect: 'manual',
      signal: controller.signal,
    });

    const headersObj: Record<string, string> = {};
    resp.headers.forEach((v, k) => {
      headersObj[k] = redactSecrets(v);
    });

    const rawBody = await resp.text();
    const preview = redactSecrets(rawBody.slice(0, 2000));

    return redactObject({
      executed: true,
      endpointId: ep.id,
      method: ep.method,
      url: finalUrl.toString(),
      statusCode: resp.status,
      headers: headersObj,
      bodyPreview: preview,
      ...(resp.headers.get('location')
        ? { redirectLocation: resp.headers.get('location') ?? undefined }
        : {}),
      budgetRemaining: budget - state.total,
    });
  } catch (err) {
    return {
      executed: false,
      endpointId: ep.id,
      method: ep.method,
      url: finalUrl.toString(),
      skippedReason: `Live request failed: ${err instanceof Error ? err.message : String(err)}`,
      budgetRemaining: budget - state.total,
    };
  } finally {
    clearTimeout(timer);
  }
}

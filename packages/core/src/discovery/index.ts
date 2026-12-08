import { getProjectOverview } from '../detect/index.js';
import { createFsJail, readJailedSourceInternal } from '../safety/index.js';
import { extractExpressEndpoints } from './express.js';
import { extractFastifyEndpoints } from './fastify.js';
import { extractNestEndpoints } from './nest.js';
import { parseOpenApiDocs, reconcileOpenApi } from './openapi.js';
import type { DiscoveryResult, Endpoint, EndpointStatus } from './types.js';
import {
  computeEndpointId,
  createJailedTsMorphProject,
  normalizePathForOpenApiMatch,
  normalizeRoutePath,
} from './utils.js';

export * from './express.js';
export * from './fastify.js';
export * from './nest.js';
export * from './openapi.js';
export * from './types.js';
export * from './utils.js';

export interface RuntimeRouteRecord {
  method: string;
  path: string;
  framework: 'express' | 'nestjs' | 'fastify' | 'unknown';
}

function loadRuntimeRoutesIfPresent(projectRoot: string): RuntimeRouteRecord[] {
  try {
    const jail = createFsJail(projectRoot);
    const { content } = readJailedSourceInternal(jail, '.backend-auditor/runtime-routes.json');
    const parsed = JSON.parse(content) as { routes?: RuntimeRouteRecord[] };
    return Array.isArray(parsed.routes) ? parsed.routes : [];
  } catch {
    return [];
  }
}

export async function discoverApis(projectRoot: string): Promise<DiscoveryResult> {
  const overview = await getProjectOverview(projectRoot, { checkScanners: false });
  const jail = createFsJail(projectRoot);
  const { sourceFiles } = createJailedTsMorphProject(jail);

  const authNames = overview.config.authMiddleware ?? [];
  const publicDecs = overview.config.publicDecorators ?? [];

  const discovered: Endpoint[] = [];

  if (overview.frameworks.includes('express') || overview.frameworks.includes('unknown')) {
    discovered.push(...extractExpressEndpoints(sourceFiles, authNames));
  }
  if (overview.frameworks.includes('nestjs') || overview.frameworks.includes('unknown')) {
    discovered.push(...extractNestEndpoints(sourceFiles, authNames, publicDecs));
  }
  if (overview.frameworks.includes('fastify') || overview.frameworks.includes('unknown')) {
    discovered.push(...extractFastifyEndpoints(sourceFiles, authNames));
  }

  // Merge runtime observed routes if present (M8)
  const runtimeRoutes = loadRuntimeRoutesIfPresent(projectRoot);
  for (const rt of runtimeRoutes) {
    const normRtPath = normalizePathForOpenApiMatch(rt.path);
    const rtMethod = rt.method.toUpperCase();
    const match = discovered.find(
      (ep) =>
        (ep.method === rtMethod || ep.method === 'ALL') &&
        normalizePathForOpenApiMatch(ep.path) === normRtPath,
    );
    if (match) {
      match.status = 'confirmed_runtime';
      match.notes.push('Confirmed at runtime via route table observer');
    } else {
      discovered.push({
        id: computeEndpointId(rtMethod, normalizeRoutePath(rt.path), 'runtime-observer', 1),
        method: rtMethod,
        path: normalizeRoutePath(rt.path),
        status: 'confirmed_runtime',
        framework: rt.framework,
        handler: { file: 'runtime-observer', line: 1 },
        middlewareChain: [],
        notes: ['Observed only at runtime; no matching static route was resolved'],
      });
    }
  }

  // Reconcile OpenAPI docs
  const openApiRoutes = parseOpenApiDocs(jail, overview.docFiles);
  const endpoints = reconcileOpenApi(discovered, openApiRoutes);

  endpoints.sort((a, b) => {
    if (a.path !== b.path) return a.path.localeCompare(b.path);
    if (a.method !== b.method) return a.method.localeCompare(b.method);
    return a.handler.file.localeCompare(b.handler.file);
  });

  const byStatus: Record<EndpointStatus, number> = {
    confirmed_runtime: 0,
    static_resolved: 0,
    static_partial: 0,
    documented_only: 0,
    unresolved_dynamic: 0,
  };
  const byMethod: Record<string, number> = {};

  for (const ep of endpoints) {
    byStatus[ep.status] += 1;
    byMethod[ep.method] = (byMethod[ep.method] ?? 0) + 1;
  }

  const limitations: string[] = [];
  if (byStatus.unresolved_dynamic > 0) {
    limitations.push(
      `${byStatus.unresolved_dynamic} endpoint(s) use dynamic route expressions that could not be statically resolved.`,
    );
  }
  if (byStatus.static_partial > 0) {
    limitations.push(
      `${byStatus.static_partial} endpoint(s) have partial path or mount prefix resolution.`,
    );
  }
  if (byStatus.documented_only > 0) {
    limitations.push(
      `${byStatus.documented_only} endpoint(s) appear in OpenAPI docs without matching source code handlers.`,
    );
  }
  if (byStatus.confirmed_runtime === 0) {
    limitations.push(
      'Runtime route observation was not run; routes are statically inferred unless runtime hook is enabled.',
    );
  }

  return {
    projectRoot: jail.root,
    frameworks: overview.frameworks,
    endpoints,
    counts: {
      total: endpoints.length,
      byStatus,
      byMethod,
    },
    limitations,
  };
}

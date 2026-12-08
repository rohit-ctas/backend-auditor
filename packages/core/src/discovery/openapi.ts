import { parse as parseYaml } from 'yaml';
import { type FsJail, readJailedSourceInternal } from '../safety/index.js';
import type { Endpoint } from './types.js';
import { computeEndpointId, normalizePathForOpenApiMatch, normalizeRoutePath } from './utils.js';

export interface OpenApiRoute {
  method: string;
  path: string;
  normalizedPath: string;
  specFile: string;
  summary?: string;
}

const OPENAPI_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head']);

export function parseOpenApiDocs(jail: FsJail, docFiles: string[]): OpenApiRoute[] {
  const routes: OpenApiRoute[] = [];

  for (const file of docFiles) {
    try {
      const { content } = readJailedSourceInternal(jail, file);
      const parsed = file.endsWith('.json')
        ? (JSON.parse(content) as Record<string, unknown>)
        : (parseYaml(content) as Record<string, unknown>);

      if (!parsed || typeof parsed !== 'object') continue;
      const pathsObj = parsed.paths;
      if (!pathsObj || typeof pathsObj !== 'object') continue;

      for (const [rawPath, pathItem] of Object.entries(pathsObj as Record<string, unknown>)) {
        if (!pathItem || typeof pathItem !== 'object') continue;
        for (const [methodKey, op] of Object.entries(pathItem as Record<string, unknown>)) {
          const lower = methodKey.toLowerCase();
          if (!OPENAPI_METHODS.has(lower)) continue;
          const summary =
            op && typeof op === 'object' && 'summary' in op && typeof op.summary === 'string'
              ? op.summary
              : undefined;
          routes.push({
            method: lower.toUpperCase(),
            path: normalizeRoutePath(rawPath),
            normalizedPath: normalizePathForOpenApiMatch(rawPath),
            specFile: file,
            summary,
          });
        }
      }
    } catch {
      // skip invalid OpenAPI file
    }
  }

  return routes;
}

export function reconcileOpenApi(endpoints: Endpoint[], openApiRoutes: OpenApiRoute[]): Endpoint[] {
  const result = endpoints.map((e) => ({
    ...e,
    documentedIn: e.documentedIn ? [...e.documentedIn] : undefined,
  }));

  for (const docRoute of openApiRoutes) {
    let matched = false;
    for (const ep of result) {
      const epNorm = normalizePathForOpenApiMatch(ep.path);
      if (ep.method === docRoute.method && epNorm === docRoute.normalizedPath) {
        ep.documentedIn = [...(ep.documentedIn ?? []), docRoute.specFile];
        matched = true;
      }
    }

    if (!matched) {
      result.push({
        id: computeEndpointId(docRoute.method, docRoute.normalizedPath, docRoute.specFile, 1),
        method: docRoute.method,
        path: docRoute.normalizedPath,
        status: 'documented_only',
        framework: 'openapi',
        handler: {
          file: docRoute.specFile,
          line: 1,
          name: docRoute.summary,
        },
        middlewareChain: [],
        documentedIn: [docRoute.specFile],
        notes: [
          `Present in OpenAPI spec (${docRoute.specFile}) as '${docRoute.path}' but no matching handler found in source code`,
        ],
      });
    }
  }

  return result;
}

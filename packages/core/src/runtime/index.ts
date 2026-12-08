import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';

export interface ObservedRuntimeRoute {
  method: string;
  path: string;
  framework: 'express' | 'nestjs' | 'fastify' | 'unknown';
}

interface ExpressLayer {
  route?: {
    path?: string | string[];
    methods?: Record<string, boolean>;
  };
  name?: string;
  regexp?: RegExp & { fast_slash?: boolean };
  path?: string;
  handle?: {
    stack?: ExpressLayer[];
  };
}

function cleanRegexpSource(re: RegExp): string {
  const src = re.source
    .replace(/\\\//g, '/')
    .replace(/^\^/, '')
    .replace(/\??\(\?=\\\/\|\$\)$/, '')
    .replace(/\(\?:\(\[\^\\\/]\+\?\)\)/g, ':param')
    .replace(/\$$/, '');
  return src.startsWith('/') ? src : `/${src}`;
}

function normalizePath(p: string): string {
  const collapsed = p.replace(/\/+/g, '/');
  if (collapsed.length > 1 && collapsed.endsWith('/')) {
    return collapsed.slice(0, -1);
  }
  return collapsed || '/';
}

export function extractExpressRuntimeRoutes(app: unknown): ObservedRuntimeRoute[] {
  const routes: ObservedRuntimeRoute[] = [];
  const candidate = app as {
    _router?: { stack?: ExpressLayer[] };
    router?: { stack?: ExpressLayer[] };
  };
  const rootStack = candidate?._router?.stack ?? candidate?.router?.stack;
  if (!Array.isArray(rootStack)) return routes;

  function walkStack(stack: ExpressLayer[], prefix: string): void {
    for (const layer of stack) {
      if (layer.route?.path) {
        const paths = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
        const methods = Object.entries(layer.route.methods ?? {})
          .filter(([, enabled]) => Boolean(enabled))
          .map(([m]) => m.toUpperCase());

        for (const p of paths) {
          const full = normalizePath(`${prefix}${p.startsWith('/') ? p : `/${p}`}`);
          for (const m of methods) {
            routes.push({ method: m, path: full, framework: 'express' });
          }
        }
      } else if (layer.name === 'router' && Array.isArray(layer.handle?.stack)) {
        let mountPrefix = '';
        if (typeof layer.path === 'string') {
          mountPrefix = layer.path;
        } else if (layer.regexp && !layer.regexp.fast_slash) {
          mountPrefix = cleanRegexpSource(layer.regexp);
        }
        walkStack(layer.handle.stack, normalizePath(`${prefix}${mountPrefix}`));
      }
    }
  }

  walkStack(rootStack, '');
  return routes;
}

export function writeRuntimeRoutes(
  routes: ObservedRuntimeRoute[],
  projectRoot = process.env.BACKEND_AUDITOR_ROOT ?? process.cwd(),
): string {
  const dir = path.join(path.resolve(projectRoot), '.backend-auditor');
  fs.mkdirSync(dir, { recursive: true });
  const outPath = path.join(dir, 'runtime-routes.json');

  let existing: ObservedRuntimeRoute[] = [];
  if (fs.existsSync(outPath)) {
    try {
      const prev = JSON.parse(fs.readFileSync(outPath, 'utf8')) as {
        routes?: ObservedRuntimeRoute[];
      };
      if (Array.isArray(prev.routes)) existing = prev.routes;
    } catch {
      existing = [];
    }
  }

  const dedup = new Map<string, ObservedRuntimeRoute>();
  for (const r of [...existing, ...routes]) {
    dedup.set(`${r.method}|${r.path}|${r.framework}`, r);
  }

  const payload = {
    observedAt: new Date().toISOString(),
    routes: Array.from(dedup.values()),
  };
  fs.writeFileSync(outPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  return outPath;
}

let installed = false;

/**
 * Installs a non-invasive read-only route table observer onto Node http/https Server.listen().
 * Only inspects registered Express router stacks (or attached Fastify/Nest adapters)
 * and writes .backend-auditor/runtime-routes.json. Never modifies app behavior.
 */
export function installRuntimeRouteObserver(): void {
  if (installed) return;
  installed = true;

  const patchServer = (proto: { listen: (...args: unknown[]) => unknown }) => {
    const originalListen = proto.listen;
    proto.listen = function patchedListen(this: http.Server, ...args: unknown[]) {
      try {
        const listeners = this.listeners('request');
        for (const fn of listeners) {
          const routes = extractExpressRuntimeRoutes(fn);
          if (routes.length > 0) {
            writeRuntimeRoutes(routes);
          }
        }
      } catch {
        // Never interfere with the target application
      }
      return originalListen.apply(this, args);
    };
  };

  patchServer(http.Server.prototype as unknown as { listen: (...args: unknown[]) => unknown });
  patchServer(https.Server.prototype as unknown as { listen: (...args: unknown[]) => unknown });
}

// Auto-install when loaded via NODE_OPTIONS="--require .../runtime"
if (process.env.BACKEND_AUDITOR_DISABLE_AUTO_HOOK !== '1') {
  installRuntimeRouteObserver();
}

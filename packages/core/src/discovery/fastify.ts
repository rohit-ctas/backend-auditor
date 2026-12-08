import { type Node, type ObjectLiteralExpression, type SourceFile, SyntaxKind } from 'ts-morph';
import type { Endpoint, MiddlewareRef } from './types.js';
import {
  computeEndpointId,
  extractStringLiteral,
  makeMiddlewareRef,
  normalizeRoutePath,
  resolveImportFile,
  sfRelPath,
} from './utils.js';

const FASTIFY_METHODS = new Set([
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'options',
  'head',
  'all',
]);

interface FastifyScope {
  id: string;
  file: string;
  instanceVar: string;
  node: Node;
}

interface RawFastifyRoute {
  scopeId: string;
  file: string;
  line: number;
  endLine: number;
  method: string;
  rawPath: string | null;
  dynamicExpr?: string;
  scopeHooks: MiddlewareRef[];
  routeHooks: MiddlewareRef[];
  handlerName?: string;
}

interface FastifyRegistration {
  parentScopeId: string;
  targetScopeId: string;
  prefix: string | null;
  dynamicPrefix?: string;
  inheritedHooks: MiddlewareRef[];
}

function collectHookRefs(
  node: Node | undefined,
  file: string,
  configuredAuthNames: string[],
): MiddlewareRef[] {
  if (!node) return [];
  if (node.isKind(SyntaxKind.ArrayLiteralExpression)) {
    return node.getElements().flatMap((el) => collectHookRefs(el, file, configuredAuthNames));
  }
  const name =
    node.isKind(SyntaxKind.ArrowFunction) || node.isKind(SyntaxKind.FunctionExpression)
      ? '<inline>'
      : node.getText().slice(0, 40);
  return [makeMiddlewareRef(name, file, node.getStartLineNumber(), configuredAuthNames)];
}

function extractRouteOptsHooks(
  optsNode: ObjectLiteralExpression,
  file: string,
  configuredAuthNames: string[],
): MiddlewareRef[] {
  const refs: MiddlewareRef[] = [];
  for (const propName of ['onRequest', 'preHandler', 'preValidation']) {
    const prop = optsNode.getProperty(propName);
    if (prop?.isKind(SyntaxKind.PropertyAssignment)) {
      refs.push(...collectHookRefs(prop.getInitializer(), file, configuredAuthNames));
    }
  }
  return refs;
}

export function extractFastifyEndpoints(
  sourceFiles: SourceFile[],
  configuredAuthNames: string[] = [],
): Endpoint[] {
  const sourceFilesByPath = new Map<string, SourceFile>();
  for (const sf of sourceFiles) {
    sourceFilesByPath.set(sfRelPath(sf), sf);
  }

  const scopes = new Map<string, FastifyScope>();
  const defaultExportScopeByFile = new Map<string, string>();
  const namedFnScopeByFile = new Map<string, Map<string, string>>();

  // 1. Identify root Fastify() instances and plugin functions
  for (const sf of sourceFiles) {
    const rel = sfRelPath(sf);
    namedFnScopeByFile.set(rel, new Map());

    for (const decl of sf.getDescendantsOfKind(SyntaxKind.VariableDeclaration)) {
      const init = decl.getInitializer();
      if (!init?.isKind(SyntaxKind.CallExpression)) continue;
      const callee = init.getExpression().getText();
      if (callee === 'Fastify' || callee === 'fastify') {
        const id = `root:${rel}:${decl.getName()}`;
        scopes.set(id, { id, file: rel, instanceVar: decl.getName(), node: sf });
      }
    }

    for (const fn of sf.getFunctions()) {
      const params = fn.getParameters();
      const firstParam = params[0]?.getName();
      if (!firstParam) continue;
      // Heuristic: plugin function takes fastify/instance/app as first param
      const bodyText = fn.getBody()?.getText() ?? '';
      if (
        firstParam === 'fastify' ||
        firstParam === 'app' ||
        firstParam === 'instance' ||
        bodyText.includes(`${firstParam}.get(`) ||
        bodyText.includes(`${firstParam}.post(`) ||
        bodyText.includes(`${firstParam}.route(`) ||
        bodyText.includes(`${firstParam}.addHook(`)
      ) {
        const fnName = fn.getName() ?? 'default';
        const id = `fn:${rel}:${fnName}:${fn.getStartLineNumber()}`;
        scopes.set(id, { id, file: rel, instanceVar: firstParam, node: fn });
        if (fn.isDefaultExport()) {
          defaultExportScopeByFile.set(rel, id);
        } else if (fn.getName()) {
          namedFnScopeByFile.get(rel)?.set(fnName, id);
        }
      }
    }
  }

  const rawRoutes: RawFastifyRoute[] = [];
  const registrations: FastifyRegistration[] = [];

  // 2. Walk statements inside each scope to respect encapsulation & hook order
  for (const scope of scopes.values()) {
    const sf = sourceFilesByPath.get(scope.file);
    if (!sf) continue;

    // Build import map for cross-file plugin registration
    const imports = new Map<string, { targetFile: string; importedName: string }>();
    for (const imp of sf.getImportDeclarations()) {
      const targetSf = resolveImportFile(
        scope.file,
        imp.getModuleSpecifierValue(),
        sourceFilesByPath,
      );
      if (!targetSf) continue;
      const tf = sfRelPath(targetSf);
      const def = imp.getDefaultImport();
      if (def) imports.set(def.getText(), { targetFile: tf, importedName: 'default' });
      for (const n of imp.getNamedImports()) {
        imports.set(n.getAliasNode()?.getText() ?? n.getName(), {
          targetFile: tf,
          importedName: n.getName(),
        });
      }
    }

    const activeHooks: MiddlewareRef[] = [];
    const statements = scope.node.isKind(SyntaxKind.SourceFile)
      ? scope.node.getStatements()
      : scope.node.isKind(SyntaxKind.FunctionDeclaration)
        ? (scope.node.getBody()?.asKind(SyntaxKind.Block)?.getStatements() ?? [])
        : [];

    for (const stmt of statements) {
      const exprStmts = stmt.isKind(SyntaxKind.ExpressionStatement)
        ? [stmt, ...stmt.getDescendantsOfKind(SyntaxKind.ExpressionStatement)]
        : stmt.getDescendantsOfKind(SyntaxKind.ExpressionStatement);
      for (const exprStmt of exprStmts) {
        const expr = exprStmt.getExpression();
        if (!expr.isKind(SyntaxKind.CallExpression)) continue;
        const callee = expr.getExpression();
        if (!callee.isKind(SyntaxKind.PropertyAccessExpression)) continue;
        if (callee.getExpression().getText() !== scope.instanceVar) continue;

        const methodName = callee.getName();
        const args = expr.getArguments();

        if (methodName === 'addHook') {
          const hookType = extractStringLiteral(args[0]);
          if (
            hookType === 'onRequest' ||
            hookType === 'preHandler' ||
            hookType === 'preValidation'
          ) {
            activeHooks.push(...collectHookRefs(args[1], scope.file, configuredAuthNames));
          }
          continue;
        }

        if (methodName === 'register') {
          const pluginArg = args[0];
          const optsArg = args[1];
          let prefix: string | null = '';
          let dynamicPrefix: string | undefined;

          if (optsArg?.isKind(SyntaxKind.ObjectLiteralExpression)) {
            const prefixProp = optsArg.getProperty('prefix');
            if (prefixProp?.isKind(SyntaxKind.PropertyAssignment)) {
              const init = prefixProp.getInitializer();
              prefix = extractStringLiteral(init);
              if (prefix === null) dynamicPrefix = init?.getText();
            }
          }

          if (pluginArg?.isKind(SyntaxKind.Identifier)) {
            const pluginName = pluginArg.getText();
            const imp = imports.get(pluginName);
            let targetScopeId: string | undefined;
            if (imp) {
              targetScopeId =
                imp.importedName === 'default'
                  ? defaultExportScopeByFile.get(imp.targetFile)
                  : namedFnScopeByFile.get(imp.targetFile)?.get(imp.importedName);
            } else {
              targetScopeId = namedFnScopeByFile.get(scope.file)?.get(pluginName);
            }
            if (targetScopeId) {
              registrations.push({
                parentScopeId: scope.id,
                targetScopeId,
                prefix,
                dynamicPrefix,
                inheritedHooks: [...activeHooks],
              });
            }
          }
          continue;
        }

        if (methodName === 'route') {
          const optsArg = args[0];
          if (!optsArg?.isKind(SyntaxKind.ObjectLiteralExpression)) continue;
          const methodProp = optsArg.getProperty('method');
          const urlProp = optsArg.getProperty('url');
          if (
            !methodProp?.isKind(SyntaxKind.PropertyAssignment) ||
            !urlProp?.isKind(SyntaxKind.PropertyAssignment)
          ) {
            continue;
          }

          const urlInit = urlProp.getInitializer();
          const rawPath = extractStringLiteral(urlInit);
          const dynamicExpr = rawPath === null ? urlInit?.getText() : undefined;

          const methodInit = methodProp.getInitializer();
          const methods: string[] = [];
          const singleMethod = extractStringLiteral(methodInit);
          if (singleMethod) {
            methods.push(singleMethod.toUpperCase());
          } else if (methodInit?.isKind(SyntaxKind.ArrayLiteralExpression)) {
            for (const el of methodInit.getElements()) {
              const m = extractStringLiteral(el);
              if (m) methods.push(m.toUpperCase());
            }
          }

          const routeHooks = extractRouteOptsHooks(optsArg, scope.file, configuredAuthNames);
          for (const m of methods) {
            rawRoutes.push({
              scopeId: scope.id,
              file: scope.file,
              line: expr.getStartLineNumber(),
              endLine: expr.getEndLineNumber(),
              method: m,
              rawPath,
              dynamicExpr,
              scopeHooks: [...activeHooks],
              routeHooks,
            });
          }
          continue;
        }

        const lowerMethod = methodName.toLowerCase();
        if (FASTIFY_METHODS.has(lowerMethod)) {
          const pathArg = args[0];
          const rawPath = extractStringLiteral(pathArg);
          const dynamicExpr = rawPath === null ? pathArg?.getText() : undefined;

          let routeHooks: MiddlewareRef[] = [];
          let handlerArg = args[1];
          if (args.length >= 3 && args[1]?.isKind(SyntaxKind.ObjectLiteralExpression)) {
            routeHooks = extractRouteOptsHooks(args[1], scope.file, configuredAuthNames);
            handlerArg = args[2];
          }
          const handlerName = handlerArg?.isKind(SyntaxKind.Identifier)
            ? handlerArg.getText()
            : undefined;

          rawRoutes.push({
            scopeId: scope.id,
            file: scope.file,
            line: expr.getStartLineNumber(),
            endLine: expr.getEndLineNumber(),
            method: lowerMethod.toUpperCase(),
            rawPath,
            dynamicExpr,
            scopeHooks: [...activeHooks],
            routeHooks,
            handlerName,
          });
        }
      }
    }
  }

  // 3. Resolve prefixes & encapsulated hooks for each scope
  function resolveScopeChain(
    scopeId: string,
    visited = new Set<string>(),
  ): Array<{ prefix: string; isPartial: boolean; hooks: MiddlewareRef[]; notes: string[] }> {
    if (visited.has(scopeId)) {
      return [
        { prefix: '', isPartial: true, hooks: [], notes: ['Cyclic Fastify plugin registration'] },
      ];
    }
    if (scopeId.startsWith('root:')) {
      return [{ prefix: '', isPartial: false, hooks: [], notes: [] }];
    }

    const nextVisited = new Set(visited);
    nextVisited.add(scopeId);
    const parentRegs = registrations.filter((r) => r.targetScopeId === scopeId);
    if (parentRegs.length === 0) {
      return [
        {
          prefix: '',
          isPartial: true,
          hooks: [],
          notes: ['Fastify plugin not visibly registered with fastify.register()'],
        },
      ];
    }

    const out: Array<{
      prefix: string;
      isPartial: boolean;
      hooks: MiddlewareRef[];
      notes: string[];
    }> = [];
    for (const reg of parentRegs) {
      for (const p of resolveScopeChain(reg.parentScopeId, nextVisited)) {
        const notes = [...p.notes];
        let isPartial = p.isPartial;
        let prefix = p.prefix;
        if (reg.prefix !== null) {
          prefix = normalizeRoutePath(p.prefix, reg.prefix);
        } else {
          isPartial = true;
          prefix = normalizeRoutePath(p.prefix, `<dynamic:${reg.dynamicPrefix ?? 'prefix'}>`);
          notes.push(`Dynamic Fastify register prefix: ${reg.dynamicPrefix ?? 'unknown'}`);
        }
        out.push({
          prefix,
          isPartial,
          hooks: [...p.hooks, ...reg.inheritedHooks],
          notes,
        });
      }
    }
    return out;
  }

  const endpoints: Endpoint[] = [];
  for (const r of rawRoutes) {
    for (const ch of resolveScopeChain(r.scopeId)) {
      const notes = [...ch.notes];
      let status: Endpoint['status'] = 'static_resolved';
      let fullPath: string;
      if (r.rawPath === null) {
        status = 'unresolved_dynamic';
        fullPath = normalizeRoutePath(ch.prefix, `<dynamic:${r.dynamicExpr ?? 'expr'}>`);
        notes.push(`Route URL is dynamic expression: ${r.dynamicExpr ?? 'unknown'}`);
      } else {
        fullPath = normalizeRoutePath(ch.prefix, r.rawPath);
        if (ch.isPartial) status = 'static_partial';
      }

      endpoints.push({
        id: computeEndpointId(r.method, fullPath, r.file, r.line),
        method: r.method,
        path: fullPath,
        status,
        framework: 'fastify',
        handler: {
          file: r.file,
          line: r.line,
          endLine: r.endLine,
          ...(r.handlerName ? { name: r.handlerName } : {}),
        },
        middlewareChain: [...ch.hooks, ...r.scopeHooks, ...r.routeHooks],
        notes,
      });
    }
  }

  return endpoints;
}

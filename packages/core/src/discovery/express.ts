import { type CallExpression, type Node, type SourceFile, SyntaxKind } from 'ts-morph';
import type { Endpoint, MiddlewareRef } from './types.js';
import {
  computeEndpointId,
  extractStringLiteral,
  makeMiddlewareRef,
  normalizeRoutePath,
  resolveImportFile,
  sfRelPath,
} from './utils.js';

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all']);

interface RawExpressRoute {
  ownerVar: string;
  file: string;
  line: number;
  endLine: number;
  method: string;
  rawPath: string | null;
  dynamicExpr?: string;
  inheritedMiddlewares: MiddlewareRef[];
  routeMiddlewares: MiddlewareRef[];
  handlerName?: string;
}

interface RouterMount {
  parentVar: string;
  parentFile: string;
  prefix: string | null;
  dynamicPrefix?: string;
  targetVar: string;
  targetFile: string;
  inheritedMiddlewares: MiddlewareRef[];
}

interface FileExportsMap {
  defaultExport?: string;
  namedExports: Map<string, string>;
}

function exprName(node: Node): string {
  if (node.isKind(SyntaxKind.Identifier)) return node.getText();
  if (node.isKind(SyntaxKind.PropertyAccessExpression)) return node.getText();
  if (node.isKind(SyntaxKind.CallExpression)) {
    return node.getExpression().getText();
  }
  if (node.isKind(SyntaxKind.ArrowFunction) || node.isKind(SyntaxKind.FunctionExpression)) {
    return '<inline>';
  }
  return node.getText().slice(0, 40);
}

function collectMiddlewareNodes(
  nodes: Node[],
  file: string,
  configuredAuthNames: string[],
): MiddlewareRef[] {
  const refs: MiddlewareRef[] = [];
  for (const node of nodes) {
    if (node.isKind(SyntaxKind.ArrayLiteralExpression)) {
      refs.push(...collectMiddlewareNodes(node.getElements(), file, configuredAuthNames));
      continue;
    }
    const name = exprName(node);
    if (name === 'express.json' || name === 'express.urlencoded') {
      refs.push(makeMiddlewareRef(name, file, node.getStartLineNumber(), configuredAuthNames));
    } else {
      refs.push(makeMiddlewareRef(name, file, node.getStartLineNumber(), configuredAuthNames));
    }
  }
  return refs;
}

function buildImportResolutionMap(
  sf: SourceFile,
  sourceFilesByPath: Map<string, SourceFile>,
): Map<string, { targetFile: string; importedName: string }> {
  const rel = sfRelPath(sf);
  const imports = new Map<string, { targetFile: string; importedName: string }>();

  for (const imp of sf.getImportDeclarations()) {
    const spec = imp.getModuleSpecifierValue();
    const targetSf = resolveImportFile(rel, spec, sourceFilesByPath);
    if (!targetSf) continue;
    const targetFile = sfRelPath(targetSf);

    const def = imp.getDefaultImport();
    if (def) {
      imports.set(def.getText(), { targetFile, importedName: 'default' });
    }
    for (const named of imp.getNamedImports()) {
      const localName = named.getAliasNode()?.getText() ?? named.getName();
      imports.set(localName, { targetFile, importedName: named.getName() });
    }
  }

  // Also support CommonJS require('./routes/users')
  for (const varDecl of sf.getDescendantsOfKind(SyntaxKind.VariableDeclaration)) {
    const init = varDecl.getInitializer();
    if (!init?.isKind(SyntaxKind.CallExpression)) continue;
    if (init.getExpression().getText() !== 'require') continue;
    const arg0 = init.getArguments()[0];
    const spec = extractStringLiteral(arg0);
    if (!spec) continue;
    const targetSf = resolveImportFile(rel, spec, sourceFilesByPath);
    if (!targetSf) continue;
    imports.set(varDecl.getName(), { targetFile: sfRelPath(targetSf), importedName: 'default' });
  }

  return imports;
}

function buildExportsMap(sf: SourceFile): FileExportsMap {
  const namedExports = new Map<string, string>();
  let defaultExport: string | undefined;

  for (const expAssign of sf.getDescendantsOfKind(SyntaxKind.ExportAssignment)) {
    if (!expAssign.isExportEquals()) {
      const expr = expAssign.getExpression();
      if (expr.isKind(SyntaxKind.Identifier)) {
        defaultExport = expr.getText();
      }
    }
  }

  for (const bin of sf.getDescendantsOfKind(SyntaxKind.BinaryExpression)) {
    if (bin.getOperatorToken().getText() === '=') {
      const left = bin.getLeft().getText();
      if (left === 'module.exports') {
        const right = bin.getRight();
        if (right.isKind(SyntaxKind.Identifier)) {
          defaultExport = right.getText();
        }
      }
    }
  }

  for (const varStmt of sf.getVariableStatements()) {
    if (varStmt.isExported()) {
      for (const decl of varStmt.getDeclarations()) {
        namedExports.set(decl.getName(), decl.getName());
      }
    }
  }

  for (const expDecl of sf.getExportDeclarations()) {
    for (const named of expDecl.getNamedExports()) {
      namedExports.set(named.getAliasNode()?.getText() ?? named.getName(), named.getName());
    }
  }

  return { defaultExport, namedExports };
}

function detectExpressInstances(sf: SourceFile): { apps: Set<string>; routers: Set<string> } {
  const apps = new Set<string>();
  const routers = new Set<string>();

  for (const decl of sf.getDescendantsOfKind(SyntaxKind.VariableDeclaration)) {
    const init = decl.getInitializer();
    if (!init?.isKind(SyntaxKind.CallExpression)) continue;
    const callee = init.getExpression().getText();
    if (callee === 'express') {
      apps.add(decl.getName());
    } else if (callee === 'express.Router' || callee === 'Router') {
      routers.add(decl.getName());
    }
  }

  return { apps, routers };
}

function handleChainedAppRoute(
  call: CallExpression,
  ownerVar: string,
  file: string,
  activeMws: MiddlewareRef[],
  configuredAuthNames: string[],
  outRoutes: RawExpressRoute[],
): boolean {
  // Match pattern: app.route('/path').get(...).post(...)
  const chain: CallExpression[] = [];
  let cur: Node | undefined = call;
  while (cur?.isKind(SyntaxKind.CallExpression)) {
    chain.unshift(cur);
    const expr = cur.getExpression();
    if (expr.isKind(SyntaxKind.PropertyAccessExpression)) {
      cur = expr.getExpression();
    } else {
      break;
    }
  }
  if (chain.length < 2) return false;
  const baseCall = chain[0];
  if (!baseCall) return false;
  const baseExpr = baseCall.getExpression();
  if (!baseExpr.isKind(SyntaxKind.PropertyAccessExpression)) return false;
  if (baseExpr.getExpression().getText() !== ownerVar || baseExpr.getName() !== 'route') {
    return false;
  }

  const routePathArg = baseCall.getArguments()[0];
  const rawPath = extractStringLiteral(routePathArg);
  const dynamicExpr = rawPath === null ? routePathArg?.getText() : undefined;

  for (let i = 1; i < chain.length; i++) {
    const methodCall = chain[i];
    if (!methodCall) continue;
    const methodExpr = methodCall.getExpression();
    if (!methodExpr.isKind(SyntaxKind.PropertyAccessExpression)) continue;
    const methodName = methodExpr.getName().toLowerCase();
    if (!HTTP_METHODS.has(methodName)) continue;

    const args = methodCall.getArguments();
    const mwNodes = args.length > 1 ? args.slice(0, -1) : [];
    const lastArg = args[args.length - 1];
    const handlerName = lastArg?.isKind(SyntaxKind.Identifier) ? lastArg.getText() : undefined;

    outRoutes.push({
      ownerVar,
      file,
      line: methodCall.getStartLineNumber(),
      endLine: methodCall.getEndLineNumber(),
      method: methodName.toUpperCase(),
      rawPath,
      dynamicExpr,
      inheritedMiddlewares: [...activeMws],
      routeMiddlewares: collectMiddlewareNodes(mwNodes, file, configuredAuthNames),
      handlerName,
    });
  }

  return true;
}

export function extractExpressEndpoints(
  sourceFiles: SourceFile[],
  configuredAuthNames: string[] = [],
): Endpoint[] {
  const sourceFilesByPath = new Map<string, SourceFile>();
  for (const sf of sourceFiles) {
    sourceFilesByPath.set(sfRelPath(sf), sf);
  }

  const exportsByFile = new Map<string, FileExportsMap>();
  const instancesByFile = new Map<string, { apps: Set<string>; routers: Set<string> }>();
  const rawRoutes: RawExpressRoute[] = [];
  const mounts: RouterMount[] = [];

  for (const sf of sourceFiles) {
    const rel = sfRelPath(sf);
    exportsByFile.set(rel, buildExportsMap(sf));
    instancesByFile.set(rel, detectExpressInstances(sf));
  }

  for (const sf of sourceFiles) {
    const rel = sfRelPath(sf);
    const instances = instancesByFile.get(rel);
    if (!instances) continue;
    const allVars = new Set([...instances.apps, ...instances.routers]);
    if (allVars.size === 0) continue;

    const importMap = buildImportResolutionMap(sf, sourceFilesByPath);
    const activeMiddlewaresByVar = new Map<string, MiddlewareRef[]>();
    for (const v of allVars) activeMiddlewaresByVar.set(v, []);

    // Walk top-level and block statements in order so middleware ordering is preserved
    const processedChainCalls = new Set<CallExpression>();

    for (const stmt of sf.getStatements()) {
      const exprStmts = stmt.isKind(SyntaxKind.ExpressionStatement)
        ? [stmt, ...stmt.getDescendantsOfKind(SyntaxKind.ExpressionStatement)]
        : stmt.getDescendantsOfKind(SyntaxKind.ExpressionStatement);
      for (const exprStmt of exprStmts) {
        const expr = exprStmt.getExpression();
        if (!expr.isKind(SyntaxKind.CallExpression)) continue;
        if (processedChainCalls.has(expr)) continue;

        // Check chained app.route('/x').get(...)
        let handledRouteChain = false;
        for (const v of allVars) {
          if (
            handleChainedAppRoute(
              expr,
              v,
              rel,
              activeMiddlewaresByVar.get(v) ?? [],
              configuredAuthNames,
              rawRoutes,
            )
          ) {
            processedChainCalls.add(expr);
            handledRouteChain = true;
            break;
          }
        }
        if (handledRouteChain) continue;

        const callee = expr.getExpression();
        if (!callee.isKind(SyntaxKind.PropertyAccessExpression)) continue;
        const targetObj = callee.getExpression().getText();
        const methodName = callee.getName();
        if (!allVars.has(targetObj)) continue;

        const activeMws = activeMiddlewaresByVar.get(targetObj) ?? [];
        const args = expr.getArguments();

        if (methodName === 'use') {
          if (args.length === 0) continue;
          const first = args[0];
          const prefixLiteral = extractStringLiteral(first);
          const hasPathPrefix =
            prefixLiteral !== null ||
            (args.length >= 2 &&
              first !== undefined &&
              !first.isKind(SyntaxKind.ArrowFunction) &&
              !first.isKind(SyntaxKind.FunctionExpression) &&
              !importMap.has(first.getText()) &&
              !allVars.has(first.getText()));

          const mwStartIndex = hasPathPrefix ? 1 : 0;
          const restArgs = args.slice(mwStartIndex);
          const lastArg = restArgs[restArgs.length - 1];
          const lastArgName = lastArg?.getText();

          // Check if lastArg is a mounted router (imported or local)
          const importedRouter = lastArgName ? importMap.get(lastArgName) : undefined;
          const isLocalRouter = lastArgName ? instances.routers.has(lastArgName) : false;

          let isImportedRouter = false;
          let resolvedTargetVar = lastArgName ?? '';
          let resolvedTargetFile = rel;

          if (importedRouter) {
            resolvedTargetFile = importedRouter.targetFile;
            const targetExports = exportsByFile.get(resolvedTargetFile);
            if (importedRouter.importedName === 'default') {
              resolvedTargetVar = targetExports?.defaultExport ?? resolvedTargetVar;
            } else {
              resolvedTargetVar =
                targetExports?.namedExports.get(importedRouter.importedName) ??
                importedRouter.importedName;
            }
            const targetInstances = instancesByFile.get(resolvedTargetFile);
            isImportedRouter = Boolean(
              targetInstances &&
                (targetInstances.routers.has(resolvedTargetVar) ||
                  targetInstances.apps.has(resolvedTargetVar)),
            );
          }

          if (isImportedRouter || isLocalRouter) {
            const mountMws = collectMiddlewareNodes(
              restArgs.slice(0, -1),
              rel,
              configuredAuthNames,
            );

            mounts.push({
              parentVar: targetObj,
              parentFile: rel,
              prefix: hasPathPrefix ? prefixLiteral : '',
              dynamicPrefix: hasPathPrefix && prefixLiteral === null ? first?.getText() : undefined,
              targetVar: resolvedTargetVar,
              targetFile: resolvedTargetFile,
              inheritedMiddlewares: [...activeMws, ...mountMws],
            });
          } else {
            // Global or path-scoped middleware added in order
            if (!hasPathPrefix) {
              activeMws.push(...collectMiddlewareNodes(restArgs, rel, configuredAuthNames));
            }
          }
          continue;
        }

        const lowerMethod = methodName.toLowerCase();
        if (HTTP_METHODS.has(lowerMethod)) {
          const pathArg = args[0];
          const rawPath = extractStringLiteral(pathArg);
          const dynamicExpr = rawPath === null ? pathArg?.getText() : undefined;
          const rest = args.slice(1);
          const mwNodes = rest.length > 1 ? rest.slice(0, -1) : [];
          const handlerNode = rest[rest.length - 1];
          const handlerName = handlerNode?.isKind(SyntaxKind.Identifier)
            ? handlerNode.getText()
            : undefined;

          rawRoutes.push({
            ownerVar: targetObj,
            file: rel,
            line: expr.getStartLineNumber(),
            endLine: expr.getEndLineNumber(),
            method: lowerMethod.toUpperCase(),
            rawPath,
            dynamicExpr,
            inheritedMiddlewares: [...activeMws],
            routeMiddlewares: collectMiddlewareNodes(mwNodes, rel, configuredAuthNames),
            handlerName,
          });
        }
      }
    }
  }

  // Resolve full mounted paths by walking mounts from apps -> routers
  function resolveChain(
    file: string,
    ownerVar: string,
    visited = new Set<string>(),
  ): Array<{ prefix: string; isPartial: boolean; middlewares: MiddlewareRef[]; notes: string[] }> {
    const key = `${file}:${ownerVar}`;
    if (visited.has(key))
      return [
        { prefix: '', isPartial: true, middlewares: [], notes: ['Cyclic router mount detected'] },
      ];
    const nextVisited = new Set(visited);
    nextVisited.add(key);

    const fileInstances = instancesByFile.get(file);
    if (fileInstances?.apps.has(ownerVar)) {
      return [{ prefix: '', isPartial: false, middlewares: [], notes: [] }];
    }

    const parentMounts = mounts.filter((m) => m.targetFile === file && m.targetVar === ownerVar);
    if (parentMounts.length === 0) {
      return [
        {
          prefix: '',
          isPartial: true,
          middlewares: [],
          notes: [`Router '${ownerVar}' is not visibly mounted onto an Express app`],
        },
      ];
    }

    const results: Array<{
      prefix: string;
      isPartial: boolean;
      middlewares: MiddlewareRef[];
      notes: string[];
    }> = [];

    for (const m of parentMounts) {
      const parents = resolveChain(m.parentFile, m.parentVar, nextVisited);
      for (const p of parents) {
        const notes = [...p.notes];
        let isPartial = p.isPartial;
        let combinedPrefix = p.prefix;
        if (m.prefix !== null) {
          combinedPrefix = normalizeRoutePath(p.prefix, m.prefix);
        } else {
          isPartial = true;
          combinedPrefix = normalizeRoutePath(p.prefix, `<dynamic:${m.dynamicPrefix ?? 'prefix'}>`);
          notes.push(`Dynamic mount prefix: ${m.dynamicPrefix ?? 'unknown'}`);
        }
        results.push({
          prefix: combinedPrefix,
          isPartial,
          middlewares: [...p.middlewares, ...m.inheritedMiddlewares],
          notes,
        });
      }
    }

    return results;
  }

  const endpoints: Endpoint[] = [];
  for (const r of rawRoutes) {
    const chains = resolveChain(r.file, r.ownerVar);
    for (const ch of chains) {
      const notes = [...ch.notes];
      let status: Endpoint['status'] = 'static_resolved';
      let fullPath: string;

      if (r.rawPath === null) {
        status = 'unresolved_dynamic';
        fullPath = normalizeRoutePath(ch.prefix, `<dynamic:${r.dynamicExpr ?? 'expr'}>`);
        notes.push(`Route path is dynamic expression: ${r.dynamicExpr ?? 'unknown'}`);
      } else {
        fullPath = normalizeRoutePath(ch.prefix, r.rawPath);
        if (ch.isPartial) {
          status = 'static_partial';
        }
      }

      const middlewareChain = [...ch.middlewares, ...r.inheritedMiddlewares, ...r.routeMiddlewares];
      endpoints.push({
        id: computeEndpointId(r.method, fullPath, r.file, r.line),
        method: r.method,
        path: fullPath,
        status,
        framework: 'express',
        handler: {
          file: r.file,
          line: r.line,
          endLine: r.endLine,
          ...(r.handlerName ? { name: r.handlerName } : {}),
        },
        middlewareChain,
        notes,
      });
    }
  }

  return endpoints;
}

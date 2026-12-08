import { type Decorator, type SourceFile, SyntaxKind } from 'ts-morph';
import type { Endpoint, MiddlewareRef } from './types.js';
import {
  computeEndpointId,
  extractStringLiteral,
  makeMiddlewareRef,
  normalizeRoutePath,
  sfRelPath,
} from './utils.js';

const NEST_HTTP_DECORATORS: Record<string, string> = {
  Get: 'GET',
  Post: 'POST',
  Put: 'PUT',
  Patch: 'PATCH',
  Delete: 'DELETE',
  Options: 'OPTIONS',
  Head: 'HEAD',
  All: 'ALL',
};

const DEFAULT_PUBLIC_DECORATORS = new Set(['Public', 'SkipAuth', 'AllowAnonymous', 'IsPublic']);

function extractUseGuardsArgs(
  decorators: Decorator[],
  file: string,
  configuredAuthNames: string[],
): MiddlewareRef[] {
  const guards: MiddlewareRef[] = [];
  for (const dec of decorators) {
    if (dec.getName() !== 'UseGuards') continue;
    for (const arg of dec.getArguments()) {
      guards.push(
        makeMiddlewareRef(arg.getText(), file, dec.getStartLineNumber(), configuredAuthNames),
      );
    }
  }
  return guards;
}

function hasPublicDecorator(decorators: Decorator[], extraPublicNames: string[]): boolean {
  const all = new Set([...DEFAULT_PUBLIC_DECORATORS, ...extraPublicNames]);
  return decorators.some((d) => all.has(d.getName()));
}

function extractControllerPath(dec: Decorator): {
  path: string | null;
  version?: string;
  dynamicExpr?: string;
} {
  const args = dec.getArguments();
  if (args.length === 0) return { path: '' };
  const first = args[0];
  if (!first) return { path: '' };

  const literal = extractStringLiteral(first);
  if (literal !== null) return { path: literal };

  if (first.isKind(SyntaxKind.ObjectLiteralExpression)) {
    let pathVal: string | null = '';
    let dynamicExpr: string | undefined;
    let version: string | undefined;
    const pathProp = first.getProperty('path');
    if (pathProp?.isKind(SyntaxKind.PropertyAssignment)) {
      const init = pathProp.getInitializer();
      const pLit = extractStringLiteral(init);
      if (pLit !== null) {
        pathVal = pLit;
      } else {
        pathVal = null;
        dynamicExpr = init?.getText();
      }
    }
    const verProp = first.getProperty('version');
    if (verProp?.isKind(SyntaxKind.PropertyAssignment)) {
      version = extractStringLiteral(verProp.getInitializer()) ?? undefined;
    }
    return { path: pathVal, version, dynamicExpr };
  }

  return { path: null, dynamicExpr: first.getText() };
}

export function extractNestEndpoints(
  sourceFiles: SourceFile[],
  configuredAuthNames: string[] = [],
  configuredPublicDecorators: string[] = [],
): Endpoint[] {
  let globalPrefix = '';
  const globalGuards: MiddlewareRef[] = [];

  for (const sf of sourceFiles) {
    const rel = sfRelPath(sf);

    // Detect app.setGlobalPrefix('api/v1') & app.useGlobalGuards(...)
    for (const call of sf.getDescendantsOfKind(SyntaxKind.CallExpression)) {
      const expr = call.getExpression();
      if (!expr.isKind(SyntaxKind.PropertyAccessExpression)) continue;
      const name = expr.getName();
      if (name === 'setGlobalPrefix') {
        const arg0 = call.getArguments()[0];
        const prefix = extractStringLiteral(arg0);
        if (prefix !== null) globalPrefix = prefix;
      } else if (name === 'useGlobalGuards') {
        for (const arg of call.getArguments()) {
          globalGuards.push(
            makeMiddlewareRef(arg.getText(), rel, call.getStartLineNumber(), configuredAuthNames),
          );
        }
      }
    }

    // Detect APP_GUARD providers in @Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] })
    for (const objLit of sf.getDescendantsOfKind(SyntaxKind.ObjectLiteralExpression)) {
      const provideProp = objLit.getProperty('provide');
      const useClassProp = objLit.getProperty('useClass');
      if (
        provideProp?.isKind(SyntaxKind.PropertyAssignment) &&
        provideProp.getInitializer()?.getText() === 'APP_GUARD' &&
        useClassProp?.isKind(SyntaxKind.PropertyAssignment)
      ) {
        const guardName = useClassProp.getInitializer()?.getText() ?? 'APP_GUARD';
        globalGuards.push(
          makeMiddlewareRef(guardName, rel, objLit.getStartLineNumber(), configuredAuthNames),
        );
      }
    }
  }

  const endpoints: Endpoint[] = [];

  for (const sf of sourceFiles) {
    const rel = sfRelPath(sf);
    for (const cls of sf.getClasses()) {
      const ctrlDec = cls.getDecorator('Controller');
      if (!ctrlDec) continue;

      const ctrlMeta = extractControllerPath(ctrlDec);
      const classDecorators = cls.getDecorators();
      const classGuards = extractUseGuardsArgs(classDecorators, rel, configuredAuthNames);
      const classPublic = hasPublicDecorator(classDecorators, configuredPublicDecorators);

      for (const method of cls.getMethods()) {
        for (const dec of method.getDecorators()) {
          const httpMethod = NEST_HTTP_DECORATORS[dec.getName()];
          if (!httpMethod) continue;

          const methodArgs = dec.getArguments();
          const pathArg = methodArgs[0];
          let routeSeg: string | null = '';
          let dynamicRouteExpr: string | undefined;

          if (pathArg) {
            routeSeg = extractStringLiteral(pathArg);
            if (routeSeg === null) {
              dynamicRouteExpr = pathArg.getText();
            }
          }

          const methodDecorators = method.getDecorators();
          const methodGuards = extractUseGuardsArgs(methodDecorators, rel, configuredAuthNames);
          const isPublic =
            classPublic || hasPublicDecorator(methodDecorators, configuredPublicDecorators);

          const notes: string[] = [];
          let status: Endpoint['status'] = 'static_resolved';
          let fullPath: string;

          const versionSeg = ctrlMeta.version ? `v${ctrlMeta.version}` : '';
          if (ctrlMeta.path === null || routeSeg === null) {
            status = routeSeg === null ? 'unresolved_dynamic' : 'static_partial';
            const ctrlStr = ctrlMeta.path ?? `<dynamic:${ctrlMeta.dynamicExpr ?? 'ctrl'}>`;
            const routeStr = routeSeg ?? `<dynamic:${dynamicRouteExpr ?? 'route'}>`;
            fullPath = normalizeRoutePath(globalPrefix, versionSeg, ctrlStr, routeStr);
            if (ctrlMeta.dynamicExpr) {
              notes.push(`Dynamic controller path: ${ctrlMeta.dynamicExpr}`);
            }
            if (dynamicRouteExpr) {
              notes.push(`Dynamic route path: ${dynamicRouteExpr}`);
            }
          } else {
            fullPath = normalizeRoutePath(globalPrefix, versionSeg, ctrlMeta.path, routeSeg);
          }

          const middlewareChain: MiddlewareRef[] = isPublic
            ? []
            : [...globalGuards, ...classGuards, ...methodGuards];

          if (isPublic) {
            notes.push('Marked with @Public()-style decorator');
          }

          const line = method.getStartLineNumber();
          endpoints.push({
            id: computeEndpointId(httpMethod, fullPath, rel, line),
            method: httpMethod,
            path: fullPath,
            status,
            framework: 'nestjs',
            handler: {
              file: rel,
              line,
              endLine: method.getEndLineNumber(),
              name: `${cls.getName() ?? 'Controller'}.${method.getName()}`,
            },
            middlewareChain,
            ...(isPublic ? { publicDecorator: true } : {}),
            notes,
          });
        }
      }
    }
  }

  return endpoints;
}

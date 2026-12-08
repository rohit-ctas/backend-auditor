export type EndpointStatus =
  | 'confirmed_runtime'
  | 'static_resolved'
  | 'static_partial'
  | 'documented_only'
  | 'unresolved_dynamic';

export type MiddlewareKind = 'auth' | 'validation' | 'ratelimit' | 'cors' | 'other' | 'unknown';

export interface MiddlewareRef {
  name: string;
  file?: string;
  line?: number;
  kind: MiddlewareKind;
}

export interface Endpoint {
  id: string;
  method: string;
  path: string;
  status: EndpointStatus;
  framework: 'express' | 'nestjs' | 'fastify' | 'openapi' | 'unknown';
  handler: {
    file: string;
    line: number;
    endLine?: number;
    name?: string;
  };
  middlewareChain: MiddlewareRef[];
  documentedIn?: string[];
  publicDecorator?: boolean;
  notes: string[];
}

export interface DiscoveryResult {
  projectRoot: string;
  frameworks: string[];
  endpoints: Endpoint[];
  counts: {
    total: number;
    byStatus: Record<EndpointStatus, number>;
    byMethod: Record<string, number>;
  };
  limitations: string[];
}

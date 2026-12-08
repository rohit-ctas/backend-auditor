import { defineConfig } from 'tsup';

export default defineConfig([
  {
    entry: {
      cli: 'src/cli.ts',
      index: 'src/index.ts',
    },
    format: ['esm'],
    dts: {
      resolve: ['@backend-auditor/core', '@backend-auditor/mcp-server'],
    },
    clean: true,
    sourcemap: true,
    target: 'node22',
    noExternal: ['@backend-auditor/core', '@backend-auditor/mcp-server'],
    banner: {
      js: '#!/usr/bin/env node',
    },
  },
  {
    entry: {
      runtime: 'src/runtime.ts',
    },
    format: ['esm', 'cjs'],
    dts: false,
    clean: false,
    sourcemap: true,
    target: 'node22',
    noExternal: ['@backend-auditor/core'],
  },
]);

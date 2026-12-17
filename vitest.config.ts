import { defineConfig } from 'vitest/config';
import path from 'node:path';

export default defineConfig({
  resolve: {
    alias: {
      '@backend-auditor/core/runtime': path.resolve(
        import.meta.dirname,
        'packages/core/src/runtime/index.ts',
      ),
      '@backend-auditor/core': path.resolve(import.meta.dirname, 'packages/core/src/index.ts'),
      '@backend-auditor/mcp-server': path.resolve(
        import.meta.dirname,
        'packages/mcp-server/src/index.ts',
      ),
      '@backend-auditor/cli': path.resolve(import.meta.dirname, 'packages/cli/src/index.ts'),
      '@backend-auditor/gateway': path.resolve(
        import.meta.dirname,
        'packages/gateway/src/index.ts',
      ),
    },
  },
  test: {
    globals: false,
    environment: 'node',
    include: ['packages/**/*.test.ts', 'tests/**/*.test.ts'],
    testTimeout: 30000,
  },
});

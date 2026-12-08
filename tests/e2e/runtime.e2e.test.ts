import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { discoverApis } from '@backend-auditor/core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(import.meta.dirname, '../..');
const RUNTIME_CJS = path.join(REPO_ROOT, 'packages/cli/dist/runtime.cjs');

describe('E2E M8: Runtime route observation preload hook', () => {
  let tmpAppDir: string;

  beforeEach(() => {
    tmpAppDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ba-runtime-e2e-'));
    fs.mkdirSync(path.join(tmpAppDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpAppDir, 'package.json'),
      JSON.stringify({
        name: 'runtime-demo',
        version: '1.0.0',
        dependencies: { express: '^4.21.0' },
      }),
    );
    // Minimal app simulating Express _router.stack on an http.Server request listener without needing npm install
    fs.writeFileSync(
      path.join(tmpAppDir, 'src/server.cjs'),
      `const http = require('node:http');
const express = () => {
  const fn = (req, res) => { res.end('ok'); };
  fn._router = {
    stack: [
      { route: { path: '/health', methods: { get: true } } },
      { route: { path: '/api/items/:id', methods: { get: true, post: true } } },
    ]
  };
  fn.get = () => {};
  fn.post = () => {};
  return fn;
};
const app = express();
app.get('/health', () => {});
app.get('/api/items/:id', () => {});
const server = http.createServer(app);
server.listen(0, '127.0.0.1', () => {
  server.close();
});
`,
    );
  });

  afterEach(() => {
    fs.rmSync(tmpAppDir, { recursive: true, force: true });
  });

  it('observes runtime routes via NODE_OPTIONS=--require without altering app code', async () => {
    const beforeSource = fs.readFileSync(path.join(tmpAppDir, 'src/server.cjs'), 'utf8');

    await execFileAsync(process.execPath, ['src/server.cjs'], {
      cwd: tmpAppDir,
      env: {
        ...process.env,
        NODE_OPTIONS: `--require ${RUNTIME_CJS}`,
        BACKEND_AUDITOR_ROOT: tmpAppDir,
      },
    });

    const afterSource = fs.readFileSync(path.join(tmpAppDir, 'src/server.cjs'), 'utf8');
    expect(afterSource).toBe(beforeSource);

    const runtimeJsonPath = path.join(tmpAppDir, '.backend-auditor/runtime-routes.json');
    expect(fs.existsSync(runtimeJsonPath)).toBe(true);

    const discovery = await discoverApis(tmpAppDir);
    const confirmed = discovery.endpoints.filter((e) => e.status === 'confirmed_runtime');
    expect(confirmed.length).toBeGreaterThanOrEqual(3);
    expect(confirmed.map((e) => `${e.method} ${e.path}`)).toEqual(
      expect.arrayContaining(['GET /health', 'GET /api/items/:id', 'POST /api/items/:id']),
    );
  });
});

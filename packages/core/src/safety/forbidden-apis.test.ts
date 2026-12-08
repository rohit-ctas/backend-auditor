import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * 5.6 (2) CI / Safety gate:
 * Fails the build if forbidden filesystem write APIs or raw child_process spawns
 * appear outside their strictly approved modules in packages/core/src.
 */
const CORE_SRC_DIR = path.resolve(import.meta.dirname, '..');

const FORBIDDEN_WRITE_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'fs writeFile*', regex: /\bwriteFile(?:Sync)?\b/ },
  { name: 'fs appendFile*', regex: /\bappendFile(?:Sync)?\b/ },
  { name: 'fs createWriteStream', regex: /\bcreateWriteStream\b/ },
  { name: 'fs mkdir*', regex: /\bmkdir(?:Sync)?\b/ },
  { name: 'fs rm*', regex: /\b(?:rm|rmdir|unlink)(?:Sync)?\b/ },
  { name: 'fs rename*', regex: /\brename(?:Sync)?\b/ },
  { name: 'fs copyFile* / cp*', regex: /\b(?:copyFile|cp)(?:Sync)?\b/ },
  { name: 'fs chmod/chown', regex: /\b(?:chmod|chown)(?:Sync)?\b/ },
];

const FORBIDDEN_EXEC_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'child_process import', regex: /from\s+['"](?:node:)?child_process['"]/ },
  {
    name: 'spawn/exec call',
    regex: /\b(?:exec|execSync|execFile|execFileSync|spawnSync|fork)\s*\(/,
  },
];

function walkTsFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkTsFiles(full));
    } else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) {
      results.push(full);
    }
  }
  return results;
}

describe('5.6(2) Forbidden API static guard', () => {
  it('allows fs write APIs ONLY in reports/store.ts and runtime/index.ts', () => {
    const files = walkTsFiles(CORE_SRC_DIR);
    const violations: string[] = [];

    for (const file of files) {
      const rel = path.relative(CORE_SRC_DIR, file).replace(/\\/g, '/');
      if (rel === 'reports/store.ts' || rel === 'runtime/index.ts') {
        continue;
      }
      const content = fs.readFileSync(file, 'utf8');
      for (const pat of FORBIDDEN_WRITE_PATTERNS) {
        if (pat.regex.test(content)) {
          violations.push(`${rel}: matched forbidden write API (${pat.name})`);
        }
      }
    }

    expect(violations).toEqual([]);
  });

  it('allows child_process / spawn ONLY in safety/exec.ts', () => {
    const files = walkTsFiles(CORE_SRC_DIR);
    const violations: string[] = [];

    for (const file of files) {
      const rel = path.relative(CORE_SRC_DIR, file).replace(/\\/g, '/');
      if (rel === 'safety/exec.ts') {
        continue;
      }
      const content = fs.readFileSync(file, 'utf8');
      for (const pat of FORBIDDEN_EXEC_PATTERNS) {
        if (pat.regex.test(content)) {
          violations.push(`${rel}: matched forbidden exec API (${pat.name})`);
        }
      }
    }

    expect(violations).toEqual([]);
  });
});

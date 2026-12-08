import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { execGuard } from './exec.js';
import { createFsJail, listJailedFiles, readJailedFile, resolveInsideRoot } from './fs-jail.js';
import { redactObject, redactSecrets, wrapUntrustedContent } from './redact.js';
import { SafetyError } from './types.js';

describe('M1 Safety Core', () => {
  let tmpRoot: string;
  let outsideDir: string;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ba-jail-root-'));
    outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ba-outside-'));
    fs.mkdirSync(path.join(tmpRoot, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmpRoot, 'src/app.ts'), 'const x = 1;\nconst y = 2;\n');
    fs.writeFileSync(
      path.join(tmpRoot, '.env'),
      'PORT=3000\nJWT_SECRET=super_secret_jwt_value_12345\nDATABASE_URL=postgres://admin:p4ssw0rd@localhost:5432/db\n',
    );
    fs.writeFileSync(
      path.join(tmpRoot, 'private.pem'),
      '-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----\n',
    );
    fs.mkdirSync(path.join(tmpRoot, '.git'), { recursive: true });
    fs.writeFileSync(path.join(tmpRoot, '.git/config'), '[core]\n');
    fs.mkdirSync(path.join(tmpRoot, 'node_modules/express'), { recursive: true });
    fs.writeFileSync(path.join(tmpRoot, 'node_modules/express/index.js'), 'module.exports = {};');
    fs.writeFileSync(path.join(tmpRoot, 'package.json'), '{"name":"demo","version":"1.0.0"}');
    fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'OUTSIDE_SECRET');
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  });

  describe('5.1 Filesystem jail', () => {
    it('rejects path traversal attempts (..)', () => {
      const jail = createFsJail(tmpRoot);
      expect(() => resolveInsideRoot(jail, '../secret.txt')).toThrow(SafetyError);
      expect(() => resolveInsideRoot(jail, 'src/../../outside')).toThrow(SafetyError);
      expect(() => resolveInsideRoot(jail, '/etc/passwd')).toThrow(SafetyError);
    });

    it('rejects symlink escape attempts', () => {
      const linkPath = path.join(tmpRoot, 'src/escape-link.txt');
      fs.symlinkSync(path.join(outsideDir, 'secret.txt'), linkPath);
      const jail = createFsJail(tmpRoot);
      expect(() => resolveInsideRoot(jail, 'src/escape-link.txt')).toThrow(SafetyError);

      const dirLink = path.join(tmpRoot, 'escape-dir');
      fs.symlinkSync(outsideDir, dirLink);
      expect(() => resolveInsideRoot(jail, 'escape-dir/secret.txt')).toThrow(SafetyError);
    });

    it('denies .git, private keys, and node_modules code files', () => {
      const jail = createFsJail(tmpRoot);
      expect(() => readJailedFile(jail, '.git/config')).toThrow(SafetyError);
      expect(() => readJailedFile(jail, 'private.pem')).toThrow(SafetyError);
      expect(() => readJailedFile(jail, 'node_modules/express/index.js')).toThrow(SafetyError);
    });

    it('reads .env files with key names only and values redacted', () => {
      const jail = createFsJail(tmpRoot);
      const result = readJailedFile(jail, '.env');
      expect(result.envKeysOnly).toBe(true);
      expect(result.untrusted_file_content).toContain('PORT=[REDACTED]');
      expect(result.untrusted_file_content).toContain('JWT_SECRET=[REDACTED]');
      expect(result.untrusted_file_content).toContain('DATABASE_URL=[REDACTED]');
      expect(result.untrusted_file_content).not.toContain('super_secret_jwt_value_12345');
      expect(result.untrusted_file_content).not.toContain('p4ssw0rd');
    });

    it('reads allowed source files inside untrusted_file_content envelope', () => {
      const jail = createFsJail(tmpRoot);
      const result = readJailedFile(jail, 'src/app.ts', { startLine: 1, endLine: 2 });
      expect(result.untrusted_file_content).toContain('const x = 1;');
      expect(result.file).toBe('src/app.ts');
      expect(result.startLine).toBe(1);
      expect(result.endLine).toBe(2);
    });

    it('listJailedFiles excludes .git, node_modules, and private keys', () => {
      const jail = createFsJail(tmpRoot);
      const files = listJailedFiles(jail);
      expect(files).toContain('src/app.ts');
      expect(files).toContain('package.json');
      expect(files).not.toContain('.git/config');
      expect(files).not.toContain('private.pem');
      expect(files).not.toContain('node_modules/express/index.js');
    });
  });

  describe('5.2 Process execution guard', () => {
    it('throws when spawning any binary outside the allowlist', async () => {
      await expect(execGuard('bash', ['-c', 'echo pwned'], tmpRoot)).rejects.toThrow(SafetyError);
      await expect(execGuard('rm', ['-rf', '/tmp/nope'], tmpRoot)).rejects.toThrow(SafetyError);
      await expect(execGuard('node', ['-e', 'console.log(1)'], tmpRoot)).rejects.toThrow(
        SafetyError,
      );
      await expect(execGuard('git', ['commit', '-m', 'x'], tmpRoot)).rejects.toThrow(SafetyError);
    });

    it('throws when npm is invoked with anything other than audit --json', async () => {
      await expect(execGuard('npm', ['install'], tmpRoot)).rejects.toThrow(SafetyError);
      await expect(execGuard('npm', ['audit', 'fix'], tmpRoot)).rejects.toThrow(SafetyError);
      await expect(execGuard('npm', ['run', 'build'], tmpRoot)).rejects.toThrow(SafetyError);
    });

    it('rejects disallowed flags or shell metacharacters on allowlisted binaries', async () => {
      await expect(execGuard('semgrep', ['--config', 'auto; rm -rf /'], tmpRoot)).rejects.toThrow(
        SafetyError,
      );
    });
  });

  describe('5.3 Output hygiene and redaction', () => {
    it('redacts common secret patterns and credentials', () => {
      const raw = [
        'const aws = "AKIAIOSFODNN7EXAMPLE";',
        'const gh = "ghp_1234567890abcdefghijklmnopqrstuv";',
        'const db = "postgres://user:mySuperSecretPass@db.internal:5432/prod";',
        'const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";',
        'const apiKey = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456";',
      ].join('\n');

      const redacted = redactSecrets(raw);
      expect(redacted).not.toContain('AKIAIOSFODNN7EXAMPLE');
      expect(redacted).not.toContain('ghp_1234567890abcdefghijklmnopqrstuv');
      expect(redacted).not.toContain('mySuperSecretPass');
      expect(redacted).not.toContain('dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U');
      expect(redacted).not.toContain('sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456');
      expect(redacted).toContain('[REDACTED');
    });

    it('redacts secrets recursively inside objects and wraps untrusted content', () => {
      const obj = { nested: { token: 'ghp_1234567890abcdefghijklmnopqrstuv' } };
      const cleaned = redactObject(obj);
      expect(cleaned.nested.token).not.toContain('ghp_');

      const wrapped = wrapUntrustedContent('src/a.ts', 'const a = 1;', 1, 1, 1, false);
      expect(wrapped.untrusted_file_content).toBe('const a = 1;');
      expect(wrapped.warning).toContain('UNTRUSTED');
    });
  });
});

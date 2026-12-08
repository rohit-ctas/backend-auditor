import fs from 'node:fs';
import path from 'node:path';
import { capOutputSize, redactSecrets, wrapUntrustedContent } from './redact.js';
import { SafetyError, type UntrustedContentEnvelope } from './types.js';

export interface FsJail {
  readonly root: string;
}

export interface ReadJailedOptions {
  startLine?: number;
  endLine?: number;
  maxBytes?: number;
}

const DENIED_DIR_NAMES = new Set(['.git', '.aws', '.gcp', '.ssh']);

const DENIED_FILE_BASENAMES = new Set([
  '.npmrc',
  '.netrc',
  'credentials.json',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
]);

const DENIED_EXTENSIONS = new Set(['.pem', '.key', '.p12', '.pfx', '.crt', '.cer', '.der', '.jks']);

const ALLOWED_NODE_MODULES_MANIFESTS = new Set([
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
]);

export function createFsJail(rootDir: string): FsJail {
  const abs = path.resolve(rootDir);
  if (!fs.existsSync(abs)) {
    throw new SafetyError('PATH_OUTSIDE_ROOT', `Project root does not exist: ${rootDir}`);
  }
  const realRoot = fs.realpathSync(abs);
  const stat = fs.statSync(realRoot);
  if (!stat.isDirectory()) {
    throw new SafetyError('PATH_OUTSIDE_ROOT', `Project root is not a directory: ${rootDir}`);
  }
  return { root: realRoot };
}

function isOutsideRoot(root: string, candidate: string): boolean {
  const rel = path.relative(root, candidate);
  return rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel);
}

function resolveRealPathOrNearestParent(targetPath: string): string {
  if (fs.existsSync(targetPath)) {
    return fs.realpathSync(targetPath);
  }
  const parts: string[] = [];
  let current = targetPath;
  while (!fs.existsSync(current)) {
    const parent = path.dirname(current);
    if (parent === current) {
      return targetPath;
    }
    parts.unshift(path.basename(current));
    current = parent;
  }
  return path.join(fs.realpathSync(current), ...parts);
}

export function isEnvFile(relPosixPath: string): boolean {
  const base = path.posix.basename(relPosixPath);
  return base === '.env' || base.startsWith('.env.');
}

export function isDeniedRelativePath(relPosixPath: string, allowEnvKeyRead = false): boolean {
  const segments = relPosixPath.split('/').filter(Boolean);
  if (segments.length === 0) return false;

  for (const seg of segments) {
    if (DENIED_DIR_NAMES.has(seg)) {
      return true;
    }
  }

  const base = segments[segments.length - 1] ?? '';

  if (segments[0] === 'node_modules') {
    if (!(segments.length <= 3 && ALLOWED_NODE_MODULES_MANIFESTS.has(base))) {
      return true;
    }
  }

  if (isEnvFile(relPosixPath)) {
    return !allowEnvKeyRead;
  }

  if (DENIED_FILE_BASENAMES.has(base)) {
    return true;
  }

  if (base.includes('service-account') && base.endsWith('.json')) {
    return true;
  }

  const ext = path.posix.extname(base).toLowerCase();
  if (DENIED_EXTENSIONS.has(ext)) {
    return true;
  }

  return false;
}

/**
 * Resolves a user/model-supplied path inside the jailed root, blocking `..`,
 * absolute paths outside root, symlink escapes, and sensitive deny-listed files.
 */
export function resolveInsideRoot(
  jail: FsJail,
  targetPath: string,
  opts?: { allowEnvKeyRead?: boolean },
): { realPath: string; relPath: string } {
  if (targetPath.includes('\0')) {
    throw new SafetyError('PATH_OUTSIDE_ROOT', 'Null byte in path is forbidden');
  }

  if (path.isAbsolute(targetPath)) {
    const normalizedAbs = path.resolve(targetPath);
    if (isOutsideRoot(jail.root, normalizedAbs)) {
      throw new SafetyError(
        'PATH_OUTSIDE_ROOT',
        `Absolute path outside project root: ${targetPath}`,
      );
    }
  }

  const candidate = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(jail.root, targetPath);

  if (isOutsideRoot(jail.root, candidate)) {
    throw new SafetyError('PATH_OUTSIDE_ROOT', `Path traversal rejected: ${targetPath}`);
  }

  const realResolved = resolveRealPathOrNearestParent(candidate);
  if (isOutsideRoot(jail.root, realResolved)) {
    throw new SafetyError('SYMLINK_ESCAPE', `Symlink escape rejected: ${targetPath}`);
  }

  const relPosix = path.relative(jail.root, realResolved).split(path.sep).join('/');
  if (isDeniedRelativePath(relPosix, opts?.allowEnvKeyRead ?? false)) {
    throw new SafetyError('DENIED_PATH', `Access to sensitive path is denied: ${relPosix}`);
  }

  return { realPath: realResolved, relPath: relPosix };
}

/**
 * Reads a file using explicit read-only flags (`O_RDONLY`), enforcing path jail,
 * `.env` key-only masking, secret redaction, line slicing, and size caps.
 */
export function readJailedFile(
  jail: FsJail,
  targetPath: string,
  options: ReadJailedOptions = {},
): UntrustedContentEnvelope {
  const { realPath, relPath } = resolveInsideRoot(jail, targetPath, { allowEnvKeyRead: true });
  const envMode = isEnvFile(relPath);

  const stat = fs.lstatSync(realPath);
  if (stat.isSymbolicLink()) {
    const linkTarget = fs.realpathSync(realPath);
    if (isOutsideRoot(jail.root, linkTarget)) {
      throw new SafetyError('SYMLINK_ESCAPE', `Symlink escape rejected: ${relPath}`);
    }
  }
  if (!stat.isFile()) {
    throw new SafetyError('DENIED_PATH', `Target is not a regular file: ${relPath}`);
  }

  const maxReadBytes = Math.min(options.maxBytes ?? 65536, 262144);
  const fd = fs.openSync(realPath, fs.constants.O_RDONLY);
  let rawText: string;
  try {
    const readCap = Math.min(stat.size, 512 * 1024);
    const buf = Buffer.allocUnsafe(readCap);
    const bytesRead = fs.readSync(fd, buf, 0, readCap, 0);
    rawText = buf.subarray(0, bytesRead).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }

  const allLines = rawText.split(/\r?\n/);
  const totalLines = allLines.length;
  const startLine = Math.max(1, options.startLine ?? 1);
  const endLine = Math.min(totalLines, options.endLine ?? Math.min(totalLines, startLine + 399));

  const selectedLines = allLines.slice(startLine - 1, endLine);
  let processed: string;

  if (envMode) {
    processed = selectedLines
      .map((line) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) return trimmed;
        const eqIdx = line.indexOf('=');
        if (eqIdx === -1) return '[REDACTED_LINE]';
        const key = line.slice(0, eqIdx).trim();
        return `${key}=[REDACTED]`;
      })
      .join('\n');
  } else {
    processed = redactSecrets(selectedLines.join('\n'));
  }

  const capped = capOutputSize(processed, maxReadBytes);
  return wrapUntrustedContent(
    relPath,
    capped.text,
    startLine,
    endLine,
    totalLines,
    capped.truncated || stat.size > 512 * 1024,
    envMode,
  );
}

/**
 * Reads raw UTF-8 text internally inside core for static analysis (still jailed, still read-only,
 * denies .env, .git, keys, and node_modules). Never returned directly to MCP without redaction.
 */
export function readJailedSourceInternal(
  jail: FsJail,
  targetPath: string,
): { relPath: string; content: string } {
  const { realPath, relPath } = resolveInsideRoot(jail, targetPath, { allowEnvKeyRead: false });
  const stat = fs.statSync(realPath);
  if (!stat.isFile()) {
    throw new SafetyError('DENIED_PATH', `Not a file: ${relPath}`);
  }
  const fd = fs.openSync(realPath, fs.constants.O_RDONLY);
  try {
    const readCap = Math.min(stat.size, 2 * 1024 * 1024);
    const buf = Buffer.allocUnsafe(readCap);
    const bytesRead = fs.readSync(fd, buf, 0, readCap, 0);
    return { relPath, content: buf.subarray(0, bytesRead).toString('utf8') };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Lists all readable project files inside the jail (excluding .git, node_modules, .backend-auditor, denied secrets).
 */
export function listJailedFiles(
  jail: FsJail,
  opts?: { extensions?: string[]; includeEnvFiles?: boolean; maxFiles?: number },
): string[] {
  const results: string[] = [];
  const maxFiles = opts?.maxFiles ?? 5000;
  const exts = opts?.extensions ? new Set(opts.extensions.map((e) => e.toLowerCase())) : null;

  function walk(absDir: string): void {
    if (results.length >= maxFiles) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (results.length >= maxFiles) return;
      const absChild = path.join(absDir, entry.name);
      if (entry.isSymbolicLink()) {
        try {
          const realChild = fs.realpathSync(absChild);
          if (isOutsideRoot(jail.root, realChild)) continue;
        } catch {
          continue;
        }
      }

      const relPosix = path.relative(jail.root, absChild).split(path.sep).join('/');
      if (
        entry.name === '.git' ||
        entry.name === 'node_modules' ||
        entry.name === '.backend-auditor' ||
        entry.name === 'dist' ||
        entry.name === 'coverage'
      ) {
        continue;
      }

      if (entry.isDirectory()) {
        if (!isDeniedRelativePath(relPosix, false)) {
          walk(absChild);
        }
        continue;
      }

      if (entry.isFile()) {
        if (isDeniedRelativePath(relPosix, opts?.includeEnvFiles ?? false)) {
          continue;
        }
        if (exts) {
          const ext = path.extname(entry.name).toLowerCase();
          if (!exts.has(ext)) continue;
        }
        results.push(relPosix);
      }
    }
  }

  walk(jail.root);
  return results.sort();
}

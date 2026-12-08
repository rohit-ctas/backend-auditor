import { spawn } from 'node:child_process';
import { createFsJail } from './fs-jail.js';
import { redactSecrets } from './redact.js';
import { type AllowedBinary, type ExecResult, SafetyError } from './types.js';

const ALLOWED_BINARIES = new Set<AllowedBinary>(['semgrep', 'osv-scanner', 'gitleaks', 'npm']);

const UNSAFE_ARG_CHARS = /[;|&$`><\n\r\0]/;

export interface ExecGuardOptions {
  timeoutMs?: number;
  maxOutputBytes?: number;
}

function validateArgs(binary: AllowedBinary, args: string[]): void {
  for (const arg of args) {
    if (UNSAFE_ARG_CHARS.test(arg)) {
      throw new SafetyError('ARGS_NOT_ALLOWED', `Unsafe characters in argument for ${binary}`);
    }
  }

  if (binary === 'npm') {
    const joined = args.join(' ');
    const allowedNpm =
      joined === '--version' || joined === 'audit --json' || joined === 'audit --json --omit=dev';
    if (!allowedNpm) {
      throw new SafetyError(
        'ARGS_NOT_ALLOWED',
        `npm is restricted to 'audit --json' or '--version'; got: ${joined}`,
      );
    }
    return;
  }

  if (binary === 'semgrep') {
    if (args.length === 1 && args[0] === '--version') return;
    const hasExec = args.some((a) => a === '--exec' || a.startsWith('--exec='));
    if (hasExec) {
      throw new SafetyError('ARGS_NOT_ALLOWED', 'semgrep --exec is forbidden');
    }
    const validScan =
      args[0] === 'scan' && args.includes('--json') && args[args.length - 1] === '.';
    if (!validScan) {
      throw new SafetyError(
        'ARGS_NOT_ALLOWED',
        `semgrep args must match 'scan --json ... .' or '--version'`,
      );
    }
    return;
  }

  if (binary === 'osv-scanner') {
    if (args.length === 1 && args[0] === '--version') return;
    const validOsv =
      (args[0] === 'scan' && args.includes('--format') && args.includes('json')) ||
      (args.includes('--format') && args.includes('json') && args.includes('.'));
    if (!validOsv) {
      throw new SafetyError(
        'ARGS_NOT_ALLOWED',
        `osv-scanner args must request JSON scan or '--version'`,
      );
    }
    return;
  }

  if (binary === 'gitleaks') {
    if (args.length === 1 && args[0] === '--version') return;
    const validGitleaks =
      args[0] === 'detect' &&
      args.includes('--no-git') &&
      (args.includes('--report-format') || args.includes('-f'));
    if (!validGitleaks) {
      throw new SafetyError(
        'ARGS_NOT_ALLOWED',
        `gitleaks args must use 'detect --no-git' with JSON report output or '--version'`,
      );
    }
  }
}

function buildScrubbedEnv(): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: process.env.HOME ?? '/tmp',
    LANG: process.env.LANG ?? 'C.UTF-8',
    LC_ALL: 'C.UTF-8',
    NO_COLOR: '1',
    SEMGREP_SEND_METRICS: 'off',
  };
}

/**
 * Spawns an allowlisted security scanner binary without a shell, with scrubbed environment,
 * jailed working directory, timeout, and output size cap.
 */
export async function execGuard(
  binary: string,
  args: string[],
  projectRoot: string,
  options: ExecGuardOptions = {},
): Promise<ExecResult> {
  if (!ALLOWED_BINARIES.has(binary as AllowedBinary)) {
    throw new SafetyError(
      'BINARY_NOT_ALLOWED',
      `Binary '${binary}' is not in allowlist (semgrep, osv-scanner, gitleaks, npm audit)`,
    );
  }

  const allowedBinary = binary as AllowedBinary;
  validateArgs(allowedBinary, args);

  const jail = createFsJail(projectRoot);
  const timeoutMs = options.timeoutMs ?? 60_000;
  const maxOutputBytes = options.maxOutputBytes ?? 5 * 1024 * 1024;

  return new Promise<ExecResult>((resolve, reject) => {
    const child = spawn(allowedBinary, args, {
      cwd: jail.root,
      env: buildScrubbedEnv(),
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let totalBytes = 0;
    let timedOut = false;
    let truncated = false;
    let settled = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);

    const onChunk = (target: Buffer[]) => (chunk: Buffer) => {
      if (totalBytes >= maxOutputBytes) {
        truncated = true;
        child.kill('SIGKILL');
        return;
      }
      const remaining = maxOutputBytes - totalBytes;
      if (chunk.byteLength > remaining) {
        target.push(chunk.subarray(0, remaining));
        totalBytes += remaining;
        truncated = true;
        child.kill('SIGKILL');
      } else {
        target.push(chunk);
        totalBytes += chunk.byteLength;
      }
    };

    child.stdout.on('data', onChunk(stdoutChunks));
    child.stderr.on('data', onChunk(stderrChunks));

    child.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      if (err.code === 'ENOENT') {
        resolve({
          exitCode: 127,
          stdout: '',
          stderr: `${allowedBinary} binary not found on PATH`,
          timedOut: false,
          truncated: false,
          binaryNotFound: true,
        });
        return;
      }
      reject(err);
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      resolve({
        exitCode: code ?? 1,
        stdout: redactSecrets(Buffer.concat(stdoutChunks).toString('utf8')),
        stderr: redactSecrets(Buffer.concat(stderrChunks).toString('utf8')),
        timedOut,
        truncated,
      });
    });
  });
}

export async function checkScannerAvailable(
  binary: AllowedBinary,
  projectRoot: string,
): Promise<{ available: boolean; version?: string }> {
  const res = await execGuard(binary, ['--version'], projectRoot, { timeoutMs: 10_000 });
  if (res.binaryNotFound || res.exitCode !== 0) {
    return { available: false };
  }
  return {
    available: true,
    version: res.stdout.trim().split('\n')[0] || 'installed',
  };
}

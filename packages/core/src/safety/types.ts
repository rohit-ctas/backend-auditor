export class SafetyError extends Error {
  readonly code:
    | 'PATH_OUTSIDE_ROOT'
    | 'SYMLINK_ESCAPE'
    | 'DENIED_PATH'
    | 'BINARY_NOT_ALLOWED'
    | 'ARGS_NOT_ALLOWED'
    | 'EXEC_TIMEOUT'
    | 'OUTPUT_LIMIT_EXCEEDED'
    | 'WRITE_OUTSIDE_STORE';

  constructor(code: SafetyError['code'], message: string) {
    super(message);
    this.name = 'SafetyError';
    this.code = code;
  }
}

export interface UntrustedContentEnvelope {
  untrusted_file_content: string;
  warning: string;
  file: string;
  startLine: number;
  endLine: number;
  totalLines: number;
  truncated: boolean;
  envKeysOnly?: boolean;
}

export type AllowedBinary = 'semgrep' | 'osv-scanner' | 'gitleaks' | 'npm';

export interface ExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  truncated: boolean;
  binaryNotFound?: boolean;
}

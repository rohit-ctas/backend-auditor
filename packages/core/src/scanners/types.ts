import type { Finding } from '../findings/types.js';

export type ScanKind = 'deps' | 'secrets' | 'sast';
export type ScanJobStatus = 'running' | 'completed' | 'skipped' | 'failed';

export interface ScanOutput {
  kind: ScanKind;
  scannerUsed: string;
  degraded: boolean;
  findings: Finding[];
  notes: string[];
}

export interface ScanJob {
  jobId: string;
  kind: ScanKind;
  projectRoot: string;
  status: ScanJobStatus;
  startedAt: string;
  completedAt?: string;
  result?: ScanOutput;
  error?: string;
}

import crypto from 'node:crypto';
import { redactObject } from '../safety/index.js';
import { runSecretsScan } from './gitleaks.js';
import { runDepsScan } from './osv.js';
import { runSastScan } from './semgrep.js';
import type { ScanJob, ScanKind, ScanOutput } from './types.js';

const jobs = new Map<string, ScanJob>();

async function executeScan(projectRoot: string, kind: ScanKind): Promise<ScanOutput> {
  switch (kind) {
    case 'deps':
      return runDepsScan(projectRoot);
    case 'secrets':
      return runSecretsScan(projectRoot);
    case 'sast':
      return runSastScan(projectRoot);
  }
}

export function startScanJob(projectRoot: string, kind: ScanKind): ScanJob {
  const jobId = crypto.randomUUID();
  const job: ScanJob = {
    jobId,
    kind,
    projectRoot,
    status: 'running',
    startedAt: new Date().toISOString(),
  };
  jobs.set(jobId, job);

  void executeScan(projectRoot, kind)
    .then((result) => {
      job.result = redactObject(result);
      job.status =
        result.degraded && result.findings.length === 0 && result.scannerUsed === 'none'
          ? 'skipped'
          : 'completed';
      job.completedAt = new Date().toISOString();
    })
    .catch((err: unknown) => {
      job.status = 'failed';
      job.error = err instanceof Error ? err.message : String(err);
      job.completedAt = new Date().toISOString();
    });

  return { ...job };
}

export async function runScanSync(projectRoot: string, kind: ScanKind): Promise<ScanJob> {
  const jobId = crypto.randomUUID();
  const startedAt = new Date().toISOString();
  const result = redactObject(await executeScan(projectRoot, kind));
  const job: ScanJob = {
    jobId,
    kind,
    projectRoot,
    status:
      result.degraded && result.findings.length === 0 && result.scannerUsed === 'none'
        ? 'skipped'
        : 'completed',
    startedAt,
    completedAt: new Date().toISOString(),
    result,
  };
  jobs.set(jobId, job);
  return job;
}

export function getScanJobStatus(jobId: string): ScanJob | undefined {
  const job = jobs.get(jobId);
  return job ? redactObject(job) : undefined;
}

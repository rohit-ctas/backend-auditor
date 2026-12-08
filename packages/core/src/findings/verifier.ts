import crypto from 'node:crypto';
import {
  createFsJail,
  readJailedSourceInternal,
  redactObject,
  redactSecrets,
} from '../safety/index.js';
import type { Finding } from './types.js';

export class EvidenceVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EvidenceVerificationError';
  }
}

export type RecordFindingInput = Omit<Finding, 'id' | 'createdAt'>;

function normalizeWhitespace(s: string): string {
  return s.replace(/\s+/g, ' ').trim();
}

/**
 * Verifies that the finding's file exists inside the jail, line numbers are valid,
 * and the quoted snippet actually matches the source lines (after optional secret redaction).
 * Rejects hallucinated or mismatched findings.
 */
export function verifyFindingEvidence(projectRoot: string, input: RecordFindingInput): Finding {
  const jail = createFsJail(projectRoot);
  const { file, startLine, endLine, snippet } = input.location;

  if (!snippet?.trim()) {
    throw new EvidenceVerificationError('Finding snippet must be a non-empty code quote.');
  }
  if (startLine < 1 || endLine < startLine) {
    throw new EvidenceVerificationError(
      `Invalid line range: startLine=${startLine}, endLine=${endLine}.`,
    );
  }

  let content: string;
  let relPath: string;
  try {
    const read = readJailedSourceInternal(jail, file);
    content = read.content;
    relPath = read.relPath;
  } catch (err) {
    throw new EvidenceVerificationError(
      `Finding file '${file}' could not be read inside project root: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const lines = content.split(/\r?\n/);
  if (endLine > lines.length) {
    throw new EvidenceVerificationError(
      `Line range ${startLine}-${endLine} exceeds file length (${lines.length} lines) in ${relPath}.`,
    );
  }

  const actualSlice = lines.slice(startLine - 1, endLine).join('\n');
  const redactedSlice = redactSecrets(actualSlice);

  const normActual = normalizeWhitespace(actualSlice);
  const normRedacted = normalizeWhitespace(redactedSlice);
  const normSnippet = normalizeWhitespace(snippet);

  const matchesActual = normActual.includes(normSnippet);
  const matchesRedacted = normRedacted.includes(normSnippet);

  if (!matchesActual && !matchesRedacted) {
    throw new EvidenceVerificationError(
      `Quoted snippet does not match source code at ${relPath}:${startLine}-${endLine}.`,
    );
  }

  const id = crypto
    .createHash('sha256')
    .update(`${input.source}|${input.title}|${relPath}|${startLine}|${endLine}`)
    .digest('hex')
    .slice(0, 16);

  return redactObject({
    ...input,
    id,
    location: {
      file: relPath,
      startLine,
      endLine,
      snippet: redactSecrets(snippet.trim()),
    },
    createdAt: new Date().toISOString(),
  });
}

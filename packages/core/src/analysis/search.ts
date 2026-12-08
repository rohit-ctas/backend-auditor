import {
  createFsJail,
  listJailedFiles,
  readJailedSourceInternal,
  redactSecrets,
} from '../safety/index.js';

export interface SearchMatch {
  file: string;
  line: number;
  untrusted_line_content: string;
}

export interface SearchCodeResult {
  query: string;
  totalMatches: number;
  matches: SearchMatch[];
  truncated: boolean;
}

export function searchJailedCode(
  projectRoot: string,
  query: string,
  opts?: { isRegex?: boolean; fileExtension?: string; limit?: number; offset?: number },
): SearchCodeResult {
  const jail = createFsJail(projectRoot);
  const files = listJailedFiles(jail, {
    extensions: opts?.fileExtension ? [opts.fileExtension] : undefined,
  });

  let matcher: RegExp;
  if (opts?.isRegex) {
    matcher = new RegExp(query, 'i');
  } else {
    const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    matcher = new RegExp(escaped, 'i');
  }

  const allMatches: SearchMatch[] = [];
  const cap = 500;

  for (const rel of files) {
    if (allMatches.length >= cap) break;
    try {
      const { content } = readJailedSourceInternal(jail, rel);
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const lineText = lines[i] ?? '';
        if (matcher.test(lineText)) {
          allMatches.push({
            file: rel,
            line: i + 1,
            untrusted_line_content: redactSecrets(lineText.trim().slice(0, 300)),
          });
          if (allMatches.length >= cap) break;
        }
      }
    } catch {
      // skip binary/unreadable
    }
  }

  const offset = Math.max(0, opts?.offset ?? 0);
  const limit = Math.min(100, Math.max(1, opts?.limit ?? 50));
  const paged = allMatches.slice(offset, offset + limit);

  return {
    query,
    totalMatches: allMatches.length,
    matches: paged,
    truncated: allMatches.length >= cap || offset + limit < allMatches.length,
  };
}

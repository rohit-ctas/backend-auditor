# Threat Model

## Assets Protected
1. **Audited project source tree & working tree integrity** — must remain byte-identical outside `.backend-auditor/`.
2. **Secrets & credentials** (`.env*`, `*.pem`, `*.key`, `.aws/`, `.npmrc`, hardcoded API keys/JWTs/DB URIs) — must never leave the machine unredacted.
3. **Host system** — must never run arbitrary commands or write outside `.backend-auditor/`.

## Controls Enforced in Code
| Threat | Control | Verification |
|---|---|---|
| Path traversal (`..`) & symlink escape | `resolveInsideRoot()` with `realpathSync` check (`packages/core/src/safety/fs-jail.ts`) | `safety.test.ts` |
| Accidental file write / deletion in target repo | CI static guard (`forbidden-apis.test.ts`) permits fs write APIs ONLY in `reports/store.ts` and `runtime/index.ts` | `forbidden-apis.test.ts`, E2E tree hash test |
| Command injection / arbitrary binary spawn | `execGuard()` allowlists only `semgrep`, `osv-scanner`, `gitleaks`, `npm audit --json` with `shell: false` and scrubbed env | `safety.test.ts` |
| Secret leakage to LLM or reports | `.env` key-only masking, `redactSecrets()` & `redactObject()` on all MCP/scanner/report outputs | `safety.test.ts`, `scanners.test.ts` |
| Prompt injection inside audited code comments | All file reads wrapped in `{ untrusted_file_content, warning }` envelope; server enforces limits | E2E prompt injection test |
| Hallucinated LLM findings | `verifyFindingEvidence()` rejects findings with non-existent file, bad lines, or mismatched snippets | `reports.test.ts`, E2E MCP test |
| Live verification mutating production | Disabled by default; staging `allowedBaseUrls`, production-host block, `GET/HEAD/OPTIONS`-only method guard, static write-call reachability block | `live.e2e.test.ts` |
| Hosted gateway token compromise | `Authorization: Bearer` only (query-string keys rejected), SHA-256 + `timingSafeEqual`, key revoke/rotate, `projectId` scoped from key | `gateway.e2e.test.ts` |

# Backend Auditor

Read-only API inventory, auth-coverage matrix, and security auditor for Node.js backends (Express, NestJS, Fastify) exposed to Claude over MCP.

## Features
- **Strict Read-Only Architecture:** Filesystem jail (`realpath` symlink & `..` defense), explicit `O_RDONLY` reads, secret redaction, allowlisted process execution (`semgrep`, `osv-scanner`, `gitleaks`, `npm audit --json`), and CI static guard forbidding write/exec APIs outside approved modules.
- **API Discovery & OpenAPI Reconciliation:** Extracts Express, NestJS, and Fastify routes with middleware/guard/hook ordering and reconciles with OpenAPI/Swagger specs, reporting `confirmed_runtime`, `static_resolved`, `static_partial`, `documented_only`, and `unresolved_dynamic`.
- **Auth Coverage Matrix & BOLA/IDOR Indicators:** Classifies endpoints as `protected`, `public`, or `unknown`, and flags `:id` handlers lacking authenticated user ownership checks.
- **Evidence-Verified Findings & Reports:** Rejects findings whose file, line range, or quoted snippet does not match source code. Generates Markdown, JSON, self-contained HTML, and SARIF 2.1.0 reports.

## Quick Start (under 5 minutes)

```bash
# 1. Check installed scanners & Node >= 22
npx @rohit_undhad/backend-auditor doctor --root /path/to/your-backend

# 2. Initialize .backend-auditor/backend-auditor.config.json
npx @rohit_undhad/backend-auditor init --root /path/to/your-backend

# 3. Inspect API inventory & auth coverage locally
npx @rohit_undhad/backend-auditor status --root /path/to/your-backend

# 4. Connect to Claude Code over stdio MCP
claude mcp add backend-auditor -- npx @rohit_undhad/backend-auditor serve --root /path/to/your-backend
```

See [docs/CLAUDE_CONFIG.md](./docs/CLAUDE_CONFIG.md), [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md), and [docs/HOSTED_GATEWAY.md](./docs/HOSTED_GATEWAY.md).

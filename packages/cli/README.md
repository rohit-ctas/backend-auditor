# Backend Auditor CLI & Local MCP Server

The API inventory and auth-coverage auditor for Node.js backends (Express, NestJS, Fastify), exposed over local stdio MCP.

```bash
npx @rohit_undhad/backend-auditor doctor --root .
npx @rohit_undhad/backend-auditor init --root .
npx @rohit_undhad/backend-auditor status --root .
npx @rohit_undhad/backend-auditor serve --root .
npx @rohit_undhad/backend-auditor report --root . --format sarif
```

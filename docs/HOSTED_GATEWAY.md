# Hosted Gateway Deployment (Optional Phase 10)

`@backend-auditor/gateway` exposes the MCP server over **Streamable HTTP** (`POST /mcp`, `GET /mcp`, `DELETE /mcp`) with `Authorization: Bearer ba_live_<64-hex>` authentication and optional **MongoDB** persistence via `MONGODB_URL`.

- Keys are 256-bit random values stored as SHA-256 hashes (`api_keys` collection in MongoDB when `MONGODB_URL` is set, or in-memory for local testing) and verified with `crypto.timingSafeEqual`.
- Query string credentials (`?key=`, `?token=`, `?api_key=`) are rejected with HTTP 400.

## Run Locally with MongoDB

1. Copy `.env.example` to `.env` (gitignored) and set `MONGODB_URL`:
   ```env
   MONGODB_URL=mongodb://username:password@host:27017/backend-auditor?authSource=admin
   PORT=8787
   HOST=0.0.0.0
   ```
2. Issue an API key for a project:
   ```bash
   npm run key:create -w @backend-auditor/gateway -- --project my-api --root /path/to/backend --label prod
   ```
3. Start the gateway server:
   ```bash
   npm start -w @backend-auditor/gateway
   ```

## Docker

```bash
docker build -f packages/gateway/Dockerfile -t backend-auditor-gateway .
docker run --env-file .env -p 8787:8787 backend-auditor-gateway
```

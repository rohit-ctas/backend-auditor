# Connecting Backend Auditor to Claude

## Claude Code (CLI)
```bash
claude mcp add backend-auditor -- npx @rohit_undhad/backend-auditor serve --root /path/to/backend
```

Then ask Claude:
> Use the `full_audit` prompt on this project.

## Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "backend-auditor": {
      "command": "npx",
      "args": [
        "-y",
        "@rohit_undhad/backend-auditor",
        "serve",
        "--root",
        "/absolute/path/to/your/backend"
      ]
    }
  }
}
```

## Experimental Runtime Route Observation (M8)
Start your Express app with the preload hook to add `confirmed_runtime` route verification:
```bash
NODE_OPTIONS="--require @rohit_undhad/backend-auditor/runtime" node src/server.js
```
(Writes only `.backend-auditor/runtime-routes.json`.)

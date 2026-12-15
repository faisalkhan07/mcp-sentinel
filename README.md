# MCP Sentinel

A secure Model Context Protocol (MCP) toolkit in Python, built phase by phase:
servers → gateway (auth, permissions) → injection scanner → agent evals → observability.

> TODO(you): add an architecture diagram and a 60-second demo GIF here.

## Quickstart

```powershell
uv sync
uv run pytest
uv run fastmcp dev src/sentinel/servers/notes/server.py   # MCP Inspector
```

## Add to an MCP client (e.g. Antigravity)

```json
{
  "command": "uv",
  "args": ["--directory", "<path-to-this-repo>", "run", "sentinel-notes"],
  "env": { "SENTINEL_NOTES_DIR": "<path-to-your-notes>" }
}
```

## Roadmap

| Phase | Deliverable | Status |
|---|---|---|
| 1 | Notes MCP server | in progress |
| 2 | Gateway: auth, permissions, rate limits | planned |
| 3 | Prompt-injection scanner | planned |
| 4 | Agent eval suite | planned |
| 5 | Tracing + dashboard | planned |

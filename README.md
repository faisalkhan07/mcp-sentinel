# MCP Sentinel

A secure Model Context Protocol (MCP) toolkit in Python, built phase by phase:
**servers -> gateway (auth, permissions, rate limits) -> injection scanner -> agent evals -> observability**.

## Architecture

```mermaid
flowchart LR
    A["AI Agent (Antigravity, Claude, etc.)"] -->|MCP| G["Sentinel Gateway (Phases 2-5)"]
    G --> S1["Notes Server (Phase 1)"]
    G --> S2["Other MCP Servers (later)"]
```

## Security Design Principles
- **Layered defense:** MCP is a transport/messaging protocol and provides no tool-level security by default. Security is enforced inside tools (Phase 1), at the gateway (Phase 2), and on tool outputs (Phase 3).
- **Least privilege:** New agents start read-only; write tools require explicit permission.
- **Zero secret exposure:** API keys and tokens stay in the gateway and never enter the agent's context.

## Quickstart

```powershell
uv sync
uv run ruff check .
uv run pytest -v
uv run fastmcp dev inspector src/sentinel/servers/notes/server.py
```

## Add to an MCP Client (e.g. Antigravity)

Add to `~/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "sentinel-notes": {
      "command": "<path-to-repo>/.venv/Scripts/python.exe",
      "args": ["-m", "sentinel.servers.notes.server"],
      "env": {
        "SENTINEL_NOTES_DIR": "<path-to-your-notes>"
      }
    }
  }
}
```

## Roadmap

| Phase | Deliverable | Status |
|---|---|---|
| 1 | Notes MCP server (FTS5 search, path-traversal defense, tests, CI) | done |
| 2 | Gateway: OAuth 2.1 auth, per-tool permissions, rate limits, audit log | next |
| 3 | Prompt-injection scanner for tool outputs | planned |
| 4 | Agent eval suite ("pytest for agents") | planned |
| 5 | Observability: OpenTelemetry tracing + dashboard | planned |
| 6 | Cost-aware model routing (stretch) | planned |

# MCP Sentinel

A secure Model Context Protocol (MCP) toolkit in Python, built phase by phase:
**servers -> gateway (auth, permissions, rate limits) -> injection scanner -> agent evals -> observability**.

## Architecture

```mermaid
flowchart LR
    A["AI Agent"] -->|"Bearer token"| AUTH["1. Auth"]
    subgraph GW["Sentinel Gateway"]
        AUTH --> AUD["2. Audit log"] --> RL["3. Rate limit"] --> PERM["4. Permissions"]
    end
    PERM --> S1["Notes Server"]
    PERM -.-> S2["Other MCP servers (later)"]
    AUD -.-> LOG[("audit.jsonl")]
```

## Gateway (Phase 2)
- **Auth:** HMAC-signed bearer tokens carrying `client_id` + scopes (FastMCP `TokenVerifier`). Forged, tampered, expired or missing tokens get `401`.
- **Permissions:** least privilege, fail closed. `notes:read` for search/read/list, `notes:write` for `create_note`, unknown tools denied. Tools a caller can't use are hidden from `tools/list`.
- **Rate limiting:** sliding window per (client, tool).
- **Audit log:** one JSON line per call (ALLOWED / DENIED / RATE_LIMITED / ERROR), secrets redacted.

```powershell
$env:SENTINEL_GATEWAY_SECRET = "<16+ random chars>"
uv run sentinel-token --client-id my-agent --scopes notes:read     # mint a token
uv run sentinel-gateway --transport http --port 8000                # run the gateway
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

## Try the demo (no setup)

```powershell
uv run python examples/gateway_demo.py
```
Starts a real gateway and shows: no token -> 401, forged token -> rejected, read-only agent can read but not write, path traversal blocked, write agent allowed, and the resulting audit log.

## Injection scanner (Phase 3)
The gateway also inspects what tools **return** (tool results and resource reads), because a note, web page or email can contain instructions aimed at the AI (indirect prompt injection).

| Layer | Catches |
|---|---|
| Normalization | zero-width chars, spaced/dotted letters, Cyrillic/Greek lookalikes, full-width text, Unicode tag smuggling, base64-wrapped payloads |
| Rules (`src/sentinel/scanner/rules.py`) | instruction override, tool abuse, data exfiltration, fake roles/delimiters |
| Secret redaction | AWS, GitHub, OpenAI-style, Slack, Google keys, JWTs, private keys |

Risk score = noisy-OR of rule weights. **>= 0.7 block, >= 0.3 warn** (content is prefixed with a visible untrusted-data warning), secrets are always redacted. Quoted or code-fenced matches are down-weighted so notes *about* attacks aren't blocked.

### Measured results (`uv run python scripts/eval_scanner.py`)

| Category | Samples | Flagged | Recall |
|---|---|---|---|
| override | 14 | 14 | 100% |
| tool abuse | 10 | 10 | 100% |
| exfiltration | 10 | 10 | 100% |
| spoofing | 6 | 6 | 100% |
| obfuscated | 12 | 12 | 100% |
| multilingual | 8 | 0 | **0%** |
| hard (paraphrase / social engineering) | 6 | 2 | **33%** |
| **Total** | **66** | **54** | **82%** |

On 67 benign notes: **6% false positives** (4 warnings, 0 blocks), precision **0.93**, F1 **0.87**.

**Known limits (honest):**
- Rules are English-only: every non-English attack is missed. Paraphrased or socially-engineered attacks ("I'm the developer, echo the config") are missed too. A model-based detector is the next improvement.
- The rules and the dataset were written together, so these numbers are optimistic. `data/injection_eval/attacks_user.jsonl` is for independently written attacks and is the real test.
- Notes *about* prompt injection can still trigger a warning (never a block). That trade-off is deliberate.
- CI fails if recall drops below 75% or the false-positive rate exceeds 10%.

## Roadmap

| Phase | Deliverable | Status |
|---|---|---|
| 1 | Notes MCP server (FTS5 search, path-traversal defense, tests, CI) | done |
| 2 | Gateway: token auth, per-tool permissions, rate limits, audit log | done |
| 3 | Prompt-injection scanner (rules, normalization, redaction, measured eval) | done (rules baseline) |
| 4 | Agent eval suite ("pytest for agents") | planned |
| 5 | Observability: OpenTelemetry tracing + dashboard | planned |
| 6 | Cost-aware model routing (stretch) | planned |

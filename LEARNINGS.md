# Learnings

## Phase 1: Notes MCP Server

### What I learned
- **MCP is a messaging standard, not a security layer.** A local stdio MCP server runs with my OS user's permissions. If a tool doesn't validate its inputs, an agent (or a prompt injection) can read any file I can read.
- **Path-traversal defense:** Always resolve the path first (`(root / relative).resolve()`), then check containment (`is_relative_to(root)`) and file extension (`.md`). Checking the raw string for `..` misses absolute paths, symlinks, and causes false positives on valid filenames like `v1..v2.md`.
- **SQLite FTS5 & SQL injection:** Always use `?` parameterized queries, and quote user terms in FTS5 so characters like `"` or `AND`/`OR` don't crash the query parser.
- **Tool docstrings are prompts:** FastMCP turns Python docstrings and type hints directly into the JSON schema the LLM reads when deciding which tool to call.
- **Security architecture decisions (for Phase 2+):**
  - Default permissions for new agents: read-only, with writes granted explicitly.
  - Secrets (API keys) live in the gateway, never in the agent's context.

### What broke / surprised me
- **Relative imports in MCP Inspector:** `from .storage import NoteStore` worked in `pytest`, but crashed with `ImportError: attempted relative import with no known parent` when `fastmcp dev inspector` ran `server.py` as a script. Switching to absolute imports (`from sentinel.servers.notes.storage import NoteStore`) fixed it.
- **BM25 ranking quirk:** Searching `mcp` ranked `todo.md` above `ideas/mcp.md` because BM25 boosts shorter documents. Good motivation for adding proper evals in Phase 4.
- **OS differences in tests:** Symlink attack tests skipped on Windows (requires elevated/Developer Mode privileges) and will run on Ubuntu in GitHub Actions CI.

## Phase 2: Sentinel Gateway

### What I learned
- **Middleware order matters:** the first middleware added is the outermost. Audit goes first so it logs calls that the rate limiter or permission check reject.
- **Fail closed:** a tool that isn't in the policy is denied for everyone, so a forgotten new tool can't silently become public.
- **Signed tokens:** HMAC-SHA256 over the payload; changing any byte (e.g. adding notes:write) breaks the signature. Compare signatures with hmac.compare_digest to avoid timing leaks.
- **Hide, don't just deny:** filtering tools/list per caller shrinks the attack surface and stops the model wasting steps on forbidden tools.
- **Defense in depth:** Phase 1 path checks still fire behind the gateway, tested explicitly.
- **Never log secrets:** audit args are redacted and truncated.

### What surprised me
- In-memory MCP clients carry no HTTP token, so I made the identity source injectable; real token handling is covered by end-to-end tests against a real HTTP process.
- httpx wasn't installed by fastmcp 4, so it became a dev dependency.


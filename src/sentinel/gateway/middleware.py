"""Gateway middleware: the security desk every tool call walks through.

Order (outermost first):  Audit -> RateLimit -> Permission -> the real tool
Audit is outermost on purpose: it must see (and log) calls that the inner layers REJECT.
"""

import json
import time
from collections import defaultdict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext

from sentinel.gateway.policy import Policy


@dataclass(frozen=True)
class Identity:
    client_id: str
    scopes: frozenset[str]


IdentityProvider = Callable[[], Identity | None]


def token_identity() -> Identity | None:
    """Default: read the identity from the verified bearer token of the current request."""
    token = get_access_token()
    if token is None:
        return None
    return Identity(client_id=token.client_id, scopes=frozenset(token.scopes))


class PermissionDenied(ToolError):
    pass


class RateLimited(ToolError):
    pass


# ----------------------------------------------------------------------------- AUDIT
SENSITIVE_KEYS = {"token", "secret", "password", "api_key", "apikey", "authorization", "key"}
MAX_VALUE_CHARS = 200


def redact(arguments: dict[str, Any] | None) -> dict[str, Any]:
    """Make tool arguments safe to write to a log: hide secrets, truncate long values."""
    safe: dict[str, Any] = {}
    for name, value in (arguments or {}).items():
        if name.lower() in SENSITIVE_KEYS:
            safe[name] = "[REDACTED]"
            continue
        text = value if isinstance(value, str) else json.dumps(value, default=str)
        safe[name] = text if len(text) <= MAX_VALUE_CHARS else text[:MAX_VALUE_CHARS] + "...[truncated]"
    return safe


class AuditMiddleware(Middleware):
    """Append one JSON line per tool call: who, what, outcome, how long."""

    def __init__(self, log_path: Path, identity_provider: IdentityProvider = token_identity):
        self.log_path = Path(log_path)
        self.identity_provider = identity_provider

    def _write(self, record: dict[str, Any]) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        started = time.perf_counter()
        identity = self.identity_provider()
        outcome = "ALLOWED"
        error: str | None = None
        try:
            return await call_next(context)
        except PermissionDenied as exc:
            outcome, error = "DENIED", str(exc)
            raise
        except RateLimited as exc:
            outcome, error = "RATE_LIMITED", str(exc)
            raise
        except Exception as exc:
            outcome, error = "ERROR", f"{type(exc).__name__}: {exc}"
            raise
        finally:
            self._write(
                {
                    "ts": time.time(),
                    "client_id": identity.client_id if identity else None,
                    "tool": context.message.name,
                    "args": redact(context.message.arguments),
                    "outcome": outcome,
                    "error": error,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                }
            )


# ------------------------------------------------------------------------- RATE LIMIT
class RateLimitMiddleware(Middleware):
    """Sliding window: at most `max_calls` per `window_seconds`, per (client, tool)."""

    def __init__(
        self,
        max_calls: int = 30,
        window_seconds: float = 60.0,
        identity_provider: IdentityProvider = token_identity,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.max_calls = max_calls
        self.window = window_seconds
        self.identity_provider = identity_provider
        self.clock = clock
        self._calls: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        identity = self.identity_provider()
        key = (identity.client_id if identity else "anonymous", context.message.name)
        now = self.clock()
        calls = self._calls[key]
        while calls and now - calls[0] >= self.window:
            calls.popleft()  # forget calls that fell out of the window
        if len(calls) >= self.max_calls:
            raise RateLimited(
                f"Rate limit exceeded: {self.max_calls} calls per {self.window:g}s for this tool"
            )
        calls.append(now)
        return await call_next(context)


# ------------------------------------------------------------------------ PERMISSIONS
class PermissionMiddleware(Middleware):
    """Deny any tool call whose required scope the caller does not hold."""

    def __init__(self, policy: Policy, identity_provider: IdentityProvider = token_identity):
        self.policy = policy
        self.identity_provider = identity_provider

    def _scopes(self) -> set[str]:
        identity = self.identity_provider()
        return set(identity.scopes) if identity else set()

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        tool = context.message.name
        if not self.policy.is_allowed(tool, self._scopes()):
            raise PermissionDenied(f"Permission denied for tool '{tool}'")
        return await call_next(context)

    async def on_list_tools(self, context: MiddlewareContext, call_next) -> Sequence:
        # Hide tools the caller can't use: a smaller attack surface, and the model
        # never wastes steps trying forbidden tools.
        tools = await call_next(context)
        scopes = self._scopes()
        return [t for t in tools if self.policy.is_allowed(t.name, scopes)]

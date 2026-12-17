"""The Sentinel Gateway: one MCP endpoint in front of the notes server.

HTTP mode:  agents send a signed bearer token; identity = the token's client_id + scopes.
stdio mode: no tokens exist, so identity comes from env vars (SENTINEL_AGENT_ID,
            SENTINEL_AGENT_SCOPES). Default scope is read-only.
"""

import argparse
import os
from pathlib import Path

from fastmcp import FastMCP

from sentinel.gateway.auth import SentinelTokenVerifier
from sentinel.gateway.middleware import (
    AuditMiddleware,
    Identity,
    IdentityProvider,
    PermissionMiddleware,
    RateLimitMiddleware,
    ScannerMiddleware,
    token_identity,
)
from sentinel.gateway.policy import Policy
from sentinel.scanner.scanner import Scanner
from sentinel.servers.notes.config import notes_dir
from sentinel.servers.notes.factory import build_server
from sentinel.servers.notes.storage import NoteStore


def build_gateway(
    *,
    notes_root: Path,
    audit_path: Path,
    secret: str | None = None,
    policy: Policy | None = None,
    max_calls: int = 30,
    window_seconds: float = 60.0,
    identity_provider: IdentityProvider = token_identity,
    scanner: Scanner | None = None,
) -> FastMCP:
    store = NoteStore(notes_root)
    store.reindex()

    # With a secret, HTTP requests must carry a valid bearer token (401 otherwise).
    auth = SentinelTokenVerifier(secret) if secret else None
    gateway = FastMCP("sentinel-gateway", auth=auth)
    gateway.mount(build_server(store), namespace="notes")

    # First added = outermost. Audit wraps everything so it records rejected calls too.
    audit = AuditMiddleware(audit_path, identity_provider)
    gateway.add_middleware(audit)
    gateway.add_middleware(
        RateLimitMiddleware(max_calls, window_seconds, identity_provider=identity_provider)
    )
    gateway.add_middleware(PermissionMiddleware(policy or Policy(), identity_provider))
    # Innermost: inspects what the tool RETURNED, only for calls that passed all checks above.
    gateway.add_middleware(ScannerMiddleware(scanner, audit, identity_provider))
    return gateway


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel MCP gateway")
    parser.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--audit-log", default="audit.jsonl")
    args = parser.parse_args()

    if args.transport == "http":
        secret = os.environ.get("SENTINEL_GATEWAY_SECRET")
        if not secret:
            raise SystemExit("Set SENTINEL_GATEWAY_SECRET (16+ chars) to run in http mode")
        gateway = build_gateway(
            notes_root=notes_dir(), audit_path=Path(args.audit_log), secret=secret
        )
        gateway.run(transport="http", host=args.host, port=args.port)
    else:
        scopes = frozenset(os.environ.get("SENTINEL_AGENT_SCOPES", "notes:read").split(","))
        identity = Identity(os.environ.get("SENTINEL_AGENT_ID", "local-stdio-agent"), scopes)
        gateway = build_gateway(
            notes_root=notes_dir(),
            audit_path=Path(args.audit_log),
            identity_provider=lambda: identity,
        )
        gateway.run()


if __name__ == "__main__":
    main()

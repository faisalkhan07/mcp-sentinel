"""Layer 1: WHO are you? Signed bearer tokens carrying an identity and scopes.

A token looks like:  <base64url(JSON payload)>.<base64url(HMAC-SHA256 signature)>
Payload: {"sub": "readonly-agent", "scopes": ["notes:read"], "exp": 1760000000}

Only someone holding the gateway secret can mint a valid token. If an attacker
changes even one character of the payload (e.g. adds "notes:write"), the signature
no longer matches and the token is rejected.

This implements FastMCP's `TokenVerifier` interface, the same hook you would use with
a real OAuth 2.1 provider (where you'd verify a JWT against the issuer's JWKS instead).
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import time

from fastmcp.server.auth import AccessToken, TokenVerifier


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(payload_b64: str, secret: str) -> str:
    digest = hmac.new(secret.encode(), payload_b64.encode(), hashlib.sha256).digest()
    return _b64(digest)


def issue_token(client_id: str, scopes: list[str], secret: str, ttl_seconds: int = 3600) -> str:
    """Mint a signed token for `client_id` with the given scopes."""
    payload = {"sub": client_id, "scopes": sorted(scopes), "exp": int(time.time()) + ttl_seconds}
    payload_b64 = _b64(json.dumps(payload, separators=(",", ":")).encode())
    return f"{payload_b64}.{_sign(payload_b64, secret)}"


class SentinelTokenVerifier(TokenVerifier):
    def __init__(self, secret: str, **kwargs):
        super().__init__(**kwargs)
        if len(secret) < 16:
            raise ValueError("Gateway secret must be at least 16 characters")
        self._secret = secret

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            payload_b64, signature = token.split(".", 1)
            # compare_digest avoids timing attacks (a plain == leaks how many chars matched)
            if not hmac.compare_digest(signature, _sign(payload_b64, self._secret)):
                return None
            payload = json.loads(_unb64(payload_b64))
            if payload["exp"] < time.time():
                return None
            return AccessToken(
                token=token,
                client_id=payload["sub"],
                scopes=list(payload["scopes"]),
                expires_at=int(payload["exp"]),
            )
        except (ValueError, KeyError, TypeError):
            # Malformed token: treat exactly like an invalid one, reveal nothing.
            return None


def main() -> None:
    """CLI: mint a token. The secret comes from SENTINEL_GATEWAY_SECRET (never a flag)."""
    parser = argparse.ArgumentParser(description="Issue a Sentinel gateway token")
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--scopes", default="notes:read", help="comma-separated")
    parser.add_argument("--ttl", type=int, default=3600, help="seconds")
    args = parser.parse_args()
    secret = os.environ.get("SENTINEL_GATEWAY_SECRET")
    if not secret:
        raise SystemExit("Set SENTINEL_GATEWAY_SECRET first")
    print(issue_token(args.client_id, args.scopes.split(","), secret, args.ttl))


if __name__ == "__main__":
    main()

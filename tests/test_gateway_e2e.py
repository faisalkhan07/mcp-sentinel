"""End-to-end: launch the real gateway process over HTTP and talk to it with real tokens."""

import os
import socket
import subprocess
import sys
import time

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from sentinel.gateway.auth import issue_token

SECRET = "e2e-secret-at-least-16-chars"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def gateway_url(tmp_path_factory):
    root = tmp_path_factory.mktemp("e2e_notes")
    (root / "todo.md").write_text("Buy milk", encoding="utf-8")
    audit = tmp_path_factory.mktemp("e2e_audit") / "audit.jsonl"
    port = free_port()
    env = {**os.environ, "SENTINEL_GATEWAY_SECRET": SECRET, "SENTINEL_NOTES_DIR": str(root)}
    proc = subprocess.Popen(
        [sys.executable, "-m", "sentinel.gateway.server", "--transport", "http",
         "--port", str(port), "--audit-log", str(audit)],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        for _ in range(100):  # wait up to ~20s for startup
            try:
                httpx.post(url, timeout=1)
                break
            except httpx.TransportError:
                time.sleep(0.2)
        else:
            pytest.fail("gateway did not start")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_no_token_gets_401(gateway_url):
    response = httpx.post(gateway_url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code == 401


def test_garbage_token_gets_401(gateway_url):
    response = httpx.post(
        gateway_url,
        headers={"Authorization": "Bearer not-a-real-token"},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )
    assert response.status_code == 401


async def test_read_only_token_over_http(gateway_url):
    token = issue_token("e2e-reader", ["notes:read"], SECRET)
    async with Client(gateway_url, auth=token) as c:
        names = {t.name for t in await c.list_tools()}
        assert "notes_create_note" not in names
        result = await c.call_tool("notes_read_note", {"path": "todo.md"})
        assert "milk" in result.data
        with pytest.raises(ToolError, match="Permission denied"):
            await c.call_tool("notes_create_note", {"path": "x.md", "content": "hi"})


async def test_write_token_over_http(gateway_url):
    token = issue_token("e2e-writer", ["notes:read", "notes:write"], SECRET)
    async with Client(gateway_url, auth=token) as c:
        await c.call_tool("notes_create_note", {"path": "made.md", "content": "via gateway"})
        result = await c.call_tool("notes_read_note", {"path": "made.md"})
    assert "via gateway" in result.data


async def test_token_signed_with_wrong_secret_is_refused(gateway_url):
    forged = issue_token("hacker", ["notes:read", "notes:write"], "attacker-guessed-secret!!")
    with pytest.raises(Exception):  # noqa: B017  (transport raises an HTTP 401 error)
        async with Client(gateway_url, auth=forged) as c:
            await c.list_tools()

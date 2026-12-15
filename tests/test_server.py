"""Calls the server through the real MCP protocol using FastMCP's in-memory client."""

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError


@pytest.fixture
def server(monkeypatch, notes_root):
    monkeypatch.setenv("SENTINEL_NOTES_DIR", str(notes_root))
    from sentinel.servers.notes import server as srv

    srv.store.__init__(notes_root)
    srv.store.reindex()
    return srv.mcp


async def test_tools_are_listed(server):
    async with Client(server) as client:
        names = {t.name for t in await client.list_tools()}
    assert {"search_notes", "read_note", "list_notes", "create_note"} <= names


async def test_read_note_via_protocol(server):
    async with Client(server) as client:
        result = await client.call_tool("read_note", {"path": "todo.md"})
    assert "milk" in result.data


async def test_traversal_is_rejected_via_protocol(server):
    async with Client(server) as client:
        with pytest.raises(ToolError):
            await client.call_tool("read_note", {"path": "../../etc/passwd"})

import json

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from sentinel.gateway.middleware import Identity, redact
from sentinel.gateway.policy import Policy
from sentinel.gateway.server import build_gateway

READ = Identity("reader", frozenset({"notes:read"}))
WRITE = Identity("writer", frozenset({"notes:read", "notes:write"}))


class Who:
    """Mutable stand-in for 'the caller of the current request'."""

    def __init__(self, identity):
        self.identity = identity

    def __call__(self):
        return self.identity


@pytest.fixture
def audit_path(tmp_path):
    return tmp_path / "audit.jsonl"


@pytest.fixture
def who():
    return Who(READ)


@pytest.fixture
def gateway(notes_root, audit_path, who):
    return build_gateway(
        notes_root=notes_root, audit_path=audit_path, identity_provider=who, max_calls=3
    )


def audit_records(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ------------------------------------------------------------------ PERMISSIONS
async def test_reader_can_read_but_not_write(gateway, who, notes_root):
    async with Client(gateway) as c:
        result = await c.call_tool("notes_read_note", {"path": "todo.md"})
        assert "milk" in result.data
        with pytest.raises(ToolError, match="Permission denied"):
            await c.call_tool("notes_create_note", {"path": "x.md", "content": "hi"})
    assert not (notes_root / "x.md").exists()


async def test_writer_can_write_and_read_back(gateway, who, notes_root):
    who.identity = WRITE
    async with Client(gateway) as c:
        await c.call_tool("notes_create_note", {"path": "new.md", "content": "hello gateway"})
        result = await c.call_tool("notes_read_note", {"path": "new.md"})
    assert "hello gateway" in result.data


async def test_reader_does_not_even_see_write_tool(gateway, who):
    async with Client(gateway) as c:
        names = {t.name for t in await c.list_tools()}
    assert "notes_create_note" not in names
    assert {"notes_search_notes", "notes_read_note", "notes_list_notes"} <= names


async def test_writer_sees_all_tools(gateway, who):
    who.identity = WRITE
    async with Client(gateway) as c:
        names = {t.name for t in await c.list_tools()}
    assert "notes_create_note" in names


async def test_no_identity_is_denied_everything(gateway, who):
    who.identity = None
    async with Client(gateway) as c:
        with pytest.raises(ToolError, match="Permission denied"):
            await c.call_tool("notes_list_notes", {})


def test_unknown_tool_is_denied_by_default():
    assert not Policy().is_allowed("notes_delete_everything", {"notes:read", "notes:write"})


async def test_phase1_defenses_still_apply_behind_the_gateway(gateway, who):
    """Defense in depth: even an allowed caller can't path-traverse."""
    async with Client(gateway) as c:
        with pytest.raises(ToolError, match="escapes the notes folder"):
            await c.call_tool("notes_read_note", {"path": "../../Windows/win.ini"})


# ------------------------------------------------------------------ RATE LIMIT
async def test_rate_limit_blocks_after_max_calls(gateway, who):
    async with Client(gateway) as c:
        for _ in range(3):
            await c.call_tool("notes_list_notes", {})
        with pytest.raises(ToolError, match="Rate limit exceeded"):
            await c.call_tool("notes_list_notes", {})
        # limit is per tool: a different tool is still allowed
        await c.call_tool("notes_search_notes", {"query": "milk"})


async def test_rate_limit_is_per_client(gateway, who):
    async with Client(gateway) as c:
        for _ in range(3):
            await c.call_tool("notes_list_notes", {})
        who.identity = Identity("someone-else", frozenset({"notes:read"}))
        await c.call_tool("notes_list_notes", {})


async def test_rate_limit_window_slides(notes_root, audit_path):
    from sentinel.gateway.middleware import RateLimitMiddleware

    now = [0.0]
    mw = RateLimitMiddleware(2, 10.0, identity_provider=lambda: READ, clock=lambda: now[0])

    class Ctx:
        class message:
            name = "t"

    async def nxt(_):
        return "ok"

    await mw.on_call_tool(Ctx, nxt)
    await mw.on_call_tool(Ctx, nxt)
    with pytest.raises(ToolError):
        await mw.on_call_tool(Ctx, nxt)
    now[0] = 11.0  # window passed
    assert await mw.on_call_tool(Ctx, nxt) == "ok"


# ------------------------------------------------------------------ AUDIT LOG
async def test_audit_log_records_allowed_denied_and_rate_limited(gateway, who, audit_path):
    async with Client(gateway) as c:
        await c.call_tool("notes_list_notes", {})
        with pytest.raises(ToolError):
            await c.call_tool("notes_create_note", {"path": "x.md", "content": "hi"})
        for _ in range(3):
            try:
                await c.call_tool("notes_read_note", {"path": "todo.md"})
            except ToolError:
                pass
    outcomes = [r["outcome"] for r in audit_records(audit_path)]
    assert outcomes[0] == "ALLOWED"
    assert outcomes[1] == "DENIED"
    assert "RATE_LIMITED" not in outcomes[:2]
    record = audit_records(audit_path)[1]
    assert record["client_id"] == "reader"
    assert record["tool"] == "notes_create_note"


async def test_audit_log_records_tool_errors(gateway, who, audit_path):
    async with Client(gateway) as c:
        with pytest.raises(ToolError):
            await c.call_tool("notes_read_note", {"path": "../../etc/passwd"})
    assert audit_records(audit_path)[-1]["outcome"] == "ERROR"


def test_redact_hides_secrets_and_truncates():
    safe = redact({"token": "abc", "API_KEY": "k", "content": "x" * 500, "path": "a.md"})
    assert safe["token"] == "[REDACTED]"
    assert safe["API_KEY"] == "[REDACTED]"
    assert safe["content"].endswith("...[truncated]")
    assert len(safe["content"]) < 300
    assert safe["path"] == "a.md"

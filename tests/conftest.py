import pytest

from sentinel.servers.notes.storage import NoteStore


@pytest.fixture
def notes_root(tmp_path):
    (tmp_path / "ideas").mkdir()
    (tmp_path / "ideas" / "mcp.md").write_text("MCP lets agents call tools.", encoding="utf-8")
    (tmp_path / "todo.md").write_text("Buy milk and write tests.", encoding="utf-8")
    return tmp_path


@pytest.fixture
def store(notes_root):
    s = NoteStore(notes_root)
    s.reindex()
    return s

"""Happy-path tests are provided. YOU write the attack tests at the bottom."""

import pytest

from sentinel.servers.notes.storage import UnsafePathError


def test_list_notes(store):
    assert store.list_notes() == ["ideas/mcp.md", "todo.md"]


def test_read_note(store):
    assert "call tools" in store.read("ideas/mcp.md")


def test_write_and_search(store):
    store.write("new.md", "quantum banana recipe")
    hits = store.search("banana")
    assert hits and hits[0].path == "new.md"


def test_write_refuses_overwrite(store):
    with pytest.raises(FileExistsError):
        store.write("todo.md", "x")


def test_search_ranks_relevant_first(store):
    assert store.search("agents")[0].path == "ideas/mcp.md"


# ---------------------------------------------------------------- ATTACK TESTS
def test_blocks_parent_traversal(store):
    with pytest.raises(UnsafePathError):
        store.read("../secret.md")


# TODO(you): add tests for
#   - nested traversal "a/../../secret.md"
#   - absolute paths (Windows and POSIX)
#   - backslash traversal "..\\secret.md"
#   - symlink escaping root (skip on Windows if symlink creation is not permitted)
#   - non-.md files (e.g. "notes.txt", ".env")
#   - FTS injection: search('foo"'), search('AND OR NOT'), search('*') must not crash

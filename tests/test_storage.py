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


@pytest.mark.parametrize(
    "attack",
    [
        "a/../../secret.md",  # nested traversal
        "..\\secret.md",  # Windows-style separator
        "C:/Windows/win.ini",  # absolute Windows path
        "C:\\Windows\\win.ini",
        "/etc/passwd",  # absolute POSIX path
        "ideas/../../secret.md",
    ],
)
def test_blocks_escape_attempts(store, attack):
    with pytest.raises(UnsafePathError):
        store.read(attack)


@pytest.mark.parametrize("name", ["notes.txt", ".env", "config.json", "todo"])
def test_blocks_non_markdown(store, notes_root, name):
    (notes_root / name).write_text("secret", encoding="utf-8")
    with pytest.raises(UnsafePathError):
        store.read(name)


def test_blocks_symlink_escape(store, notes_root, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "secret.md"
    outside.write_text("top secret", encoding="utf-8")
    link = notes_root / "link.md"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks not permitted on this system")
    with pytest.raises(UnsafePathError):
        store.read("link.md")


def test_blocks_symlink_to_non_markdown(store, notes_root):
    target = notes_root / "secret.env"
    target.write_text("KEY=1", encoding="utf-8")
    link = notes_root / "innocent.md"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks not permitted on this system")
    with pytest.raises(UnsafePathError):
        store.read("innocent.md")


def test_write_cannot_escape(store):
    with pytest.raises(UnsafePathError):
        store.write("../evil.md", "x")


def test_allows_dots_in_filename(store, notes_root):
    (notes_root / "v1..v2.md").write_text("fine", encoding="utf-8")
    assert store.read("v1..v2.md") == "fine"


@pytest.mark.parametrize("q", ['foo"', "AND OR NOT", "*", "", "   ", "a:b", "'; DROP TABLE notes;--"])
def test_weird_search_queries_do_not_crash(store, q):
    assert isinstance(store.search(q), list)


def test_search_injection_does_not_destroy_index(store):
    store.search("'; DROP TABLE notes;--")
    assert store.search("agents")

"""Safe note storage + SQLite FTS5 search.

YOUR JOB: implement the two methods marked TODO(you): `_safe_path` and `search`.
Everything else is done for you and relies on those two.
"""

import sqlite3
from dataclasses import dataclass
from pathlib import Path


class UnsafePathError(ValueError):
    """Raised when a requested path tries to escape the notes folder."""


@dataclass
class SearchHit:
    path: str
    score: float
    snippet: str


class NoteStore:
    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._db.execute("CREATE VIRTUAL TABLE notes USING fts5(path UNINDEXED, body)")

    # ------------------------------------------------------------------ SECURITY
    def _safe_path(self, relative: str) -> Path:
        """Resolve `relative` to a file inside self.root, or raise UnsafePathError.

        TODO(you): reject all of these (write a test for each in tests/test_storage.py):
          - parent traversal:   "../secret.md", "a/../../secret.md"
          - absolute paths:     "C:\\Windows\\win.ini", "/etc/passwd"
          - Windows separators: "..\\secret.md"
          - symlinks that point outside root
          - anything that is not a .md file
        Hints:
          - Path(self.root / relative).resolve() follows symlinks and collapses '..'
          - Path.is_relative_to(self.root) checks containment AFTER resolving
          - Always resolve first, check second. Never check the raw string.
        """
        # Rule 1: resolve FIRST. This collapses '..' and follows symlinks, so we
        # inspect where the path REALLY points, not what the text looks like.
        # Note: if `relative` is absolute, `root / relative` discards root entirely,
        # which is fine: the containment check below catches it.
        candidate = (self.root / relative).resolve()

        # Rule 2: the final location must be inside the notes folder.
        if not candidate.is_relative_to(self.root):
            raise UnsafePathError(f"Path escapes the notes folder: {relative!r}")

        # Rule 3: only markdown notes (checked on the resolved file, so a symlink
        # named 'ok.md' pointing at '.env' is rejected too).
        if candidate.suffix.lower() != ".md":
            raise UnsafePathError(f"Only .md notes are allowed: {relative!r}")

        return candidate

    # ------------------------------------------------------------------ FILE OPS
    def list_notes(self) -> list[str]:
        return sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*.md"))

    def read(self, relative: str) -> str:
        return self._safe_path(relative).read_text(encoding="utf-8")

    def write(self, relative: str, content: str, overwrite: bool = False) -> Path:
        path = self._safe_path(relative)
        if path.exists() and not overwrite:
            raise FileExistsError(f"{relative} already exists (pass overwrite=True)")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self.reindex()
        return path

    # ------------------------------------------------------------------ SEARCH
    def reindex(self) -> int:
        """Rebuild the full-text index from disk. Returns number of notes indexed."""
        self._db.execute("DELETE FROM notes")
        names = self.list_notes()
        for name in names:
            text = (self.root / name).read_text(encoding="utf-8")
            self._db.execute("INSERT INTO notes(path, body) VALUES (?, ?)", (name, text))
        self._db.commit()
        return len(names)

    def search(self, query: str, limit: int = 10) -> list[SearchHit]:
        """Full-text search, best matches first.

        TODO(you):
          - Use FTS5:  SELECT path, bm25(notes), snippet(notes, 1, '[', ']', '...', 12)
                       FROM notes WHERE notes MATCH ? ORDER BY bm25(notes) LIMIT ?
          - ALWAYS pass `query` as a ? parameter, never f-strings (SQL injection).
          - FTS5 has its own query syntax: a query like  foo"  or  AND  raises
            sqlite3.OperationalError. Decide how to handle that (e.g. wrap each
            word in double quotes, or catch the error and return []).
          - bm25() is lower = better. Convert to a score where higher = better.
        """
        # FTS5 has its own mini query language (quotes, AND/OR/NOT, '*', ':').
        # Raw user text can therefore raise errors or change the meaning of the query.
        # Fix: turn every word into a quoted literal phrase, so it is plain text.
        # A double quote inside a word is escaped by doubling it ("" is FTS5's escape).
        words = [w.replace('"', '""') for w in query.split()]
        if not words:
            return []
        fts_query = " ".join(f'"{w}"' for w in words)

        # The SQL text is constant; user data goes ONLY through ? placeholders
        # (parameterized query), which is what prevents SQL injection.
        rows = self._db.execute(
            "SELECT path, bm25(notes), snippet(notes, 1, '[', ']', '...', 12) "
            "FROM notes WHERE notes MATCH ? ORDER BY bm25(notes) LIMIT ?",
            (fts_query, limit),
        ).fetchall()

        # bm25() returns NEGATIVE numbers where more negative = better match.
        # Flip the sign so a bigger score means a better match.
        return [SearchHit(path=p, score=-s, snippet=snip) for p, s, snip in rows]

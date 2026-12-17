"""Standalone entry point for the notes MCP server (stdio by default).

The tool definitions live in factory.py so the gateway can reuse them.
"""

from sentinel.servers.notes.config import notes_dir
from sentinel.servers.notes.factory import build_server
from sentinel.servers.notes.storage import NoteStore

store = NoteStore(notes_dir())
store.reindex()
mcp = build_server(store)


def main() -> None:
    mcp.run()  # stdio by default (what Antigravity uses)


if __name__ == "__main__":
    main()

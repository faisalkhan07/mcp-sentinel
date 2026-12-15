"""MCP interface for the notes store.

The docstrings and type hints below ARE the tool schema the LLM sees.
Better descriptions -> the model picks the right tool with the right arguments.

YOUR JOB: improve each description (say WHEN to use it, what the args look like,
what it returns), then try them in the MCP Inspector.
"""

from dataclasses import asdict

from fastmcp import FastMCP

from sentinel.servers.notes.config import notes_dir
from sentinel.servers.notes.storage import NoteStore

mcp = FastMCP("sentinel-notes")
store = NoteStore(notes_dir())
store.reindex()


@mcp.tool
def search_notes(query: str, limit: int = 10) -> list[dict]:
    """Search the user's personal markdown notes by keywords.

    Use this FIRST when the user asks about something they may have written down.
    `query` is plain words (e.g. 'mcp gateway'), not a special syntax.
    Returns up to `limit` hits, best first: {path, score (higher is better), snippet}.
    Follow up with read_note on a returned path to get the full text.
    """
    return [asdict(hit) for hit in store.search(query, limit)]


@mcp.tool
def read_note(path: str) -> str:
    """Read the full text of one note.

    `path` is relative to the notes folder, uses forward slashes and ends in .md,
    e.g. 'ideas/mcp.md'. Get valid paths from search_notes or list_notes.
    Fails if the path is outside the notes folder or not a .md file.
    """
    return store.read(path)


@mcp.tool
def list_notes() -> list[str]:
    """List the relative paths of all notes."""
    return store.list_notes()


@mcp.tool
def create_note(path: str, content: str, overwrite: bool = False) -> str:
    """Create (or replace) a markdown note.

    `path` is relative, ends in .md, e.g. 'ideas/new.md'; folders are created as needed.
    Refuses to replace an existing note unless overwrite=True, so only set that when
    the user explicitly asked to replace it.
    """
    store.write(path, content, overwrite)
    return f"Saved {path}"


@mcp.resource("notes://{path*}")
def note_resource(path: str) -> str:
    """A note as a read-only resource, e.g. notes://ideas/mcp.md"""
    return store.read(path)


@mcp.prompt
def summarize_notes(topic: str) -> str:
    """Prompt template: summarize everything in the notes about a topic."""
    return (
        f"Use the search_notes tool to find my notes about '{topic}', read the most "
        "relevant ones with read_note, then write a concise summary with the note paths cited."
    )


def main() -> None:
    mcp.run()  # stdio by default (what Antigravity uses)


if __name__ == "__main__":
    main()

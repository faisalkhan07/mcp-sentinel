"""MCP interface for the notes store.

The docstrings and type hints below ARE the tool schema the LLM sees.
Better descriptions -> the model picks the right tool with the right arguments.

YOUR JOB: improve each description (say WHEN to use it, what the args look like,
what it returns), then try them in the MCP Inspector.
"""

from dataclasses import asdict

from fastmcp import FastMCP

from .config import notes_dir
from .storage import NoteStore

mcp = FastMCP("sentinel-notes")
store = NoteStore(notes_dir())
store.reindex()


@mcp.tool
def search_notes(query: str, limit: int = 10) -> list[dict]:
    """Full-text search across the user's notes. Returns path, score and snippet."""
    return [asdict(hit) for hit in store.search(query, limit)]


@mcp.tool
def read_note(path: str) -> str:
    """Read one note by relative path, e.g. 'ideas/mcp.md'."""
    return store.read(path)


@mcp.tool
def list_notes() -> list[str]:
    """List the relative paths of all notes."""
    return store.list_notes()


@mcp.tool
def create_note(path: str, content: str, overwrite: bool = False) -> str:
    """Create a markdown note at a relative path. Fails if it exists unless overwrite=True."""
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

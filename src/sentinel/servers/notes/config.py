"""Settings for the notes server, read from environment variables."""

import os
from pathlib import Path


def notes_dir() -> Path:
    """Folder containing the .md notes. Override with SENTINEL_NOTES_DIR."""
    return Path(os.environ.get("SENTINEL_NOTES_DIR", "./sample_notes")).resolve()

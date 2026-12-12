"""Shared JSON-object loading for ecosystem discovery."""

from __future__ import annotations

import json
from pathlib import Path

from ..path_support import read_text_file_within_root


def load_json_object(path: Path, *, root: Path | None = None) -> dict[str, object]:
    """Load a JSON object with a bounded read when a containing root is supplied."""

    try:
        content = read_text_file_within_root(root, path) if root is not None else path.read_text(encoding="utf-8")
        payload = json.loads(content)
        if isinstance(payload, dict):
            return payload
    except (UnicodeDecodeError, json.JSONDecodeError, OSError, RecursionError):
        pass
    return {}

"""Small file fixtures for Claude marketplace scans."""

from __future__ import annotations

import json
from pathlib import Path


def write_target(root: Path, relative_path: str, content: str) -> Path:
    path = root / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def write_marketplace(root: Path, entries: list[dict[str, object]], **fields: object) -> Path:
    marketplace = {"name": "local-tools", "owner": {"name": "Example"}, "plugins": entries, **fields}
    return write_target(root, ".claude-plugin/marketplace.json", json.dumps(marketplace))

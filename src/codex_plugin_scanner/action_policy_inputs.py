"""Keep local diagnostics out of public Action logs."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from .config import ConfigError

_T = TypeVar("_T")


def with_action_policy(operation: Callable[[], _T]) -> _T | None:
    try:
        return operation()
    except ConfigError:
        print("Could not load scanner config or baseline. Check file access and syntax.", file=sys.stderr)
        return None


def read_release_baseline(path: str) -> dict[str, object] | None:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        print("Could not read DIFF_BASE. Check file access and UTF-8 JSON syntax.", file=sys.stderr)
        return None
    if not isinstance(value, dict):
        print("DIFF_BASE must contain a JSON object.", file=sys.stderr)
        return None
    return value

"""Raw hook payload loading. The native runtime prepares each harness payload."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def read_stdin_text(limit: int | None = None) -> tuple[str, bool]:
    """Read hook stdin as UTF-8, whatever the console code page is.

    Harnesses send UTF-8 JSON. Text-mode ``sys.stdin`` decodes with the locale
    encoding, which on Windows (cp1252) turns ``café`` into ``cafÃ©`` before
    Guard reviews it. Returns the text and whether it exceeded ``limit`` bytes.
    """

    stream = getattr(sys.stdin, "buffer", None)
    if stream is None:
        text = sys.stdin.read() if limit is None else sys.stdin.read(limit + 1)
        size = len(text.encode("utf-8", errors="replace"))
        return text, limit is not None and size > limit
    raw = stream.read() if limit is None else stream.read(limit + 1)
    oversized = limit is not None and len(raw) > limit
    return raw.decode("utf-8-sig", errors="replace"), oversized


def read_hook_payload_text(
    event_file: str | None,
    *,
    input_text: str | None = None,
) -> str:
    """Read the CLI input without interpreting the hook fields."""

    if event_file:
        return Path(event_file).read_text(encoding="utf-8")
    return input_text.strip() if isinstance(input_text, str) else read_stdin_text()[0].strip()


def load_hook_payload(
    event_file: str | None, *, input_text: str | None = None, captured_text: str | None = None
) -> dict[str, object]:
    """Decode one hook payload for peers without native input loading."""

    raw = captured_text if captured_text is not None else read_hook_payload_text(event_file, input_text=input_text)
    if not raw:
        return {}
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        return {}
    return payload


_load_hook_payload = load_hook_payload

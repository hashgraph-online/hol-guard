"""Render the dated event announcement included in a merged-contribution claim notice."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

ANNOUNCEMENT_PATH = Path(__file__).resolve().parents[1] / ".github" / "announcement.json"


def event_lines(now: datetime | None = None, path: Path | None = None) -> list[str]:
    """Return the notice lines of the first announcement phase that has not ended, or none.

    The file holds ``{"phases": [{"until": "2027-01-13T19:00:00Z", "text": "..."}]}``, earliest
    end first. A mistake in the file must not cost anyone the claim link, so it only warns.
    """
    try:
        data = json.loads((path or ANNOUNCEMENT_PATH).read_text(encoding="utf-8"))
        phases = [
            (
                datetime.strptime(phase["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc),
                phase["text"].strip(),
            )
            for phase in data["phases"]
        ]
    except FileNotFoundError:
        return []
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"::warning::No announcement in the claim notice: {type(error).__name__}")
        return []
    now = now or datetime.now(timezone.utc)
    text = next((text for until, text in phases if now < until), "")
    return ["", "---", "", text, "", "---"] if text else []

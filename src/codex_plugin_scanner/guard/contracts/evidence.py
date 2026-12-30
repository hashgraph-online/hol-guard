"""Load the packaged delivery contract without importing the worker during startup."""

import json
from pathlib import Path
from typing import Any, Final

EVIDENCE_DELIVERY: Final[dict[str, Any]] = json.loads(
    Path(__file__).with_name("hook-evidence-delivery.v1.json").read_text(encoding="utf-8")
)

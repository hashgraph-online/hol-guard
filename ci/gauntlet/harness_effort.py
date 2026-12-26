"""The reasoning effort a claude-code or codex lane runs, chosen once by ``--harness-effort``.

The lane publishes the choice in ``EFFORT_VARIABLE`` so every case worker it starts runs the
same effort, and the evidence records it next to the model.
"""

from __future__ import annotations

import os

EFFORT_VARIABLE = "GUARD_GAUNTLET_HARNESS_EFFORT"
HARNESS_EFFORTS = ("low", "medium", "high")


def chosen_effort() -> str | None:
    """The effort the lane was started with, or ``None`` when it named none."""
    chosen = os.environ.get(EFFORT_VARIABLE, "").strip()
    if not chosen:
        return None
    if chosen not in HARNESS_EFFORTS:
        raise ValueError(f"{EFFORT_VARIABLE} must be one of: {', '.join(HARNESS_EFFORTS)}")
    return chosen

"""Read-only delivery planning through the selected runtime or its bundled helper."""

from __future__ import annotations

import time
from pathlib import Path

from .native_runtime import native_runtime_status


def admission_plan(store: object, request: dict[str, object]) -> dict[str, object] | None:
    from .mdm.runtime_request import runtime_answer
    from .native_resident_command import resident_command_answer

    deadline = time.monotonic() + 1.0
    feature = "native-hook-review-admission-plan-v1"
    home = getattr(store, "guard_home", None)
    if isinstance(home, Path):
        identity = native_runtime_status(deadline_monotonic=deadline).identity
        if identity is not None:
            answer = resident_command_answer(
                operation="hook_review_admission_plan",
                feature=feature,
                executable=identity.path,
                runtime_sha256=identity.sha256,
                guard_home=home,
                request=request,
                deadline_monotonic=deadline,
                valid_success=lambda reply: isinstance(reply.get("routes"), list),
            )
            if answer is not None:
                return answer
    return runtime_answer(
        feature,
        "hook-review-admission-plan",
        request,
        deadline=deadline,
        output_limit=1024,
        allow_bundled_helper=True,
    )

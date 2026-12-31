"""Send Codex hook installation facts to the native manifest repair operation."""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict, cast

if TYPE_CHECKING:
    from .native_runtime import NativeRuntimeIdentity
    from .runtime_transition import TransitionFile

CODEX_AUTHORITY_REPAIR_ACTION = "apps.repair.codex-authority"


class _RepairPlanFields(TypedDict):
    config: str
    operation_id: str
    change: dict[str, object]
    files: list[dict[str, object]]
    native_runtime: dict[str, object] | None
    verification_workspace: str | None


@dataclass(frozen=True, slots=True, repr=False)
class PreparedCodexHookRepair:
    """Exact captured repair files, without publication or lifecycle authority."""

    manifest_change: TransitionFile
    files: tuple[TransitionFile, ...]
    guard_home: Path
    config_path: Path
    operation_id: str
    native_runtime: NativeRuntimeIdentity | None = None
    verification_workspace: Path | None = None

    def _fields(self) -> _RepairPlanFields:
        native = self.native_runtime
        return {
            "config": os.path.abspath(self.config_path),
            "operation_id": self.operation_id,
            "change": self.manifest_change.payload(),
            "files": [item.payload() for item in self.files],
            "native_runtime": None
            if native is None
            else {"path": str(native.path), "size": native.size, "mtime_ns": native.mtime_ns, "sha256": native.sha256},
            "verification_workspace": None if self.verification_workspace is None else str(self.verification_workspace),
        }

    def _checked(self) -> dict[str, object]:
        """The runtime checks the plan and answers its payload and subject."""
        from .native_transition_files import publication

        answer = publication(
            "repair_plan",
            self.guard_home,
            **self._fields(),
        )
        if not isinstance(answer, dict) or not isinstance(answer.get("payload"), dict):
            from .runtime_transition import TransitionError

            raise TransitionError("authority_repair_plan_invalid")
        return answer

    def payload(self) -> dict[str, object]:
        return cast(dict[str, object], self._checked()["payload"])

    def subject(self) -> str:
        return str(self._checked()["subject"])

    def compare(self, stage: str, subject: str, deadline: float) -> dict[str, object]:
        from .codex_hook_authority_record import compare_repair
        from .native_transition_files import transition_context
        from .runtime_transition import TransitionError

        def arguments() -> dict[str, object]:
            return {
                **transition_context(),
                "home": os.path.abspath(self.guard_home),
                **self._fields(),
                "approved_subject": subject,
                "stage": stage,
                "deadline": deadline,
                "now": time.monotonic(),
            }

        answer = _repair_answer(compare_repair, arguments, deadline)
        if answer.get("compared") != ("after" if stage == "observe" else stage):
            raise TransitionError("native_transition_invalid")
        return answer


def _repair_answer(
    operation: Callable[[Callable[[], dict[str, object]], float], dict[str, object] | None],
    arguments: Callable[[], dict[str, object]],
    deadline: float,
) -> dict[str, object]:
    from .codex_hook_authority_record import AuthorityRecordRefusedError
    from .native_transition_files import _exception
    from .runtime_transition import TransitionError

    try:
        answer = operation(arguments, deadline)
    except AuthorityRecordRefusedError as exc:
        reason = "deadline_exceeded" if time.monotonic() >= deadline else "native_transition_invalid"
        raise TransitionError(reason) from exc
    if answer is None:
        raise TransitionError("deadline_exceeded" if time.monotonic() >= deadline else "native_transition_invalid")
    if "artifact_error" in answer:
        raise _exception(answer["artifact_error"])
    return answer


def transition_file(item: Mapping[str, object]) -> TransitionFile:
    """One planned file as the runtime answered its payload."""
    from .codex_hook_recovery import _decode
    from .runtime_transition import TransitionFile

    return TransitionFile(
        path=Path(str(item["path"])),
        before=_decode(item["before"]),
        after=_decode(item["after"]),
        before_mode=cast(int, item["before_mode"]),
        after_mode=cast(int, item["after_mode"]),
        kind=cast(str, item["kind"]),
        no_follow=cast(bool, item.get("no_follow", False)),
        expected_digest=cast("str | None", item.get("expected_digest")),
        artifact_identity=cast("dict[str, object] | None", item.get("artifact_identity")),
        invocation_identity=cast("dict[str, object] | None", item.get("invocation_identity")),
    )

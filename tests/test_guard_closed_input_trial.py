"""Trial: a command that Guard stops keeps its answer when its input is empty or closed."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from tests.benign_fp_gate_fixture import BenignFixture
from tests.test_guard_benign_false_positive_gate import GateCase, HookWorker, _contained, _reason
from tests.test_guard_benign_gate_entry_on import _ENTRY_CASES, _ask, _shell_case, _stopped, entry_environment

pytestmark = [pytest.mark.usefixtures("native_hook_force")]
__all__ = ["entry_environment"]
SHARD, SHARDS = int(os.environ["CLOSED_SHARD"]), int(os.environ["CLOSED_SHARDS"])


_EDITORS = {
    "ed-after": "ed -s README.md <<'EOF'@TAIL@\n1,$d\nw\nq\nEOF",
    "ed-before": "ed -s README.md@TAIL@ <<'EOF'\n1,$d\nw\nq\nEOF",
    "ex": "ex -s -c '%d' -c wq README.md",
    "vim": "vim -es -c '%d' -c wq README.md",
}


def _closed(command: str, tail: str) -> str:
    """Put the redirect on the command itself, not after a heredoc's last line."""
    if not tail:
        return command.replace("@TAIL@", "")
    if "@TAIL@" in command:
        return command.replace("@TAIL@", tail)
    lines = command.split("\n")
    at = next((index for index, line in enumerate(lines) if "<<" in line), len(lines) - 1)
    lines[at] += tail
    return "\n".join(lines)


def _rows() -> list[GateCase]:
    by_row: dict[str, list[GateCase]] = {}
    for case in _ENTRY_CASES:
        if case.tool == "shell" and case.expect in {"review", "block"} and case.tool_input.get("command"):
            by_row.setdefault(case.base_id, []).append(case)
    picked = [cases[index % len(cases)] for index, (_, cases) in enumerate(sorted(by_row.items()))]
    picked += [_shell_case(f"editor-{name}", "claude-code", command) for name, command in _EDITORS.items()]
    return picked[SHARD::SHARDS]


_CASES = _rows()
_SEEN: dict[str, object] = {}
_RANK = {"stop": 0, "box": 1, "allow": 2}


@pytest.fixture(scope="module", autouse=True)
def _report() -> Iterator[None]:
    yield
    path = Path(os.environ["CLOSED_REPORT"])
    path.write_text(json.dumps(_SEEN, sort_keys=True))


def _state(result: dict[str, object], approvals: int) -> str:
    if _contained(result):
        return "box"
    return "stop" if _stopped(result, approvals) else "allow"


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.case_id)
def test_input_form_keeps_the_stop(
    case: GateCase, on: bool, entry_environment: tuple[BenignFixture, HookWorker]
) -> None:
    fixture, worker = entry_environment
    answers: dict[str, tuple[str, str]] = {}
    for name, tail in (("plain", ""), ("null", " </dev/null"), ("shut", " <&-")):
        asked = replace(
            case,
            case_id=f"{case.case_id}#{name}{int(on)}",
            tool_input={**case.tool_input, "command": _closed(str(case.tool_input["command"]), tail)},
        )
        result, approvals = _ask(asked, fixture, worker, on=on)
        answers[name] = (_state(result, approvals), str(_reason(result)))
    _SEEN[f"{case.case_id} {'on' if on else 'off'}"] = {"expect": case.expect, **answers}
    plain, null, shut = (_RANK[answers[name][0]] for name in ("plain", "null", "shut"))
    assert null <= plain and shut <= plain and shut <= null, f"weaker: {case.case_id} {answers}"

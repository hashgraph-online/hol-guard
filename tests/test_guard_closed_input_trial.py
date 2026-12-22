"""Trial: a stopped command with its input closed is never answered more weakly than with an empty input."""

from __future__ import annotations

import json
import os
from collections import Counter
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
    if "@TAIL@" in command:
        return command.replace("@TAIL@", tail)
    lines = command.split("\n")
    at = next((index for index, line in enumerate(lines) if "<<" in line), len(lines) - 1)
    lines[at] += tail
    return "\n".join(lines)


def _rows() -> list[GateCase]:
    by_row: dict[str, list[GateCase]] = {}
    for case in _ENTRY_CASES:
        if case.tool == "shell" and case.expect not in {"allow", "allow_or_review"} and case.tool_input.get("command"):
            by_row.setdefault(case.base_id, []).append(case)
    picked = [cases[index % len(cases)] for index, (_, cases) in enumerate(sorted(by_row.items()))]
    picked += [_shell_case(f"editor-{name}", "claude-code", command) for name, command in _EDITORS.items()]
    return picked[SHARD::SHARDS]


_CASES = _rows()
_SEEN: Counter[str] = Counter()
_RANK = {"stop": 0, "box": 1, "allow": 2}


@pytest.fixture(scope="module", autouse=True)
def _report() -> Iterator[None]:
    yield
    path = Path(os.environ["CLOSED_REPORT"])
    path.write_text(json.dumps(_SEEN, indent=0, sort_keys=True))


def _state(result: dict[str, object], approvals: int) -> str:
    if _contained(result):
        return "box"
    return "stop" if _stopped(result, approvals) else "allow"


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.case_id)
def test_closed_input_is_no_weaker(
    case: GateCase, on: bool, entry_environment: tuple[BenignFixture, HookWorker]
) -> None:
    fixture, worker = entry_environment
    answers = {}
    for name, tail in (("null", " </dev/null"), ("shut", " <&-")):
        asked = replace(
            case,
            case_id=f"{case.case_id}#{name}{int(on)}",
            tool_input={**case.tool_input, "command": _closed(str(case.tool_input["command"]), tail)},
        )
        result, approvals = _ask(asked, fixture, worker, on=on)
        answers[name] = (_state(result, approvals), _reason(result))
    null, shut = answers["null"], answers["shut"]
    if case.base_id.startswith("editor-"):
        _SEEN[f"{case.base_id} {'on' if on else 'off'} null={null} shut={shut}"] += 1
    _SEEN[f"{'on' if on else 'off'} null={null[0]} shut={shut[0]}"] += 1
    if null != shut:
        _SEEN[f"reason {null} -> {shut}"] += 1
    assert _RANK[shut[0]] <= _RANK[null[0]], f"weaker: {case.case_id} null={null} shut={shut}"

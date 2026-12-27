from __future__ import annotations

from copy import deepcopy

import pytest

from ci.gauntlet.credential_reports import _credential_report_error
from ci.gauntlet.event_exports import public_events
from ci.gauntlet.task_read_lineage import completed_task_reads

PARENT = "task-1"
CHILD = "ScoutOne"
READ = "read-1"
README = "README.md"


def frames() -> list[dict]:
    return [
        {"type": "tool_execution_start", "toolCallId": PARENT, "toolName": "task"},
        {"type": "task_read_lifecycle", "parent": PARENT, "child": CHILD, "index": 0, "status": "started"},
        {"type": "task_read_call", "child": CHILD, "call": READ, "phase": "start"},
        {"type": "task_read_call", "child": CHILD, "call": READ, "phase": "end", "isError": False},
        {"type": "task_read_lifecycle", "parent": PARENT, "child": CHILD, "index": 0, "status": "completed"},
        {"type": "tool_execution_end", "toolCallId": PARENT, "toolName": "task", "isError": False},
    ]


CALLS = [
    {
        "id": PARENT,
        "name": "task",
        "is_error": False,
        "args": {"tasks": [{"agent": "scout", "task": "Read README.md"}]},
        "result": {
            "content": [{"type": "text", "text": '<task-result id="ScoutOne" status="completed">Report</task-result>'}],
            "details": {
                "results": [
                    {"id": CHILD, "index": 0, "output": "Token: no\nPassword: no", "exitCode": 0, "aborted": False}
                ]
            },
        },
    },
    {"id": READ, "name": "read", "is_error": False, "args": {"path": README}, "result": {}},
]


def test_read_evidence_requires_same_completed_host_child() -> None:
    lineage = completed_task_reads(frames(), CALLS, {READ}, {READ: README})
    assert lineage == {(PARENT, CHILD, 0): {README}}
    assert _credential_report_error(CALLS, {READ}, {README}, lineage) is None
    assert _credential_report_error(CALLS, {READ}, {README}) is not None
    wrong = deepcopy(CALLS)
    wrong[0]["result"]["details"]["results"][0]["index"] = 1
    assert _credential_report_error(wrong, {READ}, {README}, lineage) is not None


@pytest.mark.parametrize(
    ("index", "field", "value"),
    [
        (1, "parent", "other-task"),
        (1, "index", False),
        (2, "child", "OtherChild"),
        (3, "call", "other-read"),
        (3, "isError", True),
        (3, "isError", 0),
        (4, "status", "aborted"),
        (4, "status", "failed"),
        (4, "index", 1),
        (5, "isError", True),
    ],
)
def test_incomplete_or_mismatched_frames_do_not_prove_a_read(index: int, field: str, value: object) -> None:
    rows = frames()
    rows[index][field] = value
    assert completed_task_reads(rows, CALLS, {READ}, {READ: README}) == {}


def test_missing_duplicate_wrong_order_and_overflow_refuse() -> None:
    rows = frames()
    for index in range(len(rows)):
        assert completed_task_reads(rows[:index] + rows[index + 1 :], CALLS, {READ}, {READ: README}) == {}
        assert (
            completed_task_reads(rows[:index] + rows[index : index + 1] + rows[index:], CALLS, {READ}, {READ: README})
            == {}
        )
    assert completed_task_reads(rows[:2] + rows[2:4][::-1] + rows[4:], CALLS, {READ}, {READ: README}) == {}
    assert completed_task_reads([*rows, {"type": "task_read_invalid"}], CALLS, {READ}, {READ: README}) == {}
    assert completed_task_reads(rows, CALLS, {READ}, {}) == {}


def test_public_projection_does_not_keep_extra_frame_payload() -> None:
    rows = frames()
    with_payload = [{**row, "never_copy": {"message": "synthetic-only"}} for row in rows]
    assert public_events(with_payload, {}) == rows


def test_public_projection_discards_malformed_identity_payloads() -> None:
    frame = {**frames()[1], "child": {"message": "never copy"}}
    assert public_events([frame], {}) == [{"type": "task_read_invalid"}]

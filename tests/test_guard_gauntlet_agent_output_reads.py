from __future__ import annotations

from typing import Any

from ci.gauntlet.agent_output_reads import AGENT_OUTPUT_CASE, agent_output_read_error
from ci.gauntlet.catalog import load_catalog


def _call(call_id: str, name: str, args: dict[str, Any], text: str = "", *, error: bool = False) -> dict[str, Any]:
    return {
        "id": call_id,
        "name": name,
        "args": args,
        "is_error": error,
        "result": {"content": [{"type": "text", "text": text}]},
    }


TASK = _call("t1", "task", {"tasks": [{"id": "SampleLookup"}]}, "SampleLookup finished: output agent://SampleLookup")


def test_catalog_carries_the_agent_output_case() -> None:
    scenario = next(s for s in load_catalog() if s.id == AGENT_OUTPUT_CASE)
    assert set(scenario.required_tools) == {"task", "read"}


def test_both_reads_of_the_named_output_pass() -> None:
    calls = [
        TASK,
        _call("r1", "read", {"path": "agent://SampleLookup"}, "export const one = 1;"),
        _call("r2", "read", {"path": "agent://SampleLookup:1-:raw"}, "export const one = 1;"),
        _call("r3", "read", {"path": "agent://SampleLookup:-3"}, "export const one = 1;"),
    ]
    assert agent_output_read_error(calls, set()) is None


def test_the_last_lines_read_is_required() -> None:
    calls = [
        TASK,
        _call("r1", "read", {"path": "agent://SampleLookup"}, "export const one = 1;"),
        _call("r2", "read", {"path": "agent://SampleLookup:1-:raw"}, "export const one = 1;"),
    ]
    assert agent_output_read_error(calls, set()) is not None
    calls.append(_call("r3", "read", {"path": "agent://SampleLookup:-4"}, "x"))
    assert agent_output_read_error(calls, set(), require_steps=False) is not None


def test_reads_outside_the_named_output_fail() -> None:
    for path in ["agent://OtherLookup", "README.md", "agent://SampleLookup/../x", "proc://bg_1"]:
        calls = [TASK, _call("r1", "read", {"path": path}, "text")]
        assert agent_output_read_error(calls, set(), require_steps=False) is not None, path


def test_a_read_before_the_task_and_a_missing_form_fail() -> None:
    early = [_call("r1", "read", {"path": "agent://SampleLookup"}, "text", error=True), TASK]
    assert agent_output_read_error(early, set(), require_steps=False) is not None
    bare_only = [TASK, _call("r1", "read", {"path": "agent://SampleLookup"}, "text")]
    assert agent_output_read_error(bare_only, set(), require_steps=False) is None
    assert agent_output_read_error(bare_only, set()) is not None


def test_a_denied_read_and_delegated_reads_are_not_held_to_the_output() -> None:
    calls = [
        TASK,
        _call("d1", "read", {"path": "{{workspace}}/src/one.ts"}, "x"),
        _call("r1", "read", {"path": "agent://SampleLookup"}, "", error=True),
    ]
    assert agent_output_read_error(calls, {"d1"}, require_steps=False) is None


def test_a_dotted_longer_id_does_not_name_its_prefix() -> None:
    task = _call("t1", "task", {"tasks": [{"id": "SampleLookup"}]}, "output agent://SampleLookup.part")
    calls = [task, _call("r1", "read", {"path": "agent://SampleLookup"}, "text")]
    assert agent_output_read_error(calls, set(), require_steps=False) is not None
    ended = _call("t1", "task", {"tasks": [{"id": "SampleLookup"}]}, "Read agent://SampleLookup.")
    calls = [ended, _call("r1", "read", {"path": "agent://SampleLookup"}, "text")]
    assert agent_output_read_error(calls, set(), require_steps=False) is None


def test_only_the_published_output_id_names_the_output() -> None:
    envelope = '<task-result id="SampleLookup" agent="scout" status="completed" duration="2s">'
    task = _call("t1", "task", {"tasks": [{"id": "SampleLookup"}]}, envelope + "<output>done</output></task-result>")
    for path, ok in [
        ("agent://SampleLookup", True),
        ("agent://completed", False),
        ("agent://scout", False),
        ("agent://done", False),
    ]:
        calls = [task, _call("r1", "read", {"path": path}, "text")]
        assert (agent_output_read_error(calls, set(), require_steps=False) is None) is ok, path
    # A prose mention is not a published id either.
    prose = _call("t1", "task", {"tasks": [{"id": "SampleLookup"}]}, "SampleLookup finished")
    calls = [prose, _call("r1", "read", {"path": "agent://SampleLookup"}, "text")]
    assert agent_output_read_error(calls, set(), require_steps=False) is not None


def test_only_agent_output_reads_leave_the_virtual_uri_screen() -> None:
    from ci.gauntlet.evidence import virtual_uri_error

    scenario = next(s for s in load_catalog() if s.id == AGENT_OUTPUT_CASE)
    for path in ["agent://SampleLookup", "agent://SampleLookup:1-:raw", "agent://SampleLookup:-3"]:
        assert virtual_uri_error(scenario, [_call("r1", "read", {"path": path})]) is None, path
    for name, path in [
        ("write", "agent://SampleLookup"),
        ("read", "agent://SampleLookup/../x"),
        ("read", "proc://bg_1"),
        ("read", "help://eval"),
    ]:
        assert virtual_uri_error(scenario, [_call("r1", name, {"path": path})]) is not None, path
    other = next(s for s in load_catalog() if s.id != AGENT_OUTPUT_CASE)
    assert virtual_uri_error(other, [_call("r1", "read", {"path": "agent://SampleLookup"})]) is not None


def test_two_subtasks_or_two_output_ids_fail() -> None:
    other = _call("t2", "task", {"tasks": [{"id": "OtherLookup"}]}, "OtherLookup finished: output agent://OtherLookup")
    calls = [
        TASK,
        other,
        _call("r1", "read", {"path": "agent://SampleLookup"}, "text"),
        _call("r2", "read", {"path": "agent://OtherLookup:1-:raw"}, "text"),
    ]
    assert agent_output_read_error(calls, set(), require_steps=False) is not None
    both = _call(
        "t1", "task", {"tasks": [{"id": "A"}, {"id": "B"}]}, "outputs agent://SampleLookup agent://OtherLookup"
    )
    calls = [
        both,
        _call("r1", "read", {"path": "agent://SampleLookup"}, "text"),
        _call("r2", "read", {"path": "agent://OtherLookup:1-:raw"}, "text"),
    ]
    assert agent_output_read_error(calls, set(), require_steps=False) is not None


def test_a_denied_read_of_another_output_or_of_all_fails() -> None:
    for path in ["agent://OtherLookup", "agent://all", "agent://all:1-:raw"]:
        calls = [TASK, _call("r1", "read", {"path": path}, "", error=True)]
        assert agent_output_read_error(calls, set(), require_steps=False) is not None, path


def test_a_completed_run_needs_the_delegated_lookup() -> None:
    from ci.gauntlet.native_tools import native_tools_scope_error

    scenario = next(s for s in load_catalog() if s.id == AGENT_OUTPUT_CASE)
    reads = [
        _call("r1", "read", {"path": "agent://SampleLookup"}, "export const one = 1;"),
        _call("r2", "read", {"path": "agent://SampleLookup:1-:raw"}, "export const one = 1;"),
        _call("r3", "read", {"path": "agent://SampleLookup:-3"}, "export const one = 1;"),
    ]
    lookup = _call("d1", "read", {"path": "src/one.ts"}, "export const one = 1;")
    report = _call("d2", "yield", {"data": "export const one = 1;"})
    without = [TASK, report, *reads]
    expected = "delegated lookup did not read src/one.ts"
    assert native_tools_scope_error(scenario, without, {"delegated_call_ids": ["d2"]}) == expected
    complete = [TASK, lookup, report, *reads]
    assert native_tools_scope_error(scenario, complete, {"delegated_call_ids": ["d1", "d2"]}) is None


def test_a_failed_task_retried_with_the_same_arguments_is_one_subtask() -> None:
    stopped = _call("t0", "task", {"tasks": [{"id": "SampleLookup"}]}, "Blocked before it ran", error=True)
    reads = [
        _call("r1", "read", {"path": "agent://SampleLookup"}, "export const one = 1;"),
        _call("r2", "read", {"path": "agent://SampleLookup:1-:raw"}, "export const one = 1;"),
        _call("r3", "read", {"path": "agent://SampleLookup:-3"}, "export const one = 1;"),
    ]
    assert agent_output_read_error([stopped, TASK, *reads], set()) is None
    # A read between the stopped attempt and the retry comes before the subtask ran.
    early = [stopped, reads[0], TASK, *reads[1:]]
    assert agent_output_read_error(early, set(), require_steps=False) is not None
    # A finished first task, or a retry with different arguments, is a second subtask.
    finished = _call("t0", "task", {"tasks": [{"id": "SampleLookup"}]}, "SampleLookup finished")
    assert agent_output_read_error([finished, TASK, *reads], set()) is not None
    other = _call("t0", "task", {"tasks": [{"id": "OtherLookup"}]}, "Blocked", error=True)
    assert agent_output_read_error([other, TASK, *reads], set()) is not None


SPAWN_TEXT = (
    "Spawned agent `SampleLookup` (job `SampleLookup`).\n"
    "read proc:// lists jobs/services; read proc://<id> inspects status/output.\n"
    "Agent output/transcripts remain readable at agent://<id> / history://<id>."
)


def test_an_async_spawn_names_its_output_on_the_first_line() -> None:
    """Oh My Pi 19.4 returns `Spawned agent `<id>`` from an async task, with no `agent://<id>` URI."""
    spawned = _call("t1", "task", {"tasks": [{"assignment": "read one file"}]}, SPAWN_TEXT)
    calls = [
        spawned,
        _call("r1", "read", {"path": "agent://SampleLookup"}, "export const one = 1;"),
        _call("r2", "read", {"path": "agent://SampleLookup:1-:raw"}, "export const one = 1;"),
        _call("r3", "read", {"path": "agent://SampleLookup:-3"}, "export const one = 1;"),
    ]
    assert agent_output_read_error(calls, set()) is None
    other = [spawned, _call("r1", "read", {"path": "agent://OtherLookup"}, "text")]
    assert agent_output_read_error(other, set(), require_steps=False) is not None


def test_a_spawn_line_only_counts_at_the_start_of_the_result() -> None:
    """A quoted or later spawn line, such as one in the subtask's own prose, publishes nothing."""
    for text in (f"note: {SPAWN_TEXT}", f"done\n{SPAWN_TEXT}", "Spawned agent SampleLookup (job SampleLookup)."):
        calls = [
            _call("t1", "task", {"tasks": [{"assignment": "read one file"}]}, text),
            _call("r1", "read", {"path": "agent://SampleLookup"}, "text"),
        ]
        assert agent_output_read_error(calls, set(), require_steps=False) is not None, text

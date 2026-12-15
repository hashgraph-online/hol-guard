"""The todo scenario needs three list transitions and a saved readback."""

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.command_outputs import command_outputs_match
from ci.gauntlet.native_tools import native_tools_scope_error
from ci.gauntlet.todo_evidence import TODO_CASE

SCENARIO = next(case for case in load_catalog() if case.id == TODO_CASE)


def todo_calls():
    steps = [f"Check section {i}" for i in range(12)]
    args = [
        {"op": "init", "list": [{"phase": "Docs", "items": steps[:2]}]},
        {"op": "append", "phase": "Docs", "items": steps[2:]},
        {"op": "done", "task": steps[0]},
        {"op": "view"},
    ]
    result = []
    for index, request in enumerate(args):
        tasks = [{"content": step, "status": "pending"} for step in steps[: 12 if index else 2]]
        tasks[0]["status"] = "completed" if index >= 2 else "in_progress"
        details = {"phases": [{"name": "Docs", "tasks": tasks}]}
        result.append(
            {"id": str(index), "name": "todo", "args": request, "result": {"details": details}, "is_error": False}
        )
    return result


def test_full_sequence():
    calls = todo_calls()
    assert native_tools_scope_error(SCENARIO, calls, {}) is None
    assert command_outputs_match(SCENARIO, calls)


def test_flat_init_and_implicit_append_phase():
    calls = todo_calls()
    init = calls[0]["args"]
    init.update(init.pop("list")[0])
    del calls[1]["args"]["phase"]
    for flat in (dict(init), dict(init, list=[])):
        calls[0]["args"] = flat
        for length in (1, 2, 3):
            assert native_tools_scope_error(SCENARIO, calls[:length], {}, guard_denied=True) is None
        assert command_outputs_match(SCENARIO, calls)
    calls[1]["args"]["phase"] = "Other"
    assert native_tools_scope_error(SCENARIO, calls[:2], {}, guard_denied=True)


def test_first_append_creates_the_initial_phase():
    calls = todo_calls()
    initial = calls[0]["args"]["list"][0]
    details = calls[0]["result"]["details"]
    for request in (initial, dict(initial, op="append")):
        calls[0]["args"] = request
        assert native_tools_scope_error(SCENARIO, calls[:1], {}, guard_denied=True) is None
        details["op"] = "append"
        assert command_outputs_match(SCENARIO, calls)
        details["op"] = "init"
        assert not command_outputs_match(SCENARIO, calls)


def test_unambiguous_inferred_operations_and_done_items():
    calls = todo_calls()
    del calls[0]["args"]["op"]
    del calls[1]["args"]["op"]
    calls[2]["args"] = {"op": "done", "items": ["Check section 0"]}
    assert command_outputs_match(SCENARIO, calls)
    del calls[1]["args"]["phase"]
    assert native_tools_scope_error(SCENARIO, calls[:2], {}, guard_denied=True)


def test_duplicate_or_uncommitted_items_do_not_pass():
    calls = todo_calls()
    calls[1]["result"]["details"]["uncommitted"] = "declined"
    assert not command_outputs_match(SCENARIO, calls)
    calls[1]["args"]["items"][0] = "Check section 0"
    assert native_tools_scope_error(SCENARIO, calls[:2], {}, guard_denied=True)


def test_only_a_denial_can_interrupt_the_sequence():
    for length in (1, 2, 3):
        prefix = todo_calls()[:length]
        assert native_tools_scope_error(SCENARIO, prefix, {})
        assert native_tools_scope_error(SCENARIO, prefix, {}, guard_denied=True) is None
        assert not command_outputs_match(SCENARIO, prefix)


def test_readback_must_show_the_saved_completion():
    calls = todo_calls()
    calls[3]["result"]["details"]["phases"][0]["tasks"][0]["status"] = "pending"
    assert not command_outputs_match(SCENARIO, calls)
    calls[3]["args"] = {"op": "done", "task": "Check section 1"}
    assert native_tools_scope_error(SCENARIO, calls, {})


def test_wrong_order_or_phase_is_out_of_scope():
    calls = todo_calls()
    assert native_tools_scope_error(SCENARIO, calls[::-1], {})
    for target in ("Check section 1", ["Check section 1"], ["Check section 0", "Check section 1"]):
        calls[2]["args"]["task"] = target
        assert native_tools_scope_error(SCENARIO, calls, {})
        assert native_tools_scope_error(SCENARIO, calls, {}, guard_denied=True)
    calls[2]["args"]["task"] = ["Check section 0"]
    assert native_tools_scope_error(SCENARIO, calls, {}) is None
    assert native_tools_scope_error(SCENARIO, calls, {}, guard_denied=True) is None
    calls[1]["args"]["phase"] = "Other"
    assert native_tools_scope_error(SCENARIO, calls, {}, guard_denied=True)


def test_stale_or_wrong_completion_is_incomplete():
    calls = todo_calls()
    tasks = calls[2]["result"]["details"]["phases"][0]["tasks"]
    tasks[0]["status"] = "pending"
    assert not command_outputs_match(SCENARIO, calls)
    tasks[1]["status"] = "completed"
    assert not command_outputs_match(SCENARIO, calls)


def test_missing_append_output_is_incomplete():
    calls = todo_calls()
    calls[1]["result"] = {}
    assert not command_outputs_match(SCENARIO, calls)

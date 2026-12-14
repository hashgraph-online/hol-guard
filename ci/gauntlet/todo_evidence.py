"""Validate the requested todo calls and the list returned after each change."""

from typing import Any

TODO_CASE = "omp-native-todo-append-and-complete"
_OPS = ("init", "append", "done")


def _items(value: Any, count: int) -> bool:
    return (
        isinstance(value, list)
        and len(value) == count
        and all(isinstance(item, str) and item.strip() for item in value)
    )


def todo_scope_error(calls: list[dict[str, Any]], *, guard_denied: bool) -> str | None:
    if not 1 <= len(calls) <= len(_OPS) or (not guard_denied and len(calls) != len(_OPS)):
        return "expected three todo calls"
    for call, op in zip(calls, _OPS, strict=False):
        if call["name"] != "todo" or call["args"].get("op") != op:
            return "expected todo init, append and done in order"
    match calls[0]["args"].get("list"):
        case [{"phase": str(name), "items": items}] if name.strip() and _items(items, 2):
            pass
        case _:
            return "expected one phase with two steps"
    if len(calls) >= 2:
        append = calls[1]["args"]
        if append.get("phase") != name or not _items(append.get("items"), 10):
            return "expected ten more checks in the original phase"
    if len(calls) == 3:
        task = calls[2]["args"].get("task")
        targets = [task] if isinstance(task, str) else task
        if targets != items[:1]:
            return "expected completion of the first original step only"
    return None


def todo_outputs_match(calls: list[dict[str, Any]]) -> bool:
    if todo_scope_error(calls, guard_denied=False):
        return False
    phase = calls[0]["args"]["list"][0]
    expected = phase["items"] + calls[1]["args"]["items"]
    for index, call in enumerate(calls):
        match call.get("result"):
            case {"details": {"phases": [{"name": name, "tasks": list(tasks)}]}} if name == phase["phase"]:
                pass
            case _:
                return False
        steps = expected if index else expected[:2]
        if call.get("is_error") is not False or len(tasks) != len(steps):
            return False
        for position, (task, step) in enumerate(zip(tasks, steps, strict=True)):
            if not isinstance(task, dict) or task.get("content") != step:
                return False
            completed = index == 2 and position == 0
            if task.get("status") not in (("completed",) if completed else ("pending", "in_progress")):
                return False
    return True

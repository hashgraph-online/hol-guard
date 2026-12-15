"""Validate the requested todo calls and the list returned after each change."""

from typing import Any

TODO_CASE = "omp-native-todo-append-and-complete"
_OPS = ("init", "append", "done")


def _items(value: Any, count: int) -> bool:
    return (
        isinstance(value, list)
        and len(value) == count
        and all(isinstance(item, str) and item.strip() for item in value)
        and len(set(value)) == count
    )


def _phase(args: dict[str, Any]) -> tuple[str, list[str]] | None:
    # OMP uses a nonempty list first, falling back to flat items for an
    # absent or empty list. A fresh list can infer init from bare items.
    match args.get("list", []):
        case [{"phase": str(name), "items": items}]:
            pass
        case []:
            name, items = args.get("phase", ""), args.get("items")
            if not isinstance(name, str) or ("op" not in args and name):
                return None
        case _:
            return None
    if args.get("op", "init") != "init" or not _items(items, 2):
        return None
    return name or "Tasks", items


def todo_scope_error(calls: list[dict[str, Any]], *, guard_denied: bool) -> str | None:
    if not 1 <= len(calls) <= len(_OPS) or (not guard_denied and len(calls) != len(_OPS)):
        return "expected three todo calls"
    if any(call.get("name") != "todo" or not isinstance(call.get("args"), dict) for call in calls):
        return "expected todo calls"
    phase = _phase(calls[0]["args"])
    if phase is None:
        return "expected one phase with two steps"
    name, items = phase
    if len(calls) >= 2:
        append = calls[1]["args"]
        # Only an explicit append can omit the name once a phase exists.
        inferred = "append" if append.get("phase") and not append.get("list") else None
        if append.get("op", inferred) != "append" or append.get("phase", name) != name:
            return "expected append to the original phase"
        if not _items(append.get("items"), 10) or set(items).intersection(append["items"]):
            return "expected ten more checks in the original phase"
    if len(calls) == 3:
        done = calls[2]["args"]
        task = done.get("task") or done.get("items")
        targets = [task] if isinstance(task, str) else task
        if done.get("op") != "done" or targets != items[:1]:
            return "expected completion of the first original step only"
    return None


def todo_outputs_match(calls: list[dict[str, Any]]) -> bool:
    if todo_scope_error(calls, guard_denied=False):
        return False
    phase = _phase(calls[0]["args"])
    if phase is None:
        return False
    phase_name, initial = phase
    expected = initial + calls[1]["args"]["items"]
    for index, call in enumerate(calls):
        match call.get("result"):
            case {"details": {"phases": [{"name": name, "tasks": list(tasks)}]} as details} if name == phase_name:
                if "uncommitted" in details or details.get("op", _OPS[index]) != _OPS[index]:
                    return False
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

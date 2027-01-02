"""Compact, non-executing parser observation transport for the native scanner."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class IfChain:
    """A shared branch tail; materialize only the complete chain on the wire."""

    branch: dict[str, object]
    tail: IfChain | list[object]


def _flat_chain(chain: IfChain) -> dict[str, object]:
    branches = []
    tail: IfChain | list[object] = chain
    while isinstance(tail, IfChain):
        branches.append(tail.branch)
        tail = tail.tail
    return {"IfChain": {"branches": branches, "alternative": tail}}


def pack_facts(value):
    """Encode deeply nested parser facts as a postorder, singly owned arena.

    This is structural transport only: no scan decisions or observations are
    dropped, interpreted, or synthesized. Child indices precede their parent.
    """
    rows = []
    results = []
    strings = []
    string_ids = {}
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError("Non-string parser observation key")
    functions = value.get("functions")
    if not isinstance(functions, dict) or any(
        not isinstance(key, str)
        or not isinstance(function, dict)
        or not isinstance(function.get("used_direct"), list)
        or any(not isinstance(name, str) for name in function["used_direct"])
        or not isinstance(function.get("used_children"), list)
        or any(type(child) is not int for child in function["used_children"])
        for key, function in functions.items()
    ):
        raise ValueError("Invalid parser observation functions")

    def intern(text):
        if not isinstance(text, str):
            raise ValueError("Non-string parser observation key")
        if text not in string_ids:
            string_ids[text] = len(strings)
            strings.append(text)
        return string_ids[text]

    stack = [(value, False)]
    while stack:
        item, ready = stack.pop()
        if isinstance(item, IfChain):
            stack.append((_flat_chain(item), False))
            continue
        if isinstance(item, (dict, list, tuple)):
            if isinstance(item, dict):
                children = list(item.values())
                kind = "o"
            else:
                children = list(item)
                kind = "a"
            if not ready:
                stack.append((item, True))
                stack.extend((child, False) for child in reversed(children))
                continue
            count = len(children)
            ids = results[-count:] if count else []
            if count:
                del results[-count:]
            payload = list(zip((intern(key) for key in item), ids, strict=True)) if kind == "o" else ids
        else:
            if item is not None and type(item) not in (str, int, bool):
                raise ValueError("Non-scalar parser observation")
            kind, payload = ("s", intern(item)) if isinstance(item, str) else ("v", item)
        row = len(rows)
        rows.append([kind, payload])
        results.append(row)
    if results != [len(rows) - 1]:
        raise ValueError("Invalid parser observation arena")
    return {
        "state": "flat_parsed",
        "arena": rows,
        "strings": strings,
    }

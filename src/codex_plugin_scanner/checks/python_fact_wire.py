"""Compact, non-executing parser observation transport for the native scanner."""

from __future__ import annotations

import base64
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


@dataclass(frozen=True, slots=True)
class UsedNameMask:
    """Exact immutable membership in a source-local name table."""

    bits: int | tuple[int, ...]

    def __len__(self) -> int:
        return self.bits.bit_count() if isinstance(self.bits, int) else len(self.bits)


def dense_names(indices, width: int) -> int:
    mask = bytearray(width)
    for index in indices:
        mask[index // 8] |= 1 << (index % 8)
    return int.from_bytes(mask, "little")


def pack_facts(value):
    """Encode deeply nested parser facts as a postorder, singly owned arena.

    This is structural transport only: no scan decisions or observations are
    dropped, interpreted, or synthesized. Child indices precede their parent.
    """
    rows = []
    results = []
    strings = []
    string_ids = {}
    # Intern transitive used-name observations as source-local bitsets.
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError("Non-string parser observation key")
    functions = value.get("functions")
    if not isinstance(functions, dict) or any(
        not isinstance(key, str) or not isinstance(function, dict) or not isinstance(function.get("used"), UsedNameMask)
        for key, function in functions.items()
    ):
        raise ValueError("Invalid parser observation functions")
    used_names = value.get("used_name_table")
    if (
        not isinstance(used_names, list)
        or any(not isinstance(name, str) for name in used_names)
        or used_names != sorted(set(used_names))
    ):
        raise ValueError("Invalid parser observation name table")
    width = (len(used_names) + 7) // 8
    used_masks = []
    mask_ids = {}
    for names in dict.fromkeys(function["used"] for function in functions.values()):
        mask_ids[names] = len(used_masks)
        if isinstance(names.bits, tuple):
            indices = names.bits
            if (
                len(indices) * 4 >= width
                or indices != tuple(sorted(set(indices)))
                or any(type(index) is not int or not 0 <= index < len(used_names) for index in indices)
            ):
                raise ValueError("Invalid sparse parser membership")
            used_masks.append(indices)
        else:
            if type(names.bits) is not int or names.bits < 0 or names.bits.bit_length() > len(used_names):
                raise ValueError("Invalid dense parser membership")
            used_masks.append(base64.b64encode(names.bits.to_bytes(width, "little")).decode("ascii"))
    projected = {
        key: {**{k: v for k, v in function.items() if k != "used"}, "used_index": mask_ids[function["used"]]}
        for key, function in functions.items()
    }
    value = {**{key: item for key, item in value.items() if key != "used_name_table"}, "functions": projected}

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
        "used_names": used_names,
        "used_masks": used_masks,
    }

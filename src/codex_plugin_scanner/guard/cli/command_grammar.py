"""Materialize the Rust-owned packaged CLI grammar without a runtime launch.

The compatibility wheel uses the same canonical data as the native runtime.
Only parser construction, constants and existing named helper callbacks are
permitted. No user-supplied expression or arbitrary attribute is evaluated.
"""

from __future__ import annotations

import argparse
import json
from importlib.resources import files

from ..strict_json_pairs import unique_json_object

_METHODS = frozenset({"add_parser", "add_subparsers", "add_mutually_exclusive_group", "add_argument", "set_defaults"})
_GROUPS = frozenset({"cloud", "policy", "local"})


def _value(value, bindings):
    if not isinstance(value, dict) or len(value) != 1:
        raise ValueError("invalid packaged CLI grammar value")
    tag, data = next(iter(value.items()))
    if tag == "literal" and (data is None or type(data) in (str, int, float, bool)):
        return data
    if tag == "ref" and isinstance(data, str):
        return bindings[data]
    if tag == "tuple" and isinstance(data, list):
        return tuple(_value(item, bindings) for item in data)
    if tag == "list" and isinstance(data, list):
        return [_value(item, bindings) for item in data]
    if tag == "sorted_tuple" and isinstance(data, str):
        return tuple(sorted(bindings[data]))
    raise ValueError("invalid packaged CLI grammar expression")


def configure_grammar(group, guard_subparsers, *, symbols, helpers):
    if group not in _GROUPS:
        raise ValueError("unknown packaged CLI grammar group")
    resource = (
        files("codex_plugin_scanner.guard")
        .joinpath("contracts")
        .joinpath("data")
        .joinpath("cli")
        .joinpath(f"{group}.v1.json")
    )
    with resource.open("rb") as stream:
        raw = stream.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024 or b"\r" in raw:
        raise ValueError("packaged CLI grammar is not bounded canonical LF data")
    grammar = json.loads(raw, object_pairs_hook=unique_json_object)
    if (
        set(grammar) != {"schema", "group", "operations"}
        or grammar["schema"] != "guard.cli-grammar.v1"
        or grammar["group"] != group
        or not isinstance(grammar["operations"], list)
        or len(grammar["operations"]) > 512
    ):
        raise ValueError("invalid packaged CLI grammar")
    bindings = {
        **symbols,
        **helpers,
        "guard_subparsers": guard_subparsers,
        "argparse.SUPPRESS": argparse.SUPPRESS,
        "argparse.REMAINDER": argparse.REMAINDER,
    }
    helpers = dict(helpers)
    targets = {"guard_subparsers": guard_subparsers}
    for op in grammar["operations"]:
        if not isinstance(op, dict):
            raise ValueError("invalid packaged CLI operation")
        if set(op) == {"import_runtime_parser"} and group == "local" and op["import_runtime_parser"] is True:
            # Preserve the original lazy import and its order; the held runtime
            # posture command itself is not modified.
            from .runtime_posture_command import configure_runtime_parser

            helpers["configure_runtime_parser"] = configure_runtime_parser
            continue
        if (
            set(op) == {"hide"}
            and group == "cloud"
            and isinstance(op["hide"], list)
            and all(type(name) is str for name in op["hide"])
        ):
            hidden = frozenset(op["hide"])
            guard_subparsers._choices_actions = [
                action for action in guard_subparsers._choices_actions if action.dest not in hidden
            ]
            continue
        if set(op) in ({"method", "target", "args", "kwargs"}, {"method", "target", "args", "kwargs", "out"}):
            if op["method"] not in _METHODS:
                raise ValueError("invalid packaged CLI parser method")
            target = targets[op["target"]]
            call = getattr(target, op["method"])
        elif set(op) == {"helper", "args", "kwargs"}:
            call = helpers[op["helper"]]
        else:
            raise ValueError("invalid packaged CLI operation")
        args = [_value(item, bindings) for item in op["args"]]
        kwargs = {key: _value(value, bindings) for key, value in op["kwargs"].items()}
        result = call(*args, **kwargs)
        if "out" in op:
            if (
                op["out"] in symbols
                or op["out"] in helpers
                or op["out"] in ("guard_subparsers", "argparse.SUPPRESS", "argparse.REMAINDER")
            ):
                raise ValueError("packaged CLI grammar overwrites a fixed binding")
            bindings[op["out"]] = result
            targets[op["out"]] = result

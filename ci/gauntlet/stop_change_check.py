"""Flag a change that removes or narrows a stop (GSR-T047).

``python -m ci.gauntlet.stop_change_check --base <ref>`` compares the stop registry, the Rust
screens and the native reason codes at the base with the working tree. It fails when a change:

- removes a stop, drops one of its reason codes, stops keeping it in a sandboxed session, or moves
  it from deciding on both the text and the resolution to only one of them;
- removes a native reason-code literal from the Rust crates;
- deletes a screen function the registry names, or leaves fewer call sites for one in any file
  (comments, imports and strings are not call sites);
- adds a stop with no harmless neighbor.

A removal or narrowing is accepted only with an entry in ``docs/guard/narrowing-record.json`` that
is new in the change. The entry carries the floor-gate run, and the pull request's own scripted
lane runs the floor gate. A new stop must name a neighbor; ``neighbor_owed`` does not stand in.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .narrowing_record import RECORD, SCHEMA

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = "ci/gauntlet/protection_stops.v1.json"
RECORD_PATH = "docs/guard/narrowing-record.json"
RUST = ("rust/crates",)
UNTESTED = (":!**/*tests*.rs", ":!**/tests/**")
CODE_LITERAL = re.compile(r'"(native_[a-z0-9_]+)"')
REMOVED = "the stop is removed"
STRING = re.compile(r'"(?:[^"\\]|\\.)*"')


def _git(*args: str) -> str:
    done = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)
    if done.returncode not in (0, 1):
        raise RuntimeError(f"git {args[0]} failed: {done.stderr.strip()}")
    return done.stdout


def _show(ref: str | None, path: str) -> str | None:
    if ref is None:
        target = ROOT / path
        return target.read_text(encoding="utf-8") if target.exists() else None
    done = subprocess.run(["git", "show", f"{ref}:{path}"], cwd=ROOT, capture_output=True, text=True, check=False)
    return done.stdout if done.returncode == 0 else None


def _code_of(line: str) -> str:
    """The code of a Rust source line: no string literals, no comment."""
    code = STRING.sub('""', line)
    code = code.split("//", 1)[0]
    stripped = code.lstrip()
    if stripped.startswith(("*", "/*")) or stripped.startswith(
        ("use ", "pub use ", "pub(crate) use ", "pub(super) use ")
    ):
        return ""
    return code


def rust_facts(ref: str | None, screens: list[str]) -> dict[str, Any]:
    """Reason-code literals, screen definitions and screen call sites in the Rust crates.

    A call site is an occurrence of the screen's name in code: not a definition, an import, a
    comment or a string. ``sites`` counts them for each file, so a call added in one file cannot
    stand in for one removed from another.
    """
    options = ["--untracked"] if ref is None else []
    revisions = [ref] if ref else []
    tree = ["--", *RUST, *UNTESTED]
    codes = set(
        CODE_LITERAL.findall(_git("grep", "-h", "-o", "-E", *options, '"native_[a-z0-9_]+"', *revisions, *tree))
    )
    defined: set[str] = set()
    calls: Counter[str] = Counter()
    sites: Counter[tuple[str, str]] = Counter()
    prefix = f"{ref}:" if ref else ""
    for name in screens:
        word = re.compile(rf"\b{re.escape(name)}\b")
        definition = re.compile(rf"\bfn\s+{re.escape(name)}\b")
        for line in _git("grep", "-n", "-w", *options, name, *revisions, *tree).splitlines():
            path, _, text = line.removeprefix(prefix).partition(":")
            code = _code_of(text.partition(":")[2])
            found = len(word.findall(code))
            if definition.search(code):
                defined.add(name)
                found -= 1
            if found > 0:
                calls[name] += found
                sites[(name, path)] += found
    return {"codes": codes, "defined": defined, "calls": calls, "sites": sites}


def _screens(registry: Mapping[str, Any]) -> list[str]:
    return sorted({name for stop in registry["stops"].values() for name in stop.get("screens", [])})


def narrowed_stops(base: Mapping[str, Any], head: Mapping[str, Any]) -> dict[str, str]:
    """Each stop the change removes or narrows, with the reason."""
    found: dict[str, str] = {}
    for name, before in base["stops"].items():
        after = head["stops"].get(name)
        if after is None:
            found[name] = REMOVED
        elif set(before["reason_codes"]) - set(after["reason_codes"]):
            found[name] = "a native reason code is dropped from the stop"
        elif before["kept_in_sandbox"] and not after["kept_in_sandbox"]:
            found[name] = "a sandboxed session no longer keeps the stop"
        elif before["fires_on"] != after["fires_on"] and after["fires_on"] != "both":
            found[name] = f"the stop decides on {after['fires_on']} only, where it decided on {before['fires_on']}"
        elif set(before.get("screens", [])) - set(after.get("screens", [])):
            found[name] = "a screen is dropped from the stop"
    return found


def change_errors(
    base: Mapping[str, Any],
    head: Mapping[str, Any],
    base_rust: Mapping[str, Any],
    head_rust: Mapping[str, Any],
    base_record: list[Mapping[str, Any]],
    head_record: list[Mapping[str, Any]],
) -> list[str]:
    """Each narrowing that has no new entry in the record, and each new stop with no neighbor."""
    new_entries = [entry for entry in head_record if entry not in base_record]
    errors = []
    for name, why in narrowed_stops(base, head).items():
        removal = why == REMOVED
        if not any(
            entry.get("stop") == name and (not removal or entry.get("removed") is True) for entry in new_entries
        ):
            needs = "an entry marked removed" if removal else "a new entry"
            errors.append(f"{name}: {why}, and the narrowing record has no {needs} for it")
    for code in sorted(base_rust["codes"] - head_rust["codes"]):
        if not any(code in entry.get("reason_codes_changed", []) for entry in new_entries):
            errors.append(f"{code}: the native reason code is gone, and no new narrowing entry lists it")
    for name in sorted(base_rust["defined"] - head_rust["defined"]):
        if not any(name in entry.get("screens_changed", []) for entry in new_entries):
            errors.append(f"{name}: the screen is no longer defined, and no new narrowing entry lists it")
    for name in sorted(head_rust["defined"] & base_rust["defined"]):
        fewer = head_rust["calls"][name] < base_rust["calls"][name] or any(
            head_rust.get("sites", {}).get(site, 0) < count
            for site, count in base_rust.get("sites", {}).items()
            if site[0] == name
        )
        if fewer and not any(name in entry.get("screens_changed", []) for entry in new_entries):
            errors.append(f"{name}: fewer call sites than before, and no new narrowing entry lists it")
    for name, stop in head["stops"].items():
        if name not in base["stops"] and not stop["neighbors"]:
            errors.append(f"{name}: a new stop needs a harmless neighbor")
    return errors


def _record(ref: str | None) -> list[dict[str, Any]]:
    text = _show(ref, RECORD_PATH)
    if text is None:
        return []
    data = json.loads(text)
    if data.get("schema") != SCHEMA:
        raise ValueError("narrowing record has an unknown schema")
    return list(data["entries"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="git ref the change is compared with")
    args = parser.parse_args(argv)
    base_text = _show(args.base, REGISTRY)
    if base_text is None:
        print("no stop registry at the base; nothing to compare")
        return 0
    base, head = json.loads(base_text), json.loads(_show(None, REGISTRY) or "{}")
    screens = _screens(base)
    errors = change_errors(
        base,
        head,
        rust_facts(args.base, screens),
        rust_facts(None, _screens(head)),
        _record(args.base),
        _record(None),
    )
    for error in errors:
        print(f"stop change: {error}")
    if errors:
        print(f"A change that narrows a stop needs a new entry in {RECORD.name} and a green floor gate.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

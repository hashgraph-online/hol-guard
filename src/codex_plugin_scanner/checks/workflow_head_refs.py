"""Separate head refs that can select a checkout from ones that only label or gate a run."""

from __future__ import annotations

from collections.abc import Iterator

import yaml

# These fields gate, label or serialize a run. No later step can read them back.
_NON_REF_WORKFLOW_FIELDS = frozenset({"name", "run-name", "concurrency"})
_NON_REF_JOB_FIELDS = frozenset({"name", "if", "concurrency"})
_NON_REF_STEP_FIELDS = frozenset({"name", "if"})


def _strings(value: object, seen: set[int]) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        # Aliases share one object, so visiting each once bounds nested aliases.
        if id(value) in seen:
            return
        seen.add(id(value))
        for item in (*value, *value.values()) if isinstance(value, dict) else value:
            yield from _strings(item, seen)


def _without(fields: dict[object, object], names: frozenset[str]) -> dict[object, object]:
    return {key: value for key, value in fields.items() if key not in names}


def checkout_relevant_text(content: str) -> str:
    """Return the workflow text in which a head ref could still choose the checked-out code.

    Comments, conditions, names and concurrency groups are dropped. Scripts,
    inputs, environments and outputs are kept, because each of them can carry a
    ref to a checkout. Unreadable or unusual workflows are returned whole so
    that the finding is kept.
    """
    try:
        document = yaml.load(content, Loader=yaml.BaseLoader)
        if not isinstance(document, dict) or not isinstance(document.get("jobs"), dict):
            return content
        retained: list[object] = [_without(document, _NON_REF_WORKFLOW_FIELDS | {"jobs"})]
        for job in document["jobs"].values():
            if not isinstance(job, dict):
                return content
            steps = job.get("steps", [])
            if not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
                return content
            retained.append(_without(job, _NON_REF_JOB_FIELDS | {"steps"}))
            retained.extend(_without(step, _NON_REF_STEP_FIELDS) for step in steps)
        return "\n".join(_strings(retained, set()))
    except (yaml.YAMLError, RecursionError, TypeError, ValueError):
        return content

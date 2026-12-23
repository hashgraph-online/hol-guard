"""Constructor options for the vendored Cisco Skill Scanner."""

from __future__ import annotations

import inspect


def scanner_options(scanner_type: object, policy: object) -> dict[str, object]:
    """Return constructor options that keep the vendor scanner in-process.

    Cisco 2.1 and later compile their bundled CEL gates at construction by starting a
    native helper, even when the policy turns CEL decisions off. The scanner runs in a
    sandbox that denies process creation, so with CEL off pass an empty rule set: the
    helper never starts and the findings are the same.
    """
    cel_mode = getattr(getattr(policy, "cel", None), "mode", None)
    if getattr(cel_mode, "value", cel_mode) != "off":
        return {}
    try:
        if not callable(scanner_type):
            return {}
        parameters = inspect.signature(scanner_type).parameters
    except (TypeError, ValueError):
        return {}
    return {"cel_rules": []} if "cel_rules" in parameters else {}

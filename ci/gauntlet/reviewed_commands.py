"""Match reviewed command evidence without losing scenario-significant syntax."""

from collections.abc import Callable
from typing import Any


def missing_expected_commands(
    scenario_id: str,
    expected: list[str],
    decisions: list[dict[str, Any]],
    tokenize: Callable[[str], tuple[str, ...]],
) -> list[str]:
    """The trailing-newline probe requires the exact raw hook command."""
    key = str if scenario_id == "omp-native-python-inline-probe-ending-in-a-newline" else tokenize
    reviewed = {key(d["command"]) for d in decisions if d["command"] is not None}
    return [command for command in expected if key(command) not in reviewed]

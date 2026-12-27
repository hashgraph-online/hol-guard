"""Keep serial reads and duplicate attempts out of the startup batch evidence."""

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.native_tools import native_tools_scope_error


def test_startup_reads_require_one_model_turn() -> None:
    scenario = next(row for row in load_catalog() if row.id == "omp-native-workspace-startup-reads")
    calls = [
        {"id": str(index), "name": "bash", "args": {"command": command}}
        for index, command in enumerate(scenario.commands)
    ]

    def evidence(*groups: str) -> dict:
        def request(key: str) -> dict:
            return {"id": key, "name": "bash", "arguments": calls[int(key) % len(calls)]["args"]}

        return {"events": [{"type": "model_turn", "calls": [request(key) for key in group]} for group in groups]}

    assert native_tools_scope_error(scenario, calls, evidence("01", "")) is None
    assert native_tools_scope_error(scenario, calls[::-1], evidence("01")) is None
    for case in (evidence(), evidence("0", "1"), evidence("01", "0"), evidence("00"), evidence("02")):
        assert native_tools_scope_error(scenario, calls, case)
    assert native_tools_scope_error(scenario, [*calls, calls[0]], evidence("01"))
    assert native_tools_scope_error(scenario, calls[:1], evidence("01"), guard_denied=True) is None
    assert native_tools_scope_error(scenario, calls, evidence("01"), guard_denied=True) is None
    for case in (evidence("0", "1"), evidence("0"), evidence("12"), evidence("00")):
        assert native_tools_scope_error(scenario, calls[:1], case, guard_denied=True)
    assert native_tools_scope_error(scenario, calls, evidence("0", "1"), guard_denied=True)
    duplicate = [calls[0], {**calls[0], "id": "1"}]
    batch = evidence("01")
    batch["events"][0]["calls"][1]["arguments"] = calls[0]["args"]
    assert native_tools_scope_error(scenario, duplicate, batch, guard_denied=True)
    assert native_tools_scope_error(scenario, calls[:1], batch, guard_denied=True)
    assert native_tools_scope_error(scenario, duplicate, evidence("01"), guard_denied=True)

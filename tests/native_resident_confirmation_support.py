"""Exercise the same Rust confirmation as a posture commit without writing a sidecar."""

from pathlib import Path

from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer


def resident_confirmed(home: Path, **confirmation: object) -> bool:
    answer = runtime_answer(
        "native-policy-snapshot-resident-probe-v1",
        "policy-snapshot-resident-probe",
        {"guard_home": str(home.absolute()), "confirmation": confirmation},
        output_limit=1024,
        timeout_seconds=5,
        allow_bundled_helper=True,
    )
    assert answer is not None and type(answer.get("confirmed")) is bool
    return answer["confirmed"] is True

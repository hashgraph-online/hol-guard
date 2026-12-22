"""The browser relay bench: what it reports, and when it calls its own run broken."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import bench_browser_relay as bench
    import browser_relay_probe_driver as driver
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]


def _document(relay: list[float], direct: list[float]) -> dict[str, object]:
    return {"latency": bench.summarize({"frame_tree": {"relay": relay, "direct": direct}})}


def test_the_added_time_is_the_relay_route_less_the_direct_one() -> None:
    latency = _document([1.5] * 20, [1.0] * 20)["latency"]
    assert latency["worst_added_p95_ms"] == pytest.approx(0.5)
    assert latency["within_target"] is True


def test_added_p95_uses_matched_round_trip_differences() -> None:
    latency = _document([1.0, 11.0], [11.0, 1.0])["latency"]
    assert latency["worst_added_p95_ms"] == pytest.approx(9.0)
    assert latency["within_target"] is False


def test_a_slow_relay_is_reported_and_does_not_fail_the_run() -> None:
    document = _document([4.0] * 20, [1.0] * 20)
    assert document["latency"]["within_target"] is False
    assert bench.problems(document) == []
    assert "over the 2 ms target" in bench.markdown(document)


def test_the_slowest_command_decides_the_verdict() -> None:
    latency = bench.summarize(
        {
            "list_targets": {"relay": [1.1] * 20, "direct": [1.0] * 20},
            "frame_tree": {"relay": [5.0] * 20, "direct": [1.0] * 20},
        }
    )
    assert latency["worst_added_p95_ms"] == pytest.approx(4.0)


def test_a_broken_probe_fails_the_run() -> None:
    document: dict[str, object] = {"latency": {"error": "RuntimeError: no browser"}}
    assert bench.problems(document) == ["latency probe: RuntimeError: no browser"]
    assert "The latency probe broke" in bench.markdown(document)


@pytest.mark.parametrize(
    ("report", "problem"),
    [
        ({"passed": True, "behind_relay": True}, []),
        ({"passed": True, "behind_relay": False}, ["demo: its browser was not behind the protocol relay"]),
        ({"passed": False, "behind_relay": True, "error": "no page"}, ["demo: no page"]),
    ],
)
def test_a_driver_passes_only_when_it_worked_through_the_relay(report: dict[str, object], problem: list[str]) -> None:
    document = {**_document([1.0], [1.0]), "drivers": [{"package": "demo", **report}]}
    assert bench.problems(document) == problem


@pytest.mark.parametrize("flag", ["--cdp-endpoint", "--wsEndpoint"])
def test_the_stand_in_driver_finds_the_address_guard_passed(flag: str) -> None:
    assert driver.endpoint_from(["-y", "demo", flag, "ws://relay.test/a"]) == "ws://relay.test/a"
    assert driver.endpoint_from(["-y", "demo", f"{flag}=ws://relay.test/a"]) == "ws://relay.test/a"


def test_the_stand_in_driver_refuses_to_measure_without_the_relay(tmp_path: Path) -> None:
    (tmp_path / driver.SETTINGS).write_text(json.dumps({"warmup": 0, "samples": 1}), encoding="utf-8")
    driver.run_probe(tmp_path, ["-y", "demo", "--isolated"])
    outcome = json.loads((tmp_path / driver.RESULT).read_text(encoding="utf-8"))
    assert "not behind the protocol relay" in outcome["error"]


@pytest.mark.parametrize("size", [0, 5, 125, 126, 70_000])
def test_a_client_frame_is_masked_and_carries_its_length(size: int) -> None:
    payload, mask = bytes(index % 251 for index in range(size)), b"\x01\x02\x03\x04"
    frame = driver.encode_text(payload, mask)
    header = len(frame) - size
    assert frame[0] == 0x81
    assert frame[1] & 0x80
    assert frame[header - 4 : header] == mask
    assert bytes(byte ^ mask[index % 4] for index, byte in enumerate(frame[header:])) == payload

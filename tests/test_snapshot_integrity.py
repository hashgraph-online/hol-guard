"""Check both comparison paths with the same wire-format reports."""

import json

import pytest

from codex_plugin_scanner.capabilities import observed_capability_drift
from codex_plugin_scanner.release_diff import _wire, build_release_diff
from codex_plugin_scanner.release_diff_legacy import build_release_diff as legacy_diff
from tests.release_diff_fixture import release_payload, snapshot


@pytest.mark.parametrize(
    "change",
    [
        {"declared": ["tools:other"]},
        {"observed": ["capability:resources"]},
        {"digest": "0" * 64},
        {"digest": None},
        {"declared": [None]},
        {"declared": ["tools:search"] * 4097},
        {"observed": ["capability:tools"] * 4097},
        {"stdioDiscoveryVerified": False},
    ],
)
def test_damaged_snapshot_withholds_comparison_only(change):
    good = release_payload(revision="one", score=76, findings=[], capabilities=["capability:tools"])
    bad = release_payload(revision="two", score=79, findings=[], capabilities=["transport:stdio"])
    bad["universal"]["capabilitySnapshot"].update(change)
    for left, right, delta in ((bad, good, 3), (good, bad, -3)):
        wire = json.loads(_wire(left, right))
        damaged = wire["current" if left is bad else "baseline"]
        assert damaged["observed"] is None
        assert "declared" not in damaged
        drift = observed_capability_drift(
            left["universal"]["capabilitySnapshot"], right["universal"]["capabilitySnapshot"]
        )
        assert drift == {"status": "unknown", "changedCapabilities": []}
        for diff in (
            build_release_diff(left, right),
            legacy_diff(left, right),
        ):
            assert diff["capabilities"] == {"status": "unknown", "added": [], "removed": []}
            assert diff["scoreChange"] == delta


def test_wire_order_and_unicode_are_checked_before_converting_to_sets():
    current = snapshot(["capability:tools"], ["tools:café", "tools:search"])
    previous = snapshot(["capability:resources"])
    assert observed_capability_drift(current, previous)["status"] == "changed"
    current["declared"].reverse()
    assert observed_capability_drift(current, previous)["status"] == "unknown"


@pytest.mark.parametrize("labels", [["a" * 513], ["tools:search"] * 513, [""]])
def test_even_matching_digest_requires_bounded_labels(labels):
    assert observed_capability_drift(snapshot(["capability:tools"], labels), None)["status"] == "unknown"

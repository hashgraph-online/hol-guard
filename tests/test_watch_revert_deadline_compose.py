"""Offline Watch proof must reflect all selected policy configuration sources."""

from __future__ import annotations

from codex_plugin_scanner.guard.native_policy_snapshot_harness_postures import signed_watch_ends


def test_only_watched_harnesses_keep_the_composed_deadlines() -> None:
    combined = (300, {"codex": 150, "cursor": 350, "claude-code": 250})
    assert signed_watch_ends({"codex": "watch", "cursor": "protected", "claude-code": "watch"}, combined) == (
        300,
        {"codex": 150, "claude-code": 250},
    )


def test_unbounded_watch_is_distinct_from_missing_settings() -> None:
    assert signed_watch_ends({"codex": "watch"}, (None, {})) == (None, {})
    assert signed_watch_ends({"codex": "watch"}, None) == (0, {"codex": 0})

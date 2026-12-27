"""A step that produces nothing leaves a stable code and no message text."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_pretool
from codex_plugin_scanner.guard.runtime_health import background_diagnostics, reason_codes


@pytest.fixture
def records() -> Iterator[list[tuple[str, str]]]:
    seen: list[tuple[str, str]] = []

    def sink(event: str, detail: str) -> bool:
        seen.append((event, detail))
        return True

    reason_codes._last.clear()
    background_diagnostics.install_sink(sink)
    yield seen
    background_diagnostics.release_sink(sink)


def test_unexpected_publication_failure_has_its_own_code_and_no_message(records) -> None:
    code = reason_codes.publication_failure_code(ValueError("cannot read /srv/example/secret for rm -rf build"))

    assert code == "native_policy_publish_unexpected_valueerror"
    assert records == [("native_policy_publication_failed", f"code={code} at=unknown")]


def test_a_reason_code_raised_as_the_message_is_kept(records) -> None:
    reason_codes.publication_failure_code(ValueError("active_security_observation_conflict"))

    assert records[0][1].endswith(" reason=active_security_observation_conflict")


def test_the_same_reason_is_recorded_once_a_minute(records) -> None:
    for _ in range(3):
        reason_codes.record_reason("native_review_empty", "code=native_review_no_reply")

    assert len(records) == 1


def test_an_unavailable_runtime_is_named(records, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class Status:
        available = False

    monkeypatch.setattr(native_pretool, "native_runtime_status", Status)

    assert native_pretool.review_pre_tool_native("ls", guard_home=tmp_path, cwd=None, home_dir=None) is None
    assert records == [("native_review_empty", "code=native_review_runtime_unavailable")]

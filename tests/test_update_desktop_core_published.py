"""A Desktop update is offered only once its signed Core build is uploaded."""

from __future__ import annotations

import email.message
import urllib.error
from collections.abc import Callable
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from codex_plugin_scanner.guard.cli import (
    update_commands,
    update_desktop_apply,
    update_desktop_core,
)
from codex_plugin_scanner.guard.cli import (
    update_desktop_core_published as published,
)
from codex_plugin_scanner.guard.cli.update_outcome_copy import already_current_update_message

_LOOKUP = published.lookup_core_build
_LINUX = "x86_64-unknown-linux-gnu"
_RELEASES = "https://github.com/hashgraph-online/hol-guard/releases/download"


def _status(
    monkeypatch: pytest.MonkeyPatch,
    builds: dict[str, bool | None],
    *,
    current: str = "3.64.0a4",
    versions: tuple[str, ...] = ("3.64.0a6", "3.64.0a5", "3.64.0a4"),
    channel: str = "alpha",
) -> dict[str, object]:
    monkeypatch.setattr(update_commands, "_alpha_liveness_checker", lambda *_args: lambda _version: True)
    monkeypatch.setattr(published, "lookup_core_build", lambda version, _policy: builds[version])
    return update_desktop_apply.finalize_desktop_update_status(
        {
            "installer": "desktop",
            "current_version": current,
            "auto_updatable": True,
            "release_channel": channel,
            "version_check": {
                "source": "pypi",
                "status": "stale",
                "current_version": current,
                "latest_version": versions[0],
                "update_available": True,
            },
        },
        pypi_payload={"releases": {version: [{"yanked": False}] for version in versions}},
    )


def test_an_uploaded_build_is_offered(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = _status(monkeypatch, {"3.64.0a6": True})

    assert payload["update_available"] is True
    assert payload["latest_version"] == "3.64.0a6"
    assert "awaiting_core_version" not in payload["version_check"]


def test_a_release_without_its_build_falls_back_to_the_newest_installable_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = _status(monkeypatch, {"3.64.0a6": False, "3.64.0a5": True})

    assert payload["update_available"] is True
    assert payload["latest_version"] == "3.64.0a5"
    assert payload["version_check"]["awaiting_core_version"] == "3.64.0a6"


@pytest.mark.parametrize(
    ("current", "awaited", "channel"),
    [("3.64.0a5", "3.64.0a6", "alpha"), ("3.62.0", "3.63.0", "stable")],
)
def test_nothing_is_offered_while_the_only_newer_build_is_missing(
    monkeypatch: pytest.MonkeyPatch, current: str, awaited: str, channel: str
) -> None:
    payload = _status(monkeypatch, {awaited: False}, current=current, versions=(awaited, current), channel=channel)

    check = payload["version_check"]
    assert payload["update_available"] is False
    assert payload["latest_version"] == current
    assert check["status"] == "current"
    assert awaited in already_current_update_message(check)


def test_an_unverifiable_build_is_still_offered(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = _status(monkeypatch, {"3.64.0a6": None})

    assert payload["update_available"] is True
    assert payload["latest_version"] == "3.64.0a6"


def test_a_run_of_missing_builds_stops_at_the_lookup_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    versions = tuple(f"3.64.0a{number}" for number in range(9, 3, -1))
    asked: list[str] = []

    class Builds(dict[str, bool | None]):
        def __missing__(self, version: str) -> bool:
            asked.append(version)
            return False

    payload = _status(monkeypatch, Builds(), versions=versions)

    assert asked == list(versions[: published.MAX_CORE_BUILD_LOOKUPS])
    assert payload["update_available"] is False
    assert payload["latest_version"] == "3.64.0a4"
    assert payload["version_check"]["awaiting_core_version"] == "3.64.0a9"


def test_the_update_command_does_not_try_a_missing_build(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(update_commands, "_is_desktop_managed_runtime", lambda: True)
    monkeypatch.setattr(update_commands, "_current_version", lambda: "3.64.0a5")
    monkeypatch.setattr(update_commands, "_alpha_liveness_checker", lambda *_args: lambda _version: True)
    monkeypatch.setattr(update_commands, "_last_pypi_payload", None)
    monkeypatch.setattr(update_desktop_apply, "desktop_core_updates_supported", lambda: True)
    monkeypatch.setattr(
        update_commands,
        "_version_check_payload",
        lambda current_version, **_kwargs: {
            "source": "pypi",
            "status": "stale",
            "current_version": current_version,
            "latest_version": "3.64.0a6",
            "update_available": True,
        },
    )
    apply = MagicMock(side_effect=AssertionError("must not download a build that is not uploaded"))
    monkeypatch.setattr(update_desktop_apply, "apply_desktop_core_update", apply)
    monkeypatch.setattr(published, "lookup_core_build", lambda _version, _policy: False)

    payload, exit_code = update_commands.run_guard_update(
        dry_run=False, include_alpha=True, guard_home=tmp_path / "guard-home"
    )

    assert exit_code == 0
    assert payload["status"] == "current"
    assert payload["resulting_version"] == "3.64.0a5"
    assert "3.64.0a6 is released" in str(payload["message"])


def test_a_missing_build_is_asked_about_again_and_an_uploaded_one_is_not(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    answers = iter([False, True])
    monkeypatch.setattr(published.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(published, "lookup_core_build", lambda _version, _policy: next(answers))
    is_published = published.core_build_checker(None)

    assert is_published("3.64.0a6") is False
    clock[0] += 30
    assert is_published("3.64.0a6") is False
    clock[0] += 31
    assert is_published("3.64.0a6") is True
    clock[0] += 86_400
    assert is_published("3.64.0a6") is True


@pytest.mark.parametrize(("version", "tag"), [("3.64.0a6", "alpha%2Fv3.64.0a6"), ("3.63.0", "v3.63.0")])
def test_the_lookup_asks_for_the_file_the_update_downloads(
    monkeypatch: pytest.MonkeyPatch, version: str, tag: str
) -> None:
    monkeypatch.setattr(update_desktop_core, "platform_target", lambda: _LINUX)
    opened = MagicMock(return_value=nullcontext())
    monkeypatch.setattr(published, "managed_urlopen", opened)

    assert _LOOKUP(version, None) is True
    request = opened.call_args.args[0]
    assert request.get_method() == "HEAD"
    assert request.full_url == f"{_RELEASES}/{tag}/hol-guard-core-{version}-{_LINUX}"


def _http_error(code: int) -> Callable[[], Exception]:
    return lambda: urllib.error.HTTPError("https://example.test", code, "", email.message.Message(), None)


@pytest.mark.parametrize(
    ("error", "expected"),
    [(_http_error(404), False), (_http_error(503), None), (lambda: TimeoutError(), None)],
)
def test_only_a_not_found_reply_means_the_build_is_missing(
    monkeypatch: pytest.MonkeyPatch, error: Callable[[], Exception], expected: bool | None
) -> None:
    monkeypatch.setattr(update_desktop_core, "platform_target", lambda: _LINUX)
    monkeypatch.setattr(published, "managed_urlopen", MagicMock(side_effect=error()))

    assert _LOOKUP("3.64.0a6", None) is expected


def test_a_platform_without_core_builds_is_not_looked_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_desktop_core, "platform_target", lambda: None)
    opened = MagicMock(side_effect=AssertionError("no lookup"))
    monkeypatch.setattr(published, "managed_urlopen", opened)

    assert _LOOKUP("3.64.0a6", None) is None

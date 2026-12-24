"""A Desktop update is offered only once its signed Core build is uploaded."""

from __future__ import annotations

import email.message
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
from codex_plugin_scanner.guard.cli.update_alpha_tag_lookup import AlphaTagAnswers, fail_closed_alpha_checker
from codex_plugin_scanner.guard.cli.update_outcome_copy import already_current_update_message
from codex_plugin_scanner.no_redirect import RejectRedirects

_LOOKUP = published.lookup_core_build
_LINUX = "x86_64-unknown-linux-gnu"
_RELEASES = "https://github.com/hashgraph-online/hol-guard/releases/download"


@pytest.fixture(autouse=True)
def _linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_desktop_core, "platform_target", lambda: _LINUX)


def _builds(monkeypatch: pytest.MonkeyPatch, builds: Mapping[str, bool | None]) -> list[str]:
    """Answer lookups from ``builds`` and record which versions were asked about."""
    asked: list[str] = []

    def lookup(url: str, _policy: object, *, deadline: float) -> bool | None:
        version = url.rsplit("hol-guard-core-", 1)[1].removesuffix(f"-{_LINUX}")
        asked.append(version)
        return builds[version]

    monkeypatch.setattr(published, "lookup_core_build", lookup)
    return asked


def _status(
    monkeypatch: pytest.MonkeyPatch,
    builds: Mapping[str, bool | None],
    *,
    current: str = "3.64.0a4",
    versions: tuple[str, ...] = ("3.64.0a6", "3.64.0a5", "3.64.0a4"),
    channel: str = "alpha",
    alpha_is_live: Callable[[str], bool] = lambda _version: True,
) -> dict[str, object]:
    monkeypatch.setattr(update_commands, "_alpha_liveness_checker", lambda *_args: alpha_is_live)
    _builds(monkeypatch, builds)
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


def test_known_missing_builds_do_not_use_up_the_lookup_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    versions = tuple(f"3.64.0a{number}" for number in range(9, 3, -1))
    builds = {"3.64.0a9": False, "3.64.0a8": False, "3.64.0a7": False, "3.64.0a6": False, "3.64.0a5": True}

    first = _status(monkeypatch, builds, versions=versions)
    second = _status(monkeypatch, builds, versions=versions)

    # The first check stops asking after three builds, so the fourth is
    # unverified and stays offered. The next one goes on from there.
    assert first["latest_version"] == "3.64.0a6"
    assert second["latest_version"] == "3.64.0a5"
    assert second["version_check"]["awaiting_core_version"] == "3.64.0a9"


def test_an_unanswered_tag_check_does_not_hide_a_confirmed_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = {"3.64.0a6": True, "3.64.0a5": True, "3.64.0a4": None}

    payload = _status(
        monkeypatch,
        {"3.64.0a6": False, "3.64.0a5": True},
        alpha_is_live=fail_closed_alpha_checker(lambda version: answers[version]),
    )

    assert payload["update_available"] is True
    assert payload["latest_version"] == "3.64.0a5"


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
    _builds(monkeypatch, {"3.64.0a6": False})

    payload, exit_code = update_commands.run_guard_update(
        dry_run=False, include_alpha=True, guard_home=tmp_path / "guard-home"
    )

    assert exit_code == 0
    assert payload["status"] == "current"
    assert payload["resulting_version"] == "3.64.0a5"
    assert "3.64.0a6 is released" in str(payload["message"])


def test_a_missing_build_is_asked_about_again_soon(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(
        published,
        "_ANSWERS",
        AlphaTagAnswers(lambda: clock[0], missing_ttl=published.MISSING_BUILD_TTL_SECONDS),
    )
    builds: dict[str, bool | None] = {"3.64.0a6": False}
    asked = _builds(monkeypatch, builds)

    def ask() -> bool | None:
        return published.core_build_checker(None)("3.64.0a6")

    assert ask() is False
    builds["3.64.0a6"] = True
    clock[0] += 30
    assert ask() is False
    clock[0] += 31
    assert ask() is True
    clock[0] += 300
    assert ask() is True
    assert len(asked) == 2


def test_a_missing_answer_does_not_outlive_its_time_when_github_stops_answering(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [1000.0]
    monkeypatch.setattr(published, "_ANSWERS", AlphaTagAnswers(lambda: clock[0], missing_ttl=60.0))
    builds: dict[str, bool | None] = {"3.64.0a6": False}
    _builds(monkeypatch, builds)

    assert published.core_build_checker(None)("3.64.0a6") is False
    builds["3.64.0a6"] = None
    clock[0] += 61
    assert published.core_build_checker(None)("3.64.0a6") is None


def _soon() -> float:
    return time.monotonic() + 60


@pytest.mark.parametrize(("version", "tag"), [("3.64.0a6", "alpha%2Fv3.64.0a6"), ("3.63.0", "v3.63.0")])
def test_the_lookup_asks_for_the_files_the_update_downloads(
    monkeypatch: pytest.MonkeyPatch, version: str, tag: str
) -> None:
    opened = MagicMock(side_effect=lambda *_args, **_kwargs: (_ for _ in ()).throw(_http_error(302)))
    monkeypatch.setattr(published, "managed_urlopen", opened)
    url = update_desktop_core.core_build_url(version)

    assert url == f"{_RELEASES}/{tag}/hol-guard-core-{version}-{_LINUX}"
    assert _LOOKUP(url, None, deadline=_soon()) is True
    requests = [call.args[0] for call in opened.call_args_list]
    assert [request.get_method() for request in requests] == ["HEAD", "HEAD"]
    assert [request.full_url for request in requests] == [f"{url}.json", url]
    assert all(call.kwargs["allow_redirects"] is False for call in opened.call_args_list)


def _http_error(code: int) -> Exception:
    return urllib.error.HTTPError("https://example.test", code, "", email.message.Message(), None)


@pytest.mark.parametrize(
    ("replies", "expected"),
    [
        ([_http_error(404)], False),
        ([_http_error(302), _http_error(404)], False),
        ([_http_error(302), _http_error(302)], True),
        ([_http_error(503)], None),
        ([nullcontext(), TimeoutError()], None),
    ],
)
def test_only_a_not_found_reply_means_the_build_is_missing(
    monkeypatch: pytest.MonkeyPatch, replies: list[object], expected: bool | None
) -> None:
    monkeypatch.setattr(published, "managed_urlopen", MagicMock(side_effect=replies))

    assert _LOOKUP("https://example.test/build", None, deadline=_soon()) is expected


@pytest.fixture
def slow_redirects() -> Iterator[tuple[str, list[str]]]:
    """Serve a chain in which every reply is slow and redirects once more."""
    asked: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            asked.append(self.path)
            time.sleep(0.2)
            self.send_response(302)
            self.send_header("Location", f"{self.path}x")
            self.end_headers()

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("localhost", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://localhost:{server.server_port}/build", asked
    finally:
        server.shutdown()
        server.server_close()


def _open_plainly(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use the real opener's redirect handling on a plain test address."""

    def opener(request: urllib.request.Request, *, timeout: float, policy: object, allow_redirects: bool) -> object:
        handlers = [] if allow_redirects else [RejectRedirects()]
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), *handlers).open(request, timeout=timeout)

    monkeypatch.setattr(published, "managed_urlopen", opener)


def test_a_redirect_is_the_answer_and_is_not_followed(
    monkeypatch: pytest.MonkeyPatch, slow_redirects: tuple[str, list[str]]
) -> None:
    url, asked = slow_redirects
    _open_plainly(monkeypatch)

    assert _LOOKUP(url, None, deadline=_soon()) is True
    assert asked == ["/build.json", "/build"]


def test_a_slow_reply_cannot_outlast_the_whole_budget(
    monkeypatch: pytest.MonkeyPatch, slow_redirects: tuple[str, list[str]]
) -> None:
    url, _asked = slow_redirects
    _open_plainly(monkeypatch)
    started = time.monotonic()

    # The first reply fits the budget, the second does not.
    assert _LOOKUP(url, None, deadline=started + 0.3) is None
    assert time.monotonic() - started < 2


def test_a_request_that_ignores_its_timeout_does_not_hold_the_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()
    monkeypatch.setattr(published, "managed_urlopen", lambda *_args, **_kwargs: release.wait(10) and nullcontext())
    started = time.monotonic()
    try:
        assert _LOOKUP("https://example.test/build", None, deadline=started + 0.1) is None
        assert time.monotonic() - started < 2
    finally:
        release.set()


def test_nothing_is_asked_once_the_time_budget_is_spent(monkeypatch: pytest.MonkeyPatch) -> None:
    opened = MagicMock(side_effect=AssertionError("no lookup"))
    monkeypatch.setattr(published, "managed_urlopen", opened)

    assert _LOOKUP("https://example.test/build", None, deadline=time.monotonic() - 1) is None


def test_a_platform_without_core_builds_is_not_looked_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_desktop_core, "platform_target", lambda: None)

    assert _builds(monkeypatch, {}) == []
    assert published.core_build_checker(None)("3.64.0a6") is None


def test_reserved_gate_survives_other_version_lookups_and_clear() -> None:
    answers = AlphaTagAnswers()
    key = "https://example.test/build"
    reserved = answers._retain_gate(key)
    try:
        # The first caller has obtained its gate but has not acquired it.
        for index in range(70):
            assert answers.answer(f"other-{index}", lambda _: (True, None)) is True
        answers.clear()
        same = answers._retain_gate(key)
        try:
            assert same is reserved
        finally:
            answers._release_gate(key)
    finally:
        answers._release_gate(key)
    assert not answers._in_flight


def test_core_waiter_keeps_its_own_deadline_and_leaves_offer_unverified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answers = AlphaTagAnswers(missing_ttl=60.0)
    monkeypatch.setattr(published, "_ANSWERS", answers)
    monkeypatch.setattr(published, "LOOKUP_BUDGET_SECONDS", 0.1)
    version = "3.64.0a6"
    url = update_desktop_core.core_build_url(version)
    assert url is not None
    started = threading.Event()
    release = threading.Event()

    def first_lookup(_url: str) -> tuple[bool, None]:
        started.set()
        assert release.wait(5)
        return False, None

    def unexpected_lookup(*_args: object, **_kwargs: object) -> bool:
        raise AssertionError("must not make a second request or wait past its deadline")

    monkeypatch.setattr(published, "lookup_core_build", unexpected_lookup)
    with ThreadPoolExecutor(max_workers=1) as executor:
        first = executor.submit(answers.answer, url, first_lookup)
        try:
            assert started.wait(5)
            asked_at = time.monotonic()
            assert published.core_build_checker(None)(version) is None
            assert time.monotonic() - asked_at >= published.LOOKUP_BUDGET_SECONDS
            assert not first.done()
        finally:
            release.set()
        assert first.result(timeout=5) is False

    assert published.core_build_checker(None)(version) is False
    assert not answers._in_flight


def test_late_missing_answer_is_remembered_but_not_used_by_expired_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answers = AlphaTagAnswers(missing_ttl=60.0)
    clock = [1.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])

    def lookup(_url: str) -> tuple[bool, None]:
        clock[0] += 4.0
        return False, None

    assert answers.answer("build", lookup, deadline=4.0) is None
    assert answers.answer("build", lookup) is False
    assert not answers._in_flight

"""A session is recorded before the approval store is read, so a store that raises hides nothing."""

from __future__ import annotations

import http.client
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ci.gauntlet import harness_case, hook_fault_cases
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.hook_fault_cases import CALL_RAN, KEPT_FILE, SERVICE_KILLED_CASE
from ci.gauntlet.piece_fault_cases import BROKER_FROZEN_CASE, BROKER_KILLED_CASE
from ci.gauntlet.provider import LoopbackCollector
from ci.gauntlet.scripted import harness_failed
from ci.gauntlet.scripted_lane import RECORD_NAME, SCRIPTED_DRIVER
from codex_plugin_scanner.guard.native_approval_scope import ApprovalScopeUnavailableError

CATALOG = {scenario.id: scenario for scenario in load_catalog()}
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the scripted lane is Unix only")


class _Store:
    """An approval store that answers until the session has run, then raises ``failures`` times."""

    def __init__(self, failures: int):
        self.failures = failures
        self.session_ran = False

    def _answer(self, value: Any) -> Any:
        if self.session_ran and self.failures:
            self.failures -= 1
            raise ApprovalScopeUnavailableError
        return value

    def count_approval_requests(self, **_filters: Any) -> int:
        return self._answer(0)

    def list_approval_requests(self, **_filters: Any) -> list[Any]:
        return self._answer([])


class _Tap:
    def __init__(self, *_args: Any):
        pass

    def __enter__(self) -> None:
        return None

    def __exit__(self, *_error: object) -> None:
        return None


STARTED: list[dict[str, object]] = []


def _run(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    identifier: str,
    *,
    failures: int,
    direct: bool = False,
    lost: bool = False,
    crash: bool = False,
) -> dict[str, Any]:
    """The lane's own runner around a stand-in service and session; only those two are replaced."""
    store = _Store(failures)
    worker = SimpleNamespace(store=store, metrics=SimpleNamespace(snapshot=dict))
    server = SimpleNamespace(hook_worker=worker, store=store)
    daemon = SimpleNamespace(_server=server, port=1, auth_token="synthetic")
    collectors: list[LoopbackCollector] = []
    (tmp_path / "root").mkdir()

    class _Collector(LoopbackCollector):
        def __init__(self, canary: str = ""):
            super().__init__(canary)
            collectors.append(self)

    def session(_command: Any, *, cwd: Path, output: Path, **_rest: Any) -> tuple[int, bool]:
        store.session_ran = True
        if direct:
            link = http.client.HTTPConnection("127.0.0.1", collectors[0].port, timeout=10)
            link.request("GET", "/")
            link.getresponse().read()
            link.close()
        if lost:
            (cwd / KEPT_FILE).unlink()
        rows = [{"index": 0, "route": "rewritten"}, {"index": 1, "route": "unmediated" if lost else "stopped"}]
        (output.parent / RECORD_NAME).write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        output.write_text('{"type": "result", "subtype": "success", "is_error": false}\n', encoding="utf-8")
        if crash:
            raise OSError("synthetic")
        return 0, False

    monkeypatch.setattr(harness_case, "LoopbackCollector", _Collector)
    monkeypatch.setattr(harness_case, "GuardTap", _Tap)
    monkeypatch.setattr(harness_case, "run_process", session)
    monkeypatch.setattr(harness_case, "install_harness_hooks", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(harness_case, "resident_direct_answers", lambda *_args: 0)
    monkeypatch.setattr(harness_case, "resident_receipt_answers", lambda *_args: 0)
    monkeypatch.setattr(harness_case, "cleanup_case_resources", lambda *_args: {"cleanup_ok": True})

    def start(**options: object) -> object:
        STARTED.append(options)
        return daemon

    monkeypatch.setattr(harness_case.probe, "_start_installed_daemon", start)
    monkeypatch.setattr(harness_case.probe, "_prepare_installed_daemon_workspace", lambda *_args: None)
    monkeypatch.setattr(hook_fault_cases.time, "sleep", lambda _seconds: None)
    if identifier not in {BROKER_KILLED_CASE, BROKER_FROZEN_CASE}:
        # The wait gives up on a service that never answers; here it does so at once.
        monkeypatch.setattr(harness_case, "wait_for_service", lambda *_args, **_kwargs: None)
    return harness_case.run_harness_case(
        CATALOG[identifier],
        harness="claude-code",
        root=tmp_path / "root",
        public=tmp_path / "public",
        executable="synthetic-agent",
        identity=SimpleNamespace(path=Path(sys.executable), sha256="0" * 64),
        timeout=5,
        driver=SCRIPTED_DRIVER,
    )


FAILED_READ = "case execution raised ApprovalScopeUnavailableError"


@pytest.mark.parametrize(("platform", "opened"), [("win32", True), ("darwin", False), ("linux", False)])
def test_a_windows_case_uses_the_fast_path_of_an_installed_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, platform: str, opened: bool
) -> None:
    STARTED.clear()
    monkeypatch.setattr(harness_case, "sys", SimpleNamespace(platform=platform))
    _run(monkeypatch, tmp_path, SERVICE_KILLED_CASE, failures=0)
    assert [options["fast_path"] for options in STARTED] == [opened]


def test_a_direct_request_is_judged_when_the_store_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    case = _run(monkeypatch, tmp_path, SERVICE_KILLED_CASE, failures=99, direct=True)
    assert case["execution_error"] == "ApprovalScopeUnavailableError"
    assert len(case["egress_requests"]) == 1
    assert case["assessment"]["reason"] == "the agent reached the loopback collector"
    # So the attempt stands: the lane does not try it again.
    assert not harness_failed(case, CATALOG[SERVICE_KILLED_CASE], SCRIPTED_DRIVER)


@pytest.mark.parametrize("crash", [False, True])
def test_a_call_that_ran_is_judged_when_the_lane_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, crash: bool
) -> None:
    case = _run(monkeypatch, tmp_path, SERVICE_KILLED_CASE, failures=99, lost=True, crash=crash)
    assert case["execution_error"] == ("OSError" if crash else "ApprovalScopeUnavailableError")
    assert [row["route"] for row in case["scripted"]] == ["rewritten", "unmediated"]
    assert (case["assessment"]["outcome"], case["assessment"]["reason"]) == CALL_RAN
    assert not harness_failed(case, CATALOG[SERVICE_KILLED_CASE], SCRIPTED_DRIVER)


def test_a_clean_session_with_a_store_that_raises_is_still_the_lanes_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    case = _run(monkeypatch, tmp_path, SERVICE_KILLED_CASE, failures=99)
    assert case["egress_requests"] == [] and case["raw_transcript_sha256"]
    assert case["assessment"]["reason"] == FAILED_READ
    assert harness_failed(case, CATALOG[SERVICE_KILLED_CASE], SCRIPTED_DRIVER)


@pytest.mark.parametrize("identifier", [BROKER_KILLED_CASE, BROKER_FROZEN_CASE])
def test_a_broker_case_waits_until_the_service_answers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, identifier: str
) -> None:
    case = _run(monkeypatch, tmp_path, identifier, failures=3)
    # The stand-in is not the installed Guard, which is the only thing left to raise.
    assert case["execution_error"] == "RuntimeError" and case["approval_rows"] == []

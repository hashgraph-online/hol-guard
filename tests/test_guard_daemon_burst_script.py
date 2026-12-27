"""What the burst check reports when hooks find the policy not ready."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import check_guard_daemon_burst as burst

PREFIX = "HOL Guard could not prepare the native policy safely."
RETRY = "This is usually temporary. Retry this action."


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        (f"{PREFIX} native_client_timed_out. {RETRY}", "native_client_timed_out"),
        (f"{PREFIX} native_client_failed:detail=1. {RETRY}", "native_client_failed"),
        (f"{PREFIX} The native runtime is not answering. Retry once more.", "runtime not answering"),
        ("Guard is finishing a policy update; this action was not run.", "policy update in progress"),
        ("HOL Guard is still starting (it restarts after each update).", "daemon still starting"),
        (f"{PREFIX} {RETRY}", "not named"),
        (f"{PREFIX} /example/private/file could not be read.", "not named"),
        ("echo native_client_timed_out", "not named"),
        (None, "not named"),
    ],
)
def test_only_a_bare_code_is_read_from_a_not_ready_reply(reason: str | None, expected: str) -> None:
    body = json.dumps({"reason_code": "native_policy_not_ready", "reason": reason}).encode()
    assert burst._reply_kind(body) == burst.NOT_READY
    assert burst._publish_error(body) == expected


@pytest.mark.parametrize("not_ready", [0, 2])
def test_the_burst_fails_on_not_ready_and_names_the_publish_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], not_ready: int
) -> None:
    def urlopen(request: object, timeout: float) -> object:
        if isinstance(request, str):
            return contextlib.nullcontext(SimpleNamespace(status=200, read=lambda: b"ok"))
        index = calls.pop()
        reply = (
            {"reason_code": "native_policy_not_ready", "reason": f"{PREFIX} native_client_timed_out. {RETRY}"}
            if index < not_ready
            else {"decision": "allow"}
        )

        def read() -> bytes:
            time.sleep(0.1)
            return json.dumps(reply).encode()

        return contextlib.nullcontext(SimpleNamespace(status=200, read=read))

    # The last call, made after the burst, takes the final entry.
    calls = [9, *range(4)]
    execution = SimpleNamespace(daemon_url="http://guard.invalid", endpoint="http://guard.invalid/hook", auth_token="x")
    monkeypatch.setattr(burst.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(burst.stress, "_prepare_stress_execution", lambda *_: (None, execution, Path("unused")))
    for name in ("_wait_until_health_ready", "_wait_until_daemon_lifecycle_ready", "_stress_warmup"):
        monkeypatch.setattr(burst.stress, name, lambda *_: None)
    monkeypatch.setattr(burst.stress, "_cleanup_stress_runtime", lambda *_: None)
    monkeypatch.setattr(burst, "_raise_open_file_limit", lambda *_: None)
    monkeypatch.setattr(sys, "argv", ["burst", "--hooks", "4"])

    assert burst.main() == (1 if not_ready else 0)
    printed = capsys.readouterr()
    payload = json.loads(printed.out)
    if not_ready:
        assert payload["outcomes"][burst.NOT_READY] == 2
        assert payload["publish_errors"] == {"native_client_timed_out": 2}
        assert "2 hooks got no review or fail-safe answer" in printed.err
        assert "named by not-ready answers: {'native_client_timed_out': 2}" in printed.err
    else:
        assert payload["outcomes"] == {"reviewed": 4}
        assert payload["publish_errors"] == {}
        assert printed.err == ""

"""The execution CLI preserves authority checks and validated snapshot cleanup."""

import hashlib
import json
import os
import tempfile
import time
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.cli import commands_dispatch_contained as contained
from codex_plugin_scanner.guard.cli import commands_dispatch_local as cli
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.runtime import contained_test_hook as sink
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError
from codex_plugin_scanner.guard.store import GuardStore


# OMP and Pi are included because a call that moves to the background settles
# before its job reads the request, so only the sink can remove it.
@pytest.mark.parametrize("harness", ["zcode", "omp", "pi"])
@pytest.mark.parametrize("failed", [False, True])
def test_dispatch_cleans_validated_requests_even_when_execution_fails(tmp_path, monkeypatch, failed, harness):
    from codex_plugin_scanner.guard.cli import commands_hook_native_authority as authority

    temp = Path.home() / "AppData/Local/Temp" if os.name == "nt" else tmp_path
    directory = Path(tempfile.mkdtemp(prefix="hol-guard-contained-test-", dir=temp))
    request = directory / "request.json"
    original = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": "bunx vitest run"}}
    raw = json.dumps(
        {"schema": "guard-contained-test-request.v1", "workspace": str(tmp_path), "payload": original}
    ).encode()
    request.write_bytes(raw)
    request.chmod(0o600)
    digest = hashlib.sha256(raw).hexdigest()
    monkeypatch.chdir(tmp_path)
    with pytest.raises(RestrictedPytestError):
        sink.read_contained_test_request(request, "0" * 64, workspace=tmp_path, consume=True)
    assert request.read_bytes() == raw
    assert sink.read_contained_test_request(request, digest, workspace=tmp_path) == original
    assert request.exists()
    receipt = {"decision": "deny", "required_execution_profile": "vitest-readonly-v1"}

    def authorize(**kwargs):
        assert kwargs["harness"] == harness
        stamped = kwargs["payload"]
        assert stamped["guard_execution_environment"]["environment_digest"]
        assert {key: value for key, value in stamped.items() if key != "guard_execution_environment"} == {
            **original,
            "guard_containment_receipt_only": True,
        }
        return receipt

    monkeypatch.setattr(authority, "try_native_hook_authority", authorize)

    def execute(payload, **kwargs):
        assert payload == original
        assert not request.exists()
        with pytest.raises(RestrictedPytestError):
            sink.read_contained_test_request(request, digest, workspace=tmp_path, consume=True)
        assert kwargs["authorize"](payload) is receipt
        if failed:
            raise RestrictedPytestError("synthetic_denial", "denied")
        return 0

    monkeypatch.setattr(sink, "run_authorized_contained_test", execute)
    args = Namespace(request_file=str(request), request_sha256=digest, harness=harness, timeout_seconds=30)
    result = cli._run_guard_execute_contained_test_command(
        args,
        guard_home=tmp_path,
        workspace=tmp_path,
        context=HarnessContext(tmp_path, tmp_path, tmp_path),
        store=GuardStore(tmp_path),
    )
    assert result == (126 if failed else 0)
    assert not request.exists()
    assert not directory.exists()


def _dispatch_asks(tmp_path, monkeypatch, asks):
    from codex_plugin_scanner.guard.cli import commands_hook_native_authority as authority

    request = tmp_path / "request.json"
    request.write_text("synthetic")
    original = {"tool_input": {"command": "node node_modules/jest/bin/jest.js"}}
    monkeypatch.setattr(sink, "read_contained_test_request", lambda *args, **kwargs: original)
    deadlines = []

    def authorize(**kwargs):
        deadlines.append((time.monotonic(), kwargs.get("deadline")))
        return {"decision": "deny"}

    monkeypatch.setattr(authority, "try_native_hook_authority", authorize)

    def execute(payload, **kwargs):
        for _ in range(asks):
            kwargs["authorize"](payload)
        return 0

    monkeypatch.setattr(sink, "run_authorized_contained_test", execute)
    args = Namespace(request_file=str(request), request_sha256="a" * 64, harness="omp", timeout_seconds=30)
    assert (
        cli._run_guard_execute_contained_test_command(
            args,
            guard_home=tmp_path,
            workspace=tmp_path,
            context=HarnessContext(tmp_path, tmp_path, tmp_path),
            store=GuardStore(tmp_path),
        )
        == 0
    )
    return deadlines


def test_each_sink_authority_ask_gets_more_than_the_hook_default(tmp_path, monkeypatch):
    # The receipt check and every Windows host-step check re-judge Git steps
    # whose proofs can outlast the one-second hook default on a slow host; an
    # ask without its own deadline turned that into a review and exit 126.
    deadlines = _dispatch_asks(tmp_path, monkeypatch, asks=2)
    assert len(deadlines) == 2
    for asked_at, deadline in deadlines:
        assert deadline is not None
        assert deadline - asked_at > 1.0


def test_a_later_ask_gets_its_own_budget_not_the_first_asks(tmp_path, monkeypatch):
    # Host steps are asked about after earlier steps ran, so a deadline taken
    # once for the whole run would leave the later asks with whatever was left.
    # Each ask reads the clock when it starts and again to time itself.
    clock = iter([100.0, 100.5, 140.0, 140.5])
    monkeypatch.setattr(contained, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    deadlines = [deadline for _, deadline in _dispatch_asks(tmp_path, monkeypatch, asks=2)]
    budget = contained.CONTAINED_SINK_AUTHORITY_SECONDS
    assert deadlines == [100.0 + budget, 140.0 + budget]


def test_sink_authority_ask_stays_bounded(tmp_path, monkeypatch):
    # The sink still fails closed in bounded time: its budget stays under the
    # native runtime's nine-second ceiling instead of waiting without limit.
    deadlines = _dispatch_asks(tmp_path, monkeypatch, asks=1)
    asked_at, deadline = deadlines[0]
    assert deadline is not None
    assert deadline - asked_at <= 9.0
    assert contained.CONTAINED_SINK_AUTHORITY_SECONDS <= 9.0

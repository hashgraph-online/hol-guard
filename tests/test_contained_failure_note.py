"""A contained run that fails in the Python sink is recorded and told to the agent."""

from argparse import Namespace
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import resident_evidence_client as resident
from codex_plugin_scanner.guard.cli import commands_dispatch_local as cli
from codex_plugin_scanner.guard.cli import contained_failure_note as note
from codex_plugin_scanner.guard.runtime import contained_test_hook as sink
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError


class _Client:
    def __init__(self, sent, outcome):
        self._sent = sent
        self._outcome = outcome

    def submit_contained_failure(self, **fields):
        self._sent.append(fields)
        if isinstance(self._outcome, Exception):
            raise self._outcome
        return self._outcome


def _fail_in_sink(tmp_path, monkeypatch, outcome, receipt):
    from codex_plugin_scanner.guard.cli import commands_hook_native_authority as authority

    sent = []
    monkeypatch.setattr(resident, "ResidentEvidenceClient", lambda *, store: _Client(sent, outcome))
    request = tmp_path / "request.json"
    request.write_text("synthetic")
    original = {"tool_input": {"command": "bunx vitest run"}}
    monkeypatch.setattr(sink, "read_contained_test_request", lambda *args, **kwargs: original)
    monkeypatch.setattr(authority, "try_native_hook_authority", lambda **kwargs: receipt)

    def execute(payload, **kwargs):
        kwargs["authorize"](payload)
        raise RestrictedPytestError("synthetic_denial", "denied")

    monkeypatch.setattr(sink, "run_authorized_contained_test", execute)
    args = Namespace(request_file=str(request), request_sha256="a" * 64, harness="omp", timeout_seconds=30)
    result = cli._run_guard_execute_contained_test_command(
        args,
        guard_home=tmp_path,
        workspace=tmp_path,
        context=SimpleNamespace(home_dir=tmp_path),
        store=object(),
    )
    return result, sent, original


def test_a_failed_python_sink_run_is_recorded_with_its_reason(tmp_path, monkeypatch, capsys):
    # Before this, the sink printed the reason and exited 126 with nothing in
    # Guard's activity: the agent saw a bare failure and the user saw no row.
    receipt = {"decision": "deny", "required_execution_profile": "vitest-readonly-v1"}
    result, sent, original = _fail_in_sink(tmp_path, monkeypatch, True, receipt)
    assert result == 126
    assert sent == [
        {
            "harness": "omp",
            "kind": "vitest-readonly-v1",
            "reason_code": "synthetic_denial",
            "exit_code": 126,
            "payload": original,
        }
    ]
    err = capsys.readouterr().err
    assert "synthetic_denial: denied" in err
    assert note.RECORDED in err


@pytest.mark.parametrize("outcome", [False, RuntimeError("resident unavailable")])
def test_an_unrecorded_failure_still_says_what_to_do(tmp_path, monkeypatch, capsys, outcome):
    result, sent, _ = _fail_in_sink(tmp_path, monkeypatch, outcome, {"decision": "deny"})
    assert result == 126
    assert sent[0]["kind"] == note.UNAUTHORIZED_KIND
    err = capsys.readouterr().err
    assert note.UNRECORDED in err
    assert note.RECORDED not in err


def test_receipt_kind_reads_only_a_named_profile():
    assert note.receipt_kind({"required_execution_profile": "pytest-v1"}) == "pytest-v1"
    assert note.receipt_kind({"required_execution_profile": ""}) is None
    assert note.receipt_kind(None) is None

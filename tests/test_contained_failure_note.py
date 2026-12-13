"""A contained run that fails in the Python sink is recorded and told to the agent."""

from argparse import Namespace
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard import resident_evidence_client as resident
from codex_plugin_scanner.guard.cli import commands_dispatch_local as cli
from codex_plugin_scanner.guard.cli import contained_failure_note as note
from codex_plugin_scanner.guard.mdm import runtime_request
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


def _fail_in_sink(tmp_path, monkeypatch, outcome, receipt, *, native=None, review=None):
    from codex_plugin_scanner.guard.cli import commands_hook_native_authority as authority

    sent = []
    monkeypatch.setattr(resident, "ResidentEvidenceClient", lambda *, store: _Client(sent, outcome))
    monkeypatch.setattr(
        runtime_request,
        "runtime_answer",
        native if native is not None else lambda _feature, _command, request, **_kwargs: request.build(()),
    )
    request = tmp_path / "request.json"
    request.write_text("synthetic")
    original = {"tool_input": {"command": "bunx vitest run"}}
    monkeypatch.setattr(sink, "read_contained_test_request", lambda *args, **kwargs: original)
    monkeypatch.setattr(authority, "try_native_hook_authority", review or (lambda **kwargs: receipt))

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
        store=SimpleNamespace(guard_home=tmp_path, guard_source="fixture"),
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


@pytest.mark.parametrize("reply", ["recorded", "lost", "no_resident", "ambiguous"])
def test_a_capable_launcher_allows_fallback_only_before_sending(tmp_path, monkeypatch, capsys, reply):
    captured = []

    def native(feature, command, request, *, on_dispatch, **_kwargs):
        assert feature == "hook-evidence-writer-v1"
        assert command == "contained-failure-record"
        captured.append(request.build(("native-contained-failure-record-v1",)))
        on_dispatch()
        return {
            "recorded": {"note": note.RECORDED},
            "lost": None,
            "no_resident": {"use_legacy_route": True},
            "ambiguous": {"use_legacy_route": True, "note": note.RECORDED},
        }[reply]

    receipt = {"required_execution_profile": "pytest-v1", "event_id": "fixture-receipt"}
    result, legacy_sent, original = _fail_in_sink(tmp_path, monkeypatch, True, receipt, native=native)
    assert result == 126
    assert len(legacy_sent) == int(reply == "no_resident")
    if legacy_sent:
        assert legacy_sent[0]["kind"] == "pytest-v1"
    assert len(captured) == 1
    assert 0 < captured[0].pop("budget_ms") <= 3000
    assert captured[0] == {
        "guard_home": str(tmp_path),
        "source": "fixture",
        "harness": "omp",
        "required_execution_profile": "pytest-v1",
        "reason_code": "synthetic_denial",
        "exit_code": 126,
        "payload": original,
    }
    assert capsys.readouterr().err.splitlines() == [
        "synthetic_denial: denied",
        note.UNRECORDED if reply in {"lost", "ambiguous"} else note.RECORDED,
    ]


def test_a_request_expiring_during_preflight_can_use_the_legacy_recorder(tmp_path, monkeypatch, capsys):
    runtime_answer = runtime_request.runtime_answer
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "runtime"),
        capabilities=SimpleNamespace(features=("hook-evidence-writer-v1", "native-contained-failure-record-v1")),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_kwargs: status)
    monkeypatch.setattr(native_runtime, "_run_native_process", lambda *_args, **_kwargs: pytest.fail("spawned"))

    def expire(feature, command, request, **kwargs):
        deadline = kwargs["deadline"]
        times = iter((deadline - 0.1, deadline))
        monkeypatch.setattr(runtime_request, "time", SimpleNamespace(monotonic=lambda: next(times)))
        return runtime_answer(feature, command, request, **kwargs)

    receipt = {"required_execution_profile": "pytest-v1"}
    result, legacy_sent, _ = _fail_in_sink(tmp_path, monkeypatch, True, receipt, native=expire)
    assert result == 126
    assert len(legacy_sent) == 1
    assert legacy_sent[0]["kind"] == "pytest-v1"
    assert capsys.readouterr().err.splitlines() == ["synthetic_denial: denied", note.RECORDED]


@pytest.mark.parametrize("features", [(), ("native-contained-failure-record-v2",)])
def test_the_failure_says_why_the_resident_did_not_answer(tmp_path, monkeypatch, features):
    # A refusal printed "the native policy runtime did not answer" and kept no
    # cause, so a slow or absent resident could not be told apart afterwards.
    from codex_plugin_scanner.guard import native_resident_client

    captured = []

    def review(*, trace, **_kwargs):
        trace["direct_defer"] = "resident_not_ready"
        native_resident_client.record_native_resident_client_failure_code("resident_ack_timeout")
        # Rendering the refusal replaced the code; the first one is the cause.
        native_resident_client.record_native_resident_client_failure_code(None)
        native_resident_client.record_native_resident_client_failure_code("native_client_timed_out")
        return {"decision": "deny", "reason_code": "native_pre_tool_unavailable"}

    def native(_feature, _command, request, *, on_dispatch, **_kwargs):
        captured.append(request.build(("native-contained-failure-record-v1", *features)))
        on_dispatch()
        return {"note": note.RECORDED}

    result, _, _ = _fail_in_sink(tmp_path, monkeypatch, True, None, native=native, review=review)
    assert result == 126
    if not features:
        assert "diagnosis" not in captured[0]
        return
    diagnosis = captured[0]["diagnosis"]
    assert 0 <= diagnosis.pop("authority_elapsed_ms") <= 3000
    assert diagnosis == {"cause": "resident_ack_timeout", "direct_defer": "resident_not_ready"}


def test_a_diagnostic_requests_failure_is_not_the_first_failure(tmp_path, monkeypatch):
    # A readiness question that timed out while the direct lane deferred was
    # kept as the cause, though the review's own request failed differently.
    from codex_plugin_scanner.guard import native_resident_client

    def failing(**_kwargs):
        native_resident_client.record_native_resident_client_failure_code("native_client_timed_out")
        return None

    monkeypatch.setattr(native_resident_client, "_resident_client_request", failing)
    with native_resident_client.native_resident_client_first_failure() as first:
        native_resident_client.native_resident_client_request(
            executable=tmp_path / "runtime",
            guard_home=tmp_path,
            environment={},
            payload=b"{}",
            timeout_seconds=1.0,
            diagnostic=True,
        )
        native_resident_client.record_native_resident_client_failure_code("native_client_stream_failed")
    assert first == ["native_client_stream_failed"]


def test_a_diagnostic_error_frame_leaves_the_failure_code_alone(tmp_path, monkeypatch):
    # The decode recorded a diagnostic's error frame after its restore, so it
    # replaced the caller's code and could take the first-failure slot.
    import json
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_execution, native_resident_client
    from codex_plugin_scanner.guard.native_approval_errors import FINITE_FAILURE_CODES

    code = min(FINITE_FAILURE_CODES)
    frame = json.dumps({"error": code, "retryable": True}).encode()
    monkeypatch.setattr(native_execution, "native_resident_client_request", lambda **_kwargs: frame)
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "runtime", sha256="0" * 64),
        capabilities=SimpleNamespace(features=("resident-protocol-v2", "fixture-v1")),
    )

    def ask(*, diagnostic):
        return native_execution._resident_request(
            operation="fixture",
            request={},
            guard_home=tmp_path,
            timeout_seconds=1.0,
            required_feature="fixture-v1",
            record_resilience=False,
            diagnostic=diagnostic,
            status=status,
        )

    native_resident_client.record_native_resident_client_failure_code(None)
    with native_resident_client.native_resident_client_first_failure() as first:
        ask(diagnostic=True)
        assert native_resident_client.native_resident_client_failure_code() is None
        ask(diagnostic=False)
    assert native_resident_client.native_resident_client_failure_code() == code
    assert first == [code]


def test_a_diagnosis_keeps_only_codes_and_a_bounded_time():
    assert note._diagnosis(
        {"cause": "has space", "direct_defer": "/private/path", "authority_elapsed_ms": 10**9, "extra": "x"}
    ) == {"authority_elapsed_ms": 600_000}
    assert note._diagnosis({"authority_elapsed_ms": True}) == {}
    assert note._diagnosis(None) == {}


def test_the_authority_ask_reports_the_direct_lane_defer(tmp_path, monkeypatch):
    from codex_plugin_scanner.guard.cli import commands_hook_native_authority as authority

    monkeypatch.setattr(
        authority, "native_hook_direct", lambda **_kwargs: {"outcome": "defer", "reason": "resident_not_ready"}
    )

    class _Worker:
        def __init__(self, **_kwargs):
            pass

        def review_http_payload(self, **_kwargs):
            return {"decision": "deny", "reason_code": "native_pre_tool_unavailable"}

    monkeypatch.setattr(authority, "HookWorker", _Worker)
    monkeypatch.setattr(authority, "ResidentEvidenceClient", lambda **_kwargs: None)
    trace: dict[str, object] = {}
    answer = authority.try_native_hook_authority(
        payload={"hook_event_name": "PreToolUse"},
        harness="omp",
        home_dir=tmp_path,
        guard_home=tmp_path,
        workspace=tmp_path,
        store=SimpleNamespace(guard_home=tmp_path),
        trace=trace,
    )
    assert answer["reason_code"] == "native_pre_tool_unavailable"
    assert trace == {"direct_defer": "resident_not_ready"}

"""``hol-guard hook`` prints what the resident read from the daemon answer."""

from __future__ import annotations

import io
import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.cli import commands_hook_native_authority as cli
from codex_plugin_scanner.guard.hook_review.hook_fail_closed import fail_closed_response


def test_bridge_harness_prints_the_resident_rendering(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, object], str, float | None]] = []

    def rendered(harness, response, *, event_name, deadline=None, document=False, deliver_failure=False, **_kwargs):
        assert document and deliver_failure
        calls.append((harness, dict(response), event_name, deadline))
        return {"stdout": '{"decision":"deny"}', "stderr": "", "exit_code": 2}

    monkeypatch.setattr(cli, "native_cli_hook_emit", rendered)
    stream = io.StringIO()
    deadline = time.monotonic() + 30.0
    code = cli.emit_hook_review(
        "grok", {"policy_action": "block"}, event_name="PreToolUse", output_stream=stream, deadline=deadline
    )
    assert code == 2
    assert stream.getvalue() == '{"decision":"deny"}\n'
    assert calls == [("grok", {"policy_action": "block"}, "PreToolUse", deadline)]


@pytest.mark.parametrize("answer", (None, {"stdout": 1, "stderr": "", "exit_code": 0}, {"exit_code": True}))
def test_bridge_harness_fails_closed_without_a_rendering(monkeypatch: pytest.MonkeyPatch, answer) -> None:
    monkeypatch.setattr(cli, "native_cli_hook_emit", lambda *_args, **_kwargs: answer)
    stream = io.StringIO()
    code = cli.emit_hook_review("kimi", {"policy_action": "allow"}, event_name="PreToolUse", output_stream=stream)
    payload = json.loads(stream.getvalue())
    assert code == 2
    assert payload["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_grok_uses_native_failure_output_without_generic_exit_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "native_cli_hook_emit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(cli, "fail_closed_response", lambda *_a, **_kw: pytest.fail("generic document"))
    stream = io.StringIO()

    code = cli.emit_hook_review("grok", {"policy_action": "allow"}, event_name="PreToolUse", output_stream=stream)

    assert code == 0
    assert json.loads(stream.getvalue())["decision"] == "deny"


def _fail_closed_line(harness: str, event_name: str) -> str:
    return json.dumps(fail_closed_response(harness, event_name), ensure_ascii=True, separators=(",", ":")) + "\n"


@pytest.mark.parametrize(
    ("harness", "event", "expected"),
    [
        ("cursor", "PreToolUse", 2),
        ("claude-code", "PermissionRequestV2", 0),
        ("codex", "PermissionRequest", 0),
        ("codex", "PermissionRequestV2", 1),
        ("pi", "UserPromptSubmit", 0),
        ("omp", "PreToolUse", 0),
        ("opencode", "PreToolUse", 1),
        ("unknown", "PreToolUse", 1),
    ],
)
def test_offline_denial_needs_no_verdict_lookup(monkeypatch: pytest.MonkeyPatch, harness, event, expected) -> None:
    monkeypatch.setattr(cli, "native_cli_hook_emit", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.mdm.runtime_request.runtime_answer",
        lambda *_a, **_kw: pytest.fail("second runtime call"),
    )
    stdout, stderr, status = cli._bridge_hook_output(
        harness, {"policy_action": "allow"}, event_name=event, guard_home=None, deadline=0.0
    )
    assert (stdout, stderr, status) == (_fail_closed_line(harness, event).rstrip(), "", expected)


@pytest.mark.parametrize(
    ("event", "status"),
    [("Stop", 0), ("post_toolcall", 0), ("after-change", 0), ("tool.execute.before", 1), ("unknownEvent", 1)],
)
def test_offline_document_delivery_without_availability_lookup(monkeypatch, event, status):
    monkeypatch.setattr(cli, "native_cli_hook_emit", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_availability._native_availability",
        lambda *_a, **_kw: pytest.fail("a missed renderer must not trigger another availability request"),
    )
    for response in ({}, {"policy_action": "allow"}):
        result = cli._bridge_hook_output("opencode", response, event_name=event, guard_home=None, deadline=0.0)
        expected = _fail_closed_line("opencode", event).rstrip() if status or response else ""
        assert result == (expected, "", status)


def test_empty_passive_output_uses_one_resident_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "offline_document_delivery", lambda *_: pytest.fail("extra lookup"))

    def rendered(*_args, document=False, **_kwargs):
        assert document
        return {"stdout": "", "stderr": "", "exit_code": 0}

    monkeypatch.setattr(cli, "native_cli_hook_emit", rendered)
    stream = io.StringIO()
    assert cli.emit_hook_review("codex", {}, event_name="Stop", output_stream=stream) == 0
    assert stream.getvalue() == ""


def test_previous_resident_empty_passive_document_stays_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_availability._native_availability",
        lambda *_a, **_kw: pytest.fail("legacy delivery must not require another call"),
    )
    monkeypatch.setattr(
        cli, "native_cli_hook_emit", lambda *_a, **_kw: {"stdout": "{}", "policy_action": "allow", "exit_code": 0}
    )
    stream = io.StringIO()
    assert cli.emit_hook_review("codex", {}, event_name="Stop", output_stream=stream) == 0
    assert stream.getvalue() == ""


@pytest.mark.parametrize("exit_code", (0, 2))
def test_other_harness_prints_the_resident_document(monkeypatch: pytest.MonkeyPatch, exit_code: int) -> None:
    calls: list[tuple[str, dict[str, object], str, float | None, bool]] = []
    printed = '{\n  "policy_action": "block",\n  "approval_url": "http://127.0.0.1/a#guard-token=Ab.c~d"\n}'

    def rendered(harness, response, *, event_name, deadline=None, document=False, **_kwargs):
        calls.append((harness, dict(response), event_name, deadline, document))
        return {"stdout": printed, "exit_code": exit_code, "policy_action": "block"}

    monkeypatch.setattr(cli, "native_cli_hook_emit", rendered)
    stream = io.StringIO()
    deadline = time.monotonic() + 30.0
    code = cli.emit_hook_review(
        "cursor", {"policy_action": "block"}, event_name="PreToolUse", output_stream=stream, deadline=deadline
    )
    assert code == exit_code
    assert stream.getvalue() == printed + "\n"
    assert calls == [("cursor", {"policy_action": "block"}, "PreToolUse", deadline, True)]


@pytest.mark.parametrize(
    "answer",
    (
        None,
        # A resident that predates ``document`` names only the verdict.
        {"policy_action": "allow"},
        {},
        {"stdout": 1, "exit_code": 0},
        {"stdout": '{"policy_action":"allow"}', "exit_code": True},
        {"stdout": '{"policy_action":"allow"}'},
    ),
)
def test_other_harness_fails_closed_without_the_resident_document(monkeypatch: pytest.MonkeyPatch, answer) -> None:
    monkeypatch.setattr(cli, "native_cli_hook_emit", lambda *_args, **_kwargs: answer)
    stream = io.StringIO()
    code = cli.emit_hook_review("cursor", {"policy_action": "allow"}, event_name="PreToolUse", output_stream=stream)
    # Nothing reads the answer in Python: the allow is never printed.
    assert stream.getvalue() == _fail_closed_line("cursor", "PreToolUse")
    assert code == 2


@pytest.mark.parametrize("harness", ("cursor", "codex", "opencode"))
def test_an_unread_answer_to_an_event_that_cannot_pause_lets_the_turn_continue(
    monkeypatch: pytest.MonkeyPatch, harness: str
) -> None:
    # The fixed lifecycle envelope is printed when the resident is down; its
    # outage must not block.
    deadlines: list[float | None] = []

    def unavailable(*_args, deadline=None, **_kwargs):
        deadlines.append(deadline)

    monkeypatch.setattr(cli, "native_cli_hook_emit", unavailable)
    stream = io.StringIO()
    deadline = time.monotonic() + 30.0
    code = cli.emit_hook_review(
        harness, {"continue": True}, event_name="PostToolUse", output_stream=stream, deadline=deadline
    )
    assert stream.getvalue() == _fail_closed_line(harness, "PostToolUse")
    assert json.loads(stream.getvalue())["continue"] is True
    assert code == 0
    assert deadlines == [deadline]


def test_claude_code_prints_the_resident_document_with_its_status(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[bool] = []

    def rendered(*_args, document=False, **_kwargs):
        calls.append(document)
        return {"stdout": '{\n  "decision": "block"\n}', "exit_code": 0, "policy_action": "block"}

    monkeypatch.setattr(cli, "native_cli_hook_emit", rendered)
    stream = io.StringIO()
    assert cli.emit_hook_review("claude-code", {"decision": "block"}, event_name="Stop", output_stream=stream) == 0
    assert stream.getvalue() == '{\n  "decision": "block"\n}\n'
    assert calls == [True]


@pytest.mark.parametrize("event_name", ("PreToolUse", "Stop"))
def test_claude_code_exits_zero_when_the_resident_is_down(monkeypatch: pytest.MonkeyPatch, event_name: str) -> None:
    # Claude reads a hook's JSON only on exit 0, the fail-closed deny included.
    monkeypatch.setattr(cli, "native_cli_hook_emit", lambda *_args, **_kwargs: None)
    stream = io.StringIO()
    assert cli.emit_hook_review("claude-code", {"decision": "allow"}, event_name=event_name, output_stream=stream) == 0
    assert stream.getvalue() == _fail_closed_line("claude-code", event_name)


def test_the_document_request_names_this_home(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from codex_plugin_scanner.guard import native_hook_render as render
    from codex_plugin_scanner.guard.mdm import runtime_request

    sent: list[dict[str, object]] = []

    def native_render_cli(kind, harness, params, **_kwargs):
        sent.append({"kind": kind, "harness": harness, **params})
        return ("document", {"stdout": "{}", "exit_code": 0})

    monkeypatch.setattr(render, "native_render_cli", native_render_cli)
    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(render.Path, "home", classmethod(lambda _cls: Path("/Users/alice")))
    answer = {"policy_action": "allow"}
    assert render.native_cli_hook_emit(
        "codex", answer, event_name="Stop", guard_home=tmp_path, document=True, deliver_failure=True
    ) == {
        "stdout": "{}",
        "exit_code": 0,
    }
    render.native_cli_hook_emit("codex", answer, event_name="Stop", guard_home=tmp_path)

    def homeless(_cls):
        raise RuntimeError("Could not determine home directory")

    monkeypatch.setattr(render.Path, "home", classmethod(homeless))
    render.native_cli_hook_emit("codex", answer, event_name="Stop", document=True)
    assert sent[0]["kind"] == "cli_hook_emit"
    assert sent[0]["document"] is True
    assert sent[0]["deliver_failure"] is True
    assert sent[0]["home_dir"] == "/Users/alice"
    assert sent[0]["guard_home"] == str(tmp_path)
    assert "document" not in sent[1] and "home_dir" not in sent[1]
    assert sent[2]["document"] is True and "home_dir" not in sent[2]


@pytest.mark.parametrize("cause", ["cycle", "oversized", "escaped"])
def test_lost_answer_reaches_rust_without_the_payload(monkeypatch: pytest.MonkeyPatch, cause: str) -> None:
    from codex_plugin_scanner.guard import native_hook_render as render
    from codex_plugin_scanner.guard.mdm import runtime_request

    response: dict[str, object] = {"policy_action": "allow"}
    response["reason"] = response if cause == "cycle" else ("x" * 600 if cause == "oversized" else '"' * 150)
    monkeypatch.setattr(render, "_CLI_HOOK_EMIT_MAX_REQUEST_BYTES", 512)
    monkeypatch.setattr(render, "native_render_cli", lambda *_args, **_kwargs: None)
    denial = {"stdout": "denied", "stderr": "", "exit_code": 2}

    def answer(feature, command, request, **options):
        assert command == "hook-cli-emit"
        params = request["params"]
        assert params["delivery_failed"] and params["deliver_failure"] and params["document"]
        assert "response_json" not in params
        assert params["event_name"] == "PreToolUse"
        return denial

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    assert (
        render.native_cli_hook_emit("cursor", response, event_name="PreToolUse", document=True, deliver_failure=True)
        == denial
    )


def test_previous_resident_document_is_rendered_by_local_rust(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_hook_render as render
    from codex_plugin_scanner.guard.mdm import runtime_request

    monkeypatch.setattr(
        render, "native_render_cli", lambda *_args, **_kwargs: ("document", {"stdout": "{}", "exit_code": 0})
    )

    def answer(feature, command, request, **options):
        assert (feature, command) == ("native-hook-cli-emit-standalone-v1", "hook-cli-emit")
        assert request["harness"] == "codex"
        assert request["params"]["event_name"] == "Stop"
        assert request["params"]["response_json"] == "{}"
        assert options["bounded_input"] is True
        assert options["allow_bundled_helper"] is True
        return {"stdout": "", "stderr": "", "exit_code": 0}

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    assert render.native_cli_hook_emit("codex", {}, event_name="Stop", document=True, deliver_failure=True) == {
        "stdout": "",
        "stderr": "",
        "exit_code": 0,
    }


def test_the_emit_render_ships_a_large_answer_under_its_own_budget(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from codex_plugin_scanner.guard import native_hook_render as render

    budgets: dict[str, int] = {}
    timeouts: list[float] = []

    def resident(*, request, max_request_bytes, timeout_seconds, **_kwargs):
        budgets[str(request["kind"])] = max_request_bytes
        timeouts.append(timeout_seconds)

    monkeypatch.setattr(render, "_resolve_digest_home", lambda home: home)
    monkeypatch.setattr(render, "ensure_resident_prerequisite", lambda _home: True)
    monkeypatch.setattr(render, "_resident_request", resident)
    answer = {"policy_action": "block", "reason": '"x"' * (render._MAX_REQUEST_BYTES // 2)}
    assert render.native_cli_hook_emit("cursor", answer, event_name="PreToolUse", guard_home=tmp_path) is None
    assert render.native_render_cli("cli_document", "cursor", {}, guard_home=tmp_path) is None
    # The Cursor route sends the edge result the daemon already produced, which
    # the ordinary budget is too small to hold, so that kind asks for its own.
    assert render.native_render_cli("cursor_shell_route", "cursor", {}, guard_home=tmp_path) is None
    # The bridge kinds carry the whole daemon reply they render, which may be
    # as large as a native response; asking with the ordinary budget would
    # refuse a permitted call before anything read the allow in it.
    assert render.native_render_cli("hermes_bridge", "hermes", {}, guard_home=tmp_path) is None
    assert render.native_render_cli("muse_bridge", "muse", {}, guard_home=tmp_path) is None
    assert budgets == {
        "cli_hook_emit": render._CLI_HOOK_EMIT_MAX_REQUEST_BYTES,
        "cli_document": render._MAX_REQUEST_BYTES,
        "cursor_shell_route": render._CURSOR_ROUTE_MAX_REQUEST_BYTES,
        "hermes_bridge": render._DAEMON_REPLY_MAX_REQUEST_BYTES,
        "muse_bridge": render._DAEMON_REPLY_MAX_REQUEST_BYTES,
    }
    assert timeouts == [5.0] * 5
    for op in ("answer", "other"):
        params = {"op": op, "probe_budget_ms": 100}
        render.native_render_cli("cursor_shell_route", "cursor", params, guard_home=tmp_path)
    render.native_render_cli("fail_closed_review_verdict", "cursor", {}, guard_home=tmp_path)
    render.native_render_cli("exact_command_block", "cursor", {}, guard_home=tmp_path)
    assert timeouts[-4:] == [9.0, 5.0, 0.25, 5.0]
    assert budgets["exact_command_block"] == 6 * 1024 * 1024 - 64 * 1024
    monkeypatch.setitem(render._TRANSPORT["limits"], "exact_command_block", 7 * 1024 * 1024)
    assert render.native_render_cli("exact_command_block", "cursor", {}, guard_home=tmp_path) is None
    assert len(timeouts) == 9


def test_a_spent_review_budget_still_delivers_the_decided_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    """The review owns the hook's budget and may use all of it.

    Writing the answer the review decided gets a floor of its own, so a verdict
    Guard already reached - an allow as readily as a block - is not thrown away
    for a fail-closed document by a clock the review already ran out.
    """

    seen: list[float | None] = []
    printed = '{\n  "policy_action": "allow"\n}'

    def rendered(*_args, deadline=None, deliver_failure=False, **_kwargs):
        assert deliver_failure
        seen.append(deadline)
        return {"stdout": printed, "exit_code": 0, "policy_action": "allow"}

    monkeypatch.setattr(cli, "native_cli_hook_emit", rendered)
    stream = io.StringIO()
    before = time.monotonic()
    code = cli.emit_hook_review(
        "cursor",
        {"policy_action": "allow"},
        event_name="PreToolUse",
        output_stream=stream,
        deadline=time.monotonic() - 5.0,
    )
    assert code == 0
    assert stream.getvalue() == printed + "\n"
    assert len(seen) == 1
    delivery = seen[0]
    assert delivery is not None
    assert delivery >= before + cli._DELIVERY_BUDGET_SECONDS


def test_delivery_leaves_a_deadline_with_budget_left_alone() -> None:
    deadline = time.monotonic() + 30.0
    assert cli._delivery_deadline(deadline) == deadline
    assert cli._delivery_deadline(None) is None


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize(
    ("event", "expected_stderr", "expected_code"),
    [("PreToolUse", "HOL Guard blocked this action.\n", 2), ("Stop", "", 0)],
)
def test_native_delivery_refuses_an_unrenderable_reply_without_another_call(
    monkeypatch: pytest.MonkeyPatch,
    _native_context_home: Path,
    capsys: pytest.CaptureFixture[str],
    event: str,
    expected_stderr: str,
    expected_code: int,
) -> None:
    def unexpected_fallback(*_args, **_kwargs):
        pytest.fail("the resident already delivered the fail-closed answer")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_runner_authority.native_runner_authority", unexpected_fallback
    )
    stream = io.StringIO()
    # Muse's bridge cannot print a response with a lone surrogate.
    code = cli.emit_hook_review(
        "muse",
        {"policy_action": "allow", "reason": "\ud800"},
        event_name=event,
        guard_home=_native_context_home,
        output_stream=stream,
        deadline=time.monotonic() + 10,
    )
    assert code == expected_code
    assert stream.getvalue() == ""
    assert capsys.readouterr().err == expected_stderr


@pytest.mark.parametrize("mode", ["ordinary", "cycle", "oversize", "missing", "expired"])
def test_cli_delivery_selects_a_capable_verified_standalone_helper(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str
) -> None:
    from codex_plugin_scanner.guard import native_hook_render as render
    from codex_plugin_scanner.guard import native_runtime

    v1 = "native-hook-cli-emit-standalone-v1"
    marker_feature = "native-hook-cli-emit-delivery-failed-v1"
    previous, bundled = tmp_path / "previous", tmp_path / "bundled"
    selected: list[str] = []
    calls: list[tuple[Path, dict[str, object]]] = []

    def status(path, features, available=True):
        return SimpleNamespace(
            available=available,
            compatible=available,
            identity=SimpleNamespace(path=path) if available else None,
            capabilities=SimpleNamespace(features=features) if available else None,
        )

    def previous_status(**_kwargs):
        selected.append("previous")
        return status(previous, (v1,))

    def bundled_status(**_kwargs):
        selected.append("bundled")
        return status(bundled, (v1, marker_feature), available=mode != "missing")

    def run(path, args, *, input_text, timeout_seconds, **_kwargs):
        assert args == ("hook-cli-emit", "--stdin")
        assert 0 < timeout_seconds <= 0.25
        params = json.loads(input_text)["params"]
        calls.append((path, params))
        failed = params.get("delivery_failed") is True
        if failed:
            assert path == bundled
        return json.dumps({"stdout": "", "stderr": "fixed denial" if failed else "", "exit_code": 2 if failed else 0})

    monkeypatch.setattr(render, "native_render_cli", lambda *_a, **_kw: None)
    monkeypatch.setattr(render, "_CLI_HOOK_EMIT_MAX_REQUEST_BYTES", 512)
    monkeypatch.setattr(native_runtime, "native_runtime_status", previous_status)
    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", bundled_status)
    monkeypatch.setattr(native_runtime, "_run_native_process", run)
    response: dict[str, object] = {"policy_action": "allow"}
    if mode in {"cycle", "missing", "expired"}:
        response["cycle"] = response
    elif mode == "oversize":
        response["text"] = "x" * 1024
    deadline = time.monotonic() - 1 if mode == "expired" else time.monotonic() + 1
    result = render.native_cli_hook_emit(
        "cursor", response, event_name="PreToolUse", deadline=deadline, document=True, deliver_failure=True
    )
    if mode in {"missing", "expired"}:
        assert result is None and not calls
    elif mode == "ordinary":
        assert selected == ["previous"]
        assert calls[0][0] == previous
        assert "response_json" in calls[0][1] and "delivery_failed" not in calls[0][1]
        assert result is not None and result["exit_code"] == 0
    else:
        assert selected == ["previous", "bundled"]
        assert calls[0][0] == bundled and len(calls) == 1
        assert calls[0][1]["delivery_failed"] is True and "response_json" not in calls[0][1]
        assert result is not None and result["exit_code"] == 2

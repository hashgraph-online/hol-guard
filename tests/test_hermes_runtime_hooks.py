"""Hermes local runtime hook registration and native response tests."""

from __future__ import annotations

import io
import json
import sys
import time
from pathlib import Path

import pytest
import yaml as pyyaml

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import native_harness_ops as harness_ops
from codex_plugin_scanner.guard.cli import commands_hook_native_authority
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.runtime.actions import normalize_harness_payload
from tests import harness_ops_support as harness_support
from tests.bounded_cli_hook_test_support import RUNTIME_MISSING
from tests.native_command_test_support import inspect_command_native_test as inspect_command
from tests.native_receipt_support import native_receipts


def _ctx(tmp_path: Path) -> HarnessContext:
    return HarnessContext(
        home_dir=tmp_path,
        workspace_dir=tmp_path / "workspace",
        guard_home=tmp_path / "guard-home",
    )


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _config(tmp_path: Path) -> dict[str, object]:
    _write(
        tmp_path / ".hermes" / "config.yaml",
        (
            "mcp_servers:\n"
            "  github:\n"
            "    command: npx\n"
            "hooks:\n"
            "  pre_tool_call:\n"
            "    - matcher: write_file\n"
            "      command: /usr/bin/true\n"
            "      fail_closed: false\n"
            "  outbound:\n"
            "    - name: ci\n"
            "      url: https://example.invalid/hooks\n"
        ),
    )
    (tmp_path / "workspace").mkdir(exist_ok=True)
    return pyyaml.safe_load((tmp_path / ".hermes" / "config.yaml").read_text(encoding="utf-8"))


def test_install_writes_fail_closed_pretool_hook(tmp_path: Path) -> None:
    _config(tmp_path)
    harness_support.install("hermes", _ctx(tmp_path))

    config = pyyaml.safe_load((tmp_path / ".hermes" / "config.yaml").read_text(encoding="utf-8"))
    entries = config["hooks"]["pre_tool_call"]
    guard_entries = [entry for entry in entries if entry.get("id") == "hol-guard-pretool"]
    assert len(guard_entries) == 1
    assert guard_entries[0]["fail_closed"] is True
    assert guard_entries[0]["timeout"] == 5
    assert guard_entries[0]["matcher"] == ".*"
    assert "--workspace" not in str(guard_entries[0]["command"])
    assert any(entry.get("command") == "/usr/bin/true" for entry in entries)
    assert config["hooks"]["outbound"][0]["name"] == "ci"
    allowlist = json.loads((tmp_path / ".hermes" / "shell-hooks-allowlist.json").read_text(encoding="utf-8"))
    assert allowlist["approvals"][0]["event"] == "pre_tool_call"
    assert allowlist["approvals"][0]["command"] == guard_entries[0]["command"]
    probe = harness_ops.runtime_probe("hermes", _ctx(tmp_path))
    assert probe is not None
    assert probe["runtime_hook_registered"] is True
    assert probe["managed_install_ready"] is True


def test_install_is_idempotent_for_runtime_hooks(tmp_path: Path) -> None:
    _config(tmp_path)
    context = _ctx(tmp_path)
    harness_support.install("hermes", context)
    harness_support.install("hermes", context)
    config = pyyaml.safe_load((tmp_path / ".hermes" / "config.yaml").read_text(encoding="utf-8"))
    guard_entries = [entry for entry in config["hooks"]["pre_tool_call"] if entry.get("id") == "hol-guard-pretool"]
    assert len(guard_entries) == 1


def test_uninstall_removes_guard_hook_and_keeps_user_hooks(tmp_path: Path) -> None:
    _config(tmp_path)
    context = _ctx(tmp_path)
    harness_support.install("hermes", context)
    harness_support.uninstall("hermes", context)
    config = pyyaml.safe_load((tmp_path / ".hermes" / "config.yaml").read_text(encoding="utf-8"))
    entries = config["hooks"]["pre_tool_call"]
    assert entries == [
        {"matcher": "write_file", "command": "/usr/bin/true", "fail_closed": False},
    ]
    assert config["hooks"]["outbound"][0]["name"] == "ci"
    allowlist = json.loads((tmp_path / ".hermes" / "shell-hooks-allowlist.json").read_text(encoding="utf-8"))
    assert allowlist["approvals"] == []


def test_runtime_probe_is_not_ready_without_registered_hook(tmp_path: Path) -> None:
    _config(tmp_path)
    context = _ctx(tmp_path)
    harness_support.install("hermes", context)
    config_path = tmp_path / ".hermes" / "config.yaml"
    payload = pyyaml.safe_load(config_path.read_text(encoding="utf-8"))
    payload["hooks"]["pre_tool_call"] = [
        {"matcher": "write_file", "command": "/usr/bin/true", "fail_closed": False},
    ]
    config_path.write_text(pyyaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    probe = harness_ops.runtime_probe("hermes", context)
    assert probe is not None
    assert probe["runtime_hook_registered"] is False
    assert probe["managed_install_ready"] is False
    warnings = harness_ops.diagnostic_warnings("hermes", harness_ops.detect("hermes", context), probe)
    assert any("launch-review only" in warning for warning in warnings)


def test_doctor_protection_label_is_launch_review_only_without_hook(tmp_path: Path) -> None:
    _config(tmp_path)
    context = _ctx(tmp_path)
    harness_support.install("hermes", context)
    config_path = tmp_path / ".hermes" / "config.yaml"
    payload = pyyaml.safe_load(config_path.read_text(encoding="utf-8"))
    payload["hooks"]["pre_tool_call"] = []
    config_path.write_text(pyyaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    assert harness_ops.diagnostics("hermes", context)["runtime_protection_label"] == "launch-review only"


def test_pretool_call_payload_classifies_recursive_delete(tmp_path: Path) -> None:
    envelope = normalize_harness_payload(
        "hermes",
        "",
        {
            "hook_event_name": "pre_tool_call",
            "tool_name": "terminal",
            "tool_input": {"command": "rm -rf ./build"},
        },
        workspace=tmp_path,
        home_dir=tmp_path,
    )
    assert envelope.event_name == "PreToolUse"
    assert envelope.tool_name == "terminal"
    assert envelope.action_type == "shell_command"
    assert envelope.command is not None
    inspection = inspect_command(envelope.command, home_dir=tmp_path)
    assert inspection["controlling_rule_id"] == "command.filesystem.recursive-delete"


def test_pretool_call_args_payload_is_normalized(tmp_path: Path) -> None:
    envelope = normalize_harness_payload(
        "hermes",
        "",
        {
            "hook_event_name": "pre_tool_call",
            "tool_name": "terminal",
            "args": {"command": "rm -rf ./build"},
        },
        workspace=tmp_path,
        home_dir=tmp_path,
    )
    assert envelope.command is not None
    assert "rm -rf" in envelope.command


def test_hermes_bridge_fails_closed_without_resident(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(commands_hook_native_authority, "native_cli_hook_emit", lambda *_args, **_kwargs: None)
    stdout, stderr, code = commands_hook_native_authority._bridge_hook_output(
        "hermes",
        {"policy_action": "allow", "reason": "ok"},
        event_name="PreToolUse",
        guard_home=tmp_path / "guard-home",
        deadline=None,
    )
    assert json.loads(stdout) == {
        "decision": "block",
        "reason": "HOL Guard blocked this action.",
        "policy_action": "block",
        "reason_code": "native_hook_render_unavailable",
    }
    assert stderr == ""
    assert code == 2


def test_hermes_bridge_render_stops_at_the_hook_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_hook_render

    def forbidden(**_kwargs: object) -> None:
        raise AssertionError("an expired hook budget must not reach the resident")

    monkeypatch.setattr(native_hook_render, "_resident_request", forbidden)
    # ``emit_hook_review`` floors the deadline before this runs; a deadline that
    # is already spent here leaves no budget for the runtime's fail-closed
    # document either, so the deciding event is refused on stderr instead.
    stdout, stderr, code = commands_hook_native_authority._bridge_hook_output(
        "hermes",
        {"policy_action": "allow", "reason": "ok"},
        event_name="PreToolUse",
        guard_home=tmp_path / "guard-home",
        deadline=time.monotonic() - 0.01,
    )
    assert (stdout, stderr, code) == ("", RUNTIME_MISSING, 2)


def test_bridge_failure_for_an_observing_event_stays_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(commands_hook_native_authority, "native_cli_hook_emit", lambda *a, **kw: None)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_runner_authority.native_runner_authority", lambda *a, **kw: {}
    )
    assert commands_hook_native_authority._bridge_hook_output(
        "hermes", {}, event_name="Stop", guard_home=None, deadline=None
    ) == ("", "", 0)


@pytest.mark.usefixtures("native_hook_force")
def test_pretool_call_records_runtime_receipt(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home_dir = tmp_path / "home"
    workspace_dir = tmp_path / "workspace"
    home_dir.mkdir()
    workspace_dir.mkdir()
    _write(home_dir / "config.toml", "approval_wait_timeout_seconds = 0\n")
    _write(home_dir / ".hermes" / "config.yaml", "mcp_servers: {}\n")
    context = HarnessContext(home_dir=home_dir, workspace_dir=workspace_dir, guard_home=home_dir)
    harness_support.install("hermes", context)
    capsys.readouterr()
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(
            json.dumps(
                {
                    "hook_event_name": "pre_tool_call",
                    "tool_name": "terminal",
                    "tool_input": {"command": "rm -rf ./build"},
                }
            )
        ),
    )
    returncode = main(
        [
            "guard",
            "hook",
            "--home",
            str(home_dir),
            "--workspace",
            str(workspace_dir),
            "--harness",
            "hermes",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert returncode == 2, captured.out
    assert native_receipts(home_dir) == [("hermes", "deny")]
    native = json.loads(captured.out.strip().splitlines()[-1])
    assert native["decision"] == "block"
    assert "hookSpecificOutput" not in native


def test_reinstall_retires_stale_allowlist_commands(tmp_path: Path) -> None:
    _config(tmp_path)
    context = _ctx(tmp_path)
    harness_support.install("hermes", context)
    allowlist_path = tmp_path / ".hermes" / "shell-hooks-allowlist.json"
    stale = "python stale-guard-hook"
    payload = json.loads(allowlist_path.read_text(encoding="utf-8"))
    payload["approvals"].insert(0, {"event": "pre_tool_call", "command": stale})
    allowlist_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    config_path = tmp_path / ".hermes" / "config.yaml"
    config = pyyaml.safe_load(config_path.read_text(encoding="utf-8"))
    for entry in config["hooks"]["pre_tool_call"]:
        if entry.get("id") == "hol-guard-pretool":
            entry["command"] = stale
    config_path.write_text(pyyaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    harness_support.install("hermes", context)
    allowlist = json.loads(allowlist_path.read_text(encoding="utf-8"))
    commands = [item["command"] for item in allowlist["approvals"]]
    assert stale not in commands
    assert len(commands) == 1


def test_malformed_allowlist_refuses_install(tmp_path: Path) -> None:
    _config(tmp_path)
    allowlist_path = tmp_path / ".hermes" / "shell-hooks-allowlist.json"
    allowlist_path.write_text('{"approvals": {}}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        harness_support.install("hermes", _ctx(tmp_path))


def test_install_accepts_symlinked_custom_hermes_home_authority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_home = tmp_path / "real" / "hermes"
    _write(real_home / "config.yaml", "mcp_servers: {}\n")
    linked_parent = tmp_path / "linked-parent"
    try:
        linked_parent.symlink_to(real_home.parent, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks are unavailable")
    selected_home = linked_parent / real_home.name
    monkeypatch.setenv("HERMES_HOME", str(selected_home))
    (tmp_path / "workspace").mkdir()

    harness_support.install("hermes", _ctx(tmp_path))

    allowlist_path = real_home / "shell-hooks-allowlist.json"
    assert allowlist_path.is_file()
    assert json.loads(allowlist_path.read_text(encoding="utf-8"))["approvals"]
    probe = harness_ops.runtime_probe("hermes", _ctx(tmp_path))
    assert probe is not None
    assert probe["runtime_hook_registered"] is True


def test_install_rejects_symlinked_allowlist_without_touching_target(tmp_path: Path) -> None:
    _config(tmp_path)
    outside = tmp_path / "outside-allowlist.json"
    original = '{"approvals": [{"event": "pre_tool_call", "command": "keep"}]}\n'
    outside.write_text(original, encoding="utf-8")
    allowlist_path = tmp_path / ".hermes" / "shell-hooks-allowlist.json"
    try:
        allowlist_path.symlink_to(outside)
    except OSError:
        pytest.skip("file symlinks are unavailable")

    with pytest.raises(ValueError, match="regular file directly under"):
        harness_support.install("hermes", _ctx(tmp_path))

    assert allowlist_path.is_symlink()
    assert outside.read_text(encoding="utf-8") == original


def test_user_hook_with_marker_substring_is_preserved(tmp_path: Path) -> None:
    _write(
        tmp_path / ".hermes" / "config.yaml",
        (
            "mcp_servers: {}\n"
            "hooks:\n"
            "  pre_tool_call:\n"
            "    - matcher: write_file\n"
            "      command: echo bounded_cli_hook_bridge\n"
            "      fail_closed: false\n"
        ),
    )
    (tmp_path / "workspace").mkdir(exist_ok=True)
    harness_support.install("hermes", _ctx(tmp_path))
    harness_support.uninstall("hermes", _ctx(tmp_path))
    config = pyyaml.safe_load((tmp_path / ".hermes" / "config.yaml").read_text(encoding="utf-8"))
    assert config["hooks"]["pre_tool_call"] == [
        {"matcher": "write_file", "command": "echo bounded_cli_hook_bridge", "fail_closed": False},
    ]


def test_protection_display_name_skips_blank_runtime_label() -> None:
    from codex_plugin_scanner.guard.cli.render import _protection_display_name

    assert (
        _protection_display_name(
            {"runtime_protection_label": "   ", "protection_label": "Protected"},
            "watch",
        )
        == "Protected"
    )


def test_the_fail_closed_render_gets_one_delivery_floor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A spent hook budget buys the refusal one delivery floor, not two.

    ``emit_hook_review`` floors the deadline on the way in. Flooring it again
    for the fail-closed render would give that render a second full budget and
    let the document land past the hook's own deadline.
    """

    recorded: list[float | None] = []

    def record(*_args: object, **kwargs: object) -> dict[str, object]:
        deadline = kwargs.get("deadline_monotonic")
        assert deadline is None or isinstance(deadline, float)
        recorded.append(deadline)
        return {"document": "{}", "exit_code": 2}

    monkeypatch.setattr(commands_hook_native_authority, "native_cli_hook_emit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("codex_plugin_scanner.guard.native_runner_authority.native_runner_authority", record)
    started = time.monotonic()
    code = commands_hook_native_authority.emit_hook_review(
        "hermes",
        {"policy_action": "allow", "reason": "ok"},
        event_name="PreToolUse",
        guard_home=tmp_path / "guard-home",
        output_stream=io.StringIO(),
        deadline=started - 5.0,
    )
    assert code == 2
    assert len(recorded) == 1
    floored = recorded[0]
    assert floored is not None
    assert floored <= started + commands_hook_native_authority._DELIVERY_BUDGET_SECONDS + 0.5

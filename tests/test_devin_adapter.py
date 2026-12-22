"""Tests for the Devin harness adapter."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_harness_ops as harness_ops
from codex_plugin_scanner.guard.diagnostics_bridge import shell_command as _shell_command
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.inventory_contract import _agent_type
from codex_plugin_scanner.guard.native_runner_authority import native_runner_authority
from tests import harness_ops_support as harness_support

FIXTURES = Path(__file__).parent / "fixtures" / "devin"
GUARD_MANAGED_MARKER = "HOL_GUARD_MANAGED_DEVIN"
DEVIN_GUARD_TOOL_MATCHER = (
    "^(exec|read|write|edit|apply_patch|notebook_read|notebook_edit|grep|glob|webfetch|mcp_call_tool|mcp__.*)$"
)


def is_guard_managed_hook_command(command: object) -> bool:
    request = {"op": "managed", "harness": "devin", "commands": [command]}
    return native_runner_authority("harness_hook_settings", request) == {"managed": [True]}


def _ctx(tmp_path: Path, *, workspace: bool = False) -> HarnessContext:
    workspace_dir = tmp_path / "workspace" if workspace else None
    if workspace_dir is not None:
        workspace_dir.mkdir(parents=True, exist_ok=True)
    return HarnessContext(
        home_dir=tmp_path / "home",
        workspace_dir=workspace_dir,
        guard_home=tmp_path / "guard-home",
    )


def _write(path: Path, payload: dict[str, object]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _user_config_path(ctx: HarnessContext) -> Path:
    return ctx.home_dir / ".config" / "devin" / "config.json"


def _fixture_payload(name: str) -> dict[str, object]:
    payload = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return payload if isinstance(payload, dict) else {}


def _managed_commands(payload: dict[str, object]) -> list[str]:
    commands: list[str] = []
    hooks = payload.get("hooks")
    if isinstance(hooks, dict):
        for groups in hooks.values():
            if not isinstance(groups, list):
                continue
            for group in groups:
                if not isinstance(group, dict):
                    continue
                for handler in group.get("hooks") or []:
                    if isinstance(handler, dict) and is_guard_managed_hook_command(handler.get("command")):
                        commands.append(str(handler["command"]))
    return commands


class TestDevinAdapterIdentity:
    def test_harness_identifier_is_devin(self) -> None:
        assert harness_ops.canonical_harness("devin") == "devin"

    def test_aliases_resolve(self) -> None:
        for alias in ("devin", "devin-cli", "cognition-devin"):
            assert harness_ops.canonical_harness(alias) == "devin"

    def test_get_adapter_returns_devin_instance(self) -> None:
        assert harness_ops.canonical_harness("devin") == "devin"

    def test_devin_is_registered_in_adapter_list(self) -> None:
        assert "devin" in set(harness_ops.list_harnesses())

    def test_contract_resolve(self) -> None:
        from codex_plugin_scanner.guard.setup_contracts import contract_for, setup_contract_for

        contract = contract_for("devin")
        assert contract is not None
        assert contract.harness == "devin"
        assert contract.smoke_command == "hol-guard install devin --dry-run"
        setup = setup_contract_for("devin-cli")
        assert setup is not None

    def test_agent_type_attributes_devin(self) -> None:
        assert _agent_type("devin") == "devin"


class TestDevinDetect:
    def test_detects_user_config_hooks_and_legacy_mcp(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write(_user_config_path(ctx), _fixture_payload("user_config.json"))
        result = harness_ops.detect("devin", ctx)
        assert result.installed is True
        assert any(".config/devin/config.json" in path for path in result.config_paths)
        hooks = [a for a in result.artifacts if a.artifact_type == "hook"]
        assert any(a.command == "echo user-pretool" and a.metadata.get("event") == "PreToolUse" for a in hooks)
        assert any(a.command == "echo session-start" and a.metadata.get("event") == "SessionStart" for a in hooks)
        mcp = [a for a in result.artifacts if a.artifact_type == "mcp_server"]
        assert any(a.name == "legacy-inline" and a.command == "node" for a in mcp)

    def test_detects_user_mcp_config_stdio_and_http(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write(ctx.home_dir / ".config" / "devin" / "mcp_config.json", _fixture_payload("mcp_config.json"))
        result = harness_ops.detect("devin", ctx)
        mcp = {a.name: a for a in result.artifacts if a.artifact_type == "mcp_server"}
        assert mcp["local-stdio"].command == "uvx"
        assert mcp["local-stdio"].transport == "stdio"
        assert mcp["remote-http"].url == "https://mcp.example.com/sse"
        assert mcp["remote-http"].transport == "http"

    def test_detects_project_hooks_v1_file(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        assert ctx.workspace_dir is not None
        _write(ctx.workspace_dir / ".devin" / "hooks.v1.json", _fixture_payload("hooks_v1.json"))
        result = harness_ops.detect("devin", ctx)
        hooks = [a for a in result.artifacts if a.artifact_type == "hook" and a.source_scope == "project"]
        assert any(a.command == "echo post-edit" and a.metadata.get("event") == "PostToolUse" for a in hooks)
        assert any(a.command == "echo stop" and a.metadata.get("event") == "Stop" for a in hooks)

    def test_detects_project_mcp_config_local(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        assert ctx.workspace_dir is not None
        _write(
            ctx.workspace_dir / ".devin" / "mcp_config.local.json",
            _fixture_payload("mcp_config.local.json"),
        )
        result = harness_ops.detect("devin", ctx)
        mcp = [a for a in result.artifacts if a.artifact_type == "mcp_server" and a.source_scope == "project"]
        assert any(a.name == "project-local" for a in mcp)

    def test_detects_project_config_files(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        assert ctx.workspace_dir is not None
        _write(
            ctx.workspace_dir / ".devin" / "config.json",
            {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "echo project-config"}]}]}},
        )
        _write(
            ctx.workspace_dir / ".devin" / "config.local.json",
            {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo project-local"}]}]}},
        )
        result = harness_ops.detect("devin", ctx)
        hooks = [a for a in result.artifacts if a.artifact_type == "hook" and a.source_scope == "project"]
        assert any(a.command == "echo project-config" for a in hooks)
        assert any(a.command == "echo project-local" for a in hooks)

    def test_detects_skills_in_all_four_roots(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        assert ctx.workspace_dir is not None
        workspace_dir = ctx.workspace_dir
        roots = {
            ctx.home_dir / ".config" / "devin" / "skills" / "global-devin": "global",
            ctx.home_dir / ".agents" / "skills" / "global-agents": "global",
            workspace_dir / ".devin" / "skills" / "project-devin": "project",
            workspace_dir / ".agents" / "skills" / "project-agents": "project",
        }
        for root in roots:
            (root).mkdir(parents=True, exist_ok=True)
            (root / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
        result = harness_ops.detect("devin", ctx)
        skills = {(a.name, a.source_scope) for a in result.artifacts if a.artifact_type == "skill"}
        assert ("global-devin", "global") in skills
        assert ("global-agents", "global") in skills
        assert ("project-devin", "project") in skills
        assert ("project-agents", "project") in skills

    def test_guard_managed_hooks_excluded_from_artifacts(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write(
            _user_config_path(ctx),
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "exec",
                            "hooks": [
                                {"type": "command", "command": "echo user-hook"},
                                {
                                    "type": "command",
                                    "command": (
                                        f"python -m codex_plugin_scanner.cli guard hook # {GUARD_MANAGED_MARKER}"
                                    ),
                                },
                            ],
                        }
                    ]
                }
            },
        )
        result = harness_ops.detect("devin", ctx)
        commands = [a.command for a in result.artifacts if a.artifact_type == "hook"]
        assert commands == ["echo user-hook"]

    def test_jsonc_config_is_read_tolerantly(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text((FIXTURES / "config_with_comments.jsonc").read_text(encoding="utf-8"), encoding="utf-8")
        result = harness_ops.detect("devin", ctx)
        hooks = [a for a in result.artifacts if a.artifact_type == "hook"]
        assert any(a.command == "echo jsonc-hook" for a in hooks)

    def test_unparseable_config_warns_and_is_still_found(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text('{"permissions": ', encoding="utf-8")
        result = harness_ops.detect("devin", ctx)
        assert str(config_path) in result.config_paths
        assert any("could not be parsed" in warning for warning in result.warnings)

    def test_claude_hooks_overlap_warns(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        _write(_user_config_path(ctx), {})
        assert ctx.workspace_dir is not None
        _write(
            ctx.workspace_dir / ".claude" / "settings.json",
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": (
                                        "python -m codex_plugin_scanner.cli 'guard', 'hook' '--harness claude-code'"
                                    ),
                                }
                            ],
                        }
                    ]
                }
            },
        )
        result = harness_ops.detect("devin", ctx)
        assert any("Claude Code hooks" in warning for warning in result.warnings)

    def _ctx_with_managed_claude_hook(self, tmp_path: Path) -> HarnessContext:
        ctx = _ctx(tmp_path, workspace=True)
        assert ctx.workspace_dir is not None
        _write(
            ctx.workspace_dir / ".claude" / "settings.json",
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": (
                                        "python -m codex_plugin_scanner.cli 'guard', 'hook' '--harness claude-code'"
                                    ),
                                }
                            ],
                        }
                    ]
                }
            },
        )
        return ctx

    def test_read_config_from_claude_false_suppresses_overlap_warning(self, tmp_path: Path) -> None:
        ctx = self._ctx_with_managed_claude_hook(tmp_path)
        _write(_user_config_path(ctx), {"read_config_from": {"claude": False}})
        result = harness_ops.detect("devin", ctx)
        assert not any("Claude Code hooks" in warning for warning in result.warnings)

    def test_read_config_from_claude_true_keeps_overlap_warning(self, tmp_path: Path) -> None:
        ctx = self._ctx_with_managed_claude_hook(tmp_path)
        _write(_user_config_path(ctx), {"read_config_from": {"claude": True}})
        result = harness_ops.detect("devin", ctx)
        assert any("Claude Code hooks" in warning for warning in result.warnings)

    def test_no_overlap_no_warning(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write(_user_config_path(ctx), {})
        result = harness_ops.detect("devin", ctx)
        assert not any("Claude Code hooks" in warning for warning in result.warnings)


class TestDevinWindowsPaths:
    def test_unix_config_dir_ignores_appdata(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        with monkeypatch.context() as platform_patch:
            platform_patch.setattr(os, "name", "posix")
            platform_patch.setenv("APPDATA", str(tmp_path / "unused"))
            actual = harness_ops.policy_path("devin", ctx)
        assert actual == ctx.home_dir / ".config" / "devin" / "config.json"

    def test_utf16_config_warns_and_install_refuses(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_bytes('{"permissions": {}}'.encode("utf-16"))
        result = harness_ops.detect("devin", ctx)
        assert str(config_path) in result.config_paths
        assert any("could not be parsed" in warning for warning in result.warnings)
        self._shim_safe(monkeypatch, ctx)
        with pytest.raises(ValueError, match="could not be parsed"):
            harness_support.install("devin", ctx)

    def _shim_safe(self, monkeypatch, ctx: HarnessContext) -> None:
        monkeypatch.setattr(
            "codex_plugin_scanner.guard.shims.remove_guard_shim",
            lambda *args, **kwargs: {"shim_path": str(ctx.guard_home / "bin" / "guard-devin"), "notes": []},
        )

    def test_unparseable_mcp_config_warns(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        assert ctx.workspace_dir is not None
        mcp_path = ctx.workspace_dir / ".devin" / "mcp_config.json"
        mcp_path.parent.mkdir(parents=True, exist_ok=True)
        mcp_path.write_text("{not json", encoding="utf-8")
        result = harness_ops.detect("devin", ctx)
        assert str(mcp_path) in result.config_paths
        assert any("could not be parsed" in warning for warning in result.warnings)

    def test_artifact_ids_include_config_file_name(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write(_user_config_path(ctx), _fixture_payload("user_config.json"))
        result = harness_ops.detect("devin", ctx)
        assert result.artifacts
        for artifact in result.artifacts:
            assert "config.json" in artifact.artifact_id, artifact.artifact_id

    def test_claude_daemon_hook_marker_triggers_overlap_warning(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        _write(_user_config_path(ctx), {})
        assert ctx.workspace_dir is not None
        _write(
            ctx.workspace_dir / ".claude" / "settings.json",
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "run-hook # HOL_GUARD_CLAUDE_DAEMON_HOOK",
                                }
                            ],
                        }
                    ]
                }
            },
        )
        result = harness_ops.detect("devin", ctx)
        assert any("Claude Code hooks" in warning for warning in result.warnings)

    def test_frozen_and_script_forms_detected_as_managed(self) -> None:
        frozen = '/bin/python __guard-bounded-hook {"harness":"devin","timeout_seconds":25}'
        assert is_guard_managed_hook_command(frozen)
        script = "/opt/guard/managed/bounded-hooks/devin.py"
        assert is_guard_managed_hook_command(f"/opt/python -I {script}")
        windows_script = "C:\\guard\\managed\\bounded-hooks\\devin.py"
        assert is_guard_managed_hook_command(f"C:\\Python\\python.exe -I {windows_script}")

    def test_unreadable_existing_config_fails_closed(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text("{}", encoding="utf-8")
        # The resident reads the file, so it must be unreadable on disk.
        config_path.chmod(0)
        try:
            if os.access(config_path, os.R_OK):
                pytest.skip("file permissions are not enforced for this user")
            result = harness_ops.detect("devin", ctx)
            with pytest.raises(ValueError, match="could not be parsed"):
                harness_support.install("devin", ctx)
        finally:
            config_path.chmod(0o600)
        assert config_path.read_text(encoding="utf-8") == "{}"
        assert str(config_path) in result.config_paths
        assert any("could not be parsed" in warning for warning in result.warnings)

    def test_missing_config_still_counts_as_absent(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        missing = _user_config_path(ctx)
        assert not missing.exists()
        harness_support.install("devin", ctx)
        assert json.loads(missing.read_text(encoding="utf-8"))["hooks"]

    def test_install_writes_config_atomically_without_leftover_temps(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        harness_support.install("devin", ctx)
        config_path = _user_config_path(ctx)
        assert json.loads(config_path.read_text(encoding="utf-8"))["hooks"]
        assert not list(config_path.parent.glob("*.tmp"))
        assert not list(config_path.parent.glob("*.guard-tmp"))
        assert not list(config_path.parent.glob(".*.tmp"))


class TestDevinInstallUninstall:
    def _patch_shims(self, monkeypatch, ctx: HarnessContext) -> None:
        monkeypatch.setattr(
            "codex_plugin_scanner.guard.shims.remove_guard_shim",
            lambda *args, **kwargs: {"shim_path": str(ctx.guard_home / "bin" / "guard-devin"), "notes": []},
        )

    def test_install_writes_managed_event_groups(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        self._patch_shims(monkeypatch, ctx)
        manifest = harness_support.install("devin", ctx)
        assert manifest["active"] is True
        config_path = _user_config_path(ctx)
        payload = json.loads(config_path.read_text(encoding="utf-8"))
        hooks = payload["hooks"]
        assert set(hooks.keys()) == {
            "PreToolUse",
            "PermissionRequest",
            "UserPromptSubmit",
            "PostToolUse",
            "SessionStart",
            "Stop",
            "PostCompaction",
        }
        for event in ("PreToolUse", "PermissionRequest", "PostToolUse"):
            matchers = {entry.get("matcher") for entry in hooks[event] if isinstance(entry, dict)}
            assert DEVIN_GUARD_TOOL_MATCHER in matchers
        for event in ("UserPromptSubmit", "SessionStart", "Stop", "PostCompaction"):
            entries = [entry for entry in hooks[event] if isinstance(entry, dict)]
            assert entries and all("matcher" not in entry for entry in entries)
            assert entries[0]["hooks"][0]["timeout"] == 30
        for groups in hooks.values():
            for group in groups:
                for handler in group.get("hooks", []):
                    if is_guard_managed_hook_command(handler.get("command")):
                        assert handler["type"] == "command"
                        assert isinstance(handler["timeout"], int)

        def _managed_timeout(event: str) -> int:
            group = next(e for e in hooks[event] if e.get("matcher") == DEVIN_GUARD_TOOL_MATCHER)
            return group["hooks"][0]["timeout"]

        assert _managed_timeout("PreToolUse") == _managed_timeout("PostToolUse")
        assert _managed_timeout("PermissionRequest") == 30

    def test_install_preserves_user_config_keys_and_hooks(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        _write(_user_config_path(ctx), _fixture_payload("user_config.json"))
        self._patch_shims(monkeypatch, ctx)
        harness_support.install("devin", ctx)
        payload = json.loads(_user_config_path(ctx).read_text(encoding="utf-8"))
        assert payload["permissions"]["allow"] == ["exec(ls*)"]
        assert payload["read_config_from"]["claude"] is True
        assert payload["mcpServers"]["legacy-inline"]["command"] == "node"
        pretool_commands = [
            handler["command"]
            for group in payload["hooks"]["PreToolUse"]
            for handler in group.get("hooks", [])
            if isinstance(handler, dict)
        ]
        assert "echo user-pretool" in pretool_commands
        session_start = payload["hooks"]["SessionStart"]
        assert any(
            handler.get("command") == "echo session-start"
            for group in session_start
            for handler in group.get("hooks", [])
        )

    def test_install_is_idempotent(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        _write(_user_config_path(ctx), _fixture_payload("user_config.json"))
        self._patch_shims(monkeypatch, ctx)
        harness_support.install("devin", ctx)
        harness_support.install("devin", ctx)
        payload = json.loads(_user_config_path(ctx).read_text(encoding="utf-8"))
        managed = _managed_commands(payload)
        assert len(managed) == 7, f"expected one managed handler per event, got {managed}"

    def test_install_creates_backup_and_state_once(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _write(_user_config_path(ctx), _fixture_payload("user_config.json"))
        original = config_path.read_text(encoding="utf-8")
        self._patch_shims(monkeypatch, ctx)
        harness_support.install("devin", ctx)
        backup = ctx.guard_home / "managed" / "devin" / "config.json.backup"
        state = ctx.guard_home / "managed" / "devin" / "install.state.json"
        assert backup.read_text(encoding="utf-8") == original
        assert json.loads(state.read_text(encoding="utf-8"))["managed_config_path"] == str(config_path)
        # Second install must not overwrite the pristine backup.
        harness_support.install("devin", ctx)
        assert backup.read_text(encoding="utf-8") == original

    def test_install_refuses_jsonc_config(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        original = (FIXTURES / "config_with_comments.jsonc").read_text(encoding="utf-8")
        config_path.write_text(original, encoding="utf-8")
        self._patch_shims(monkeypatch, ctx)
        with pytest.raises(ValueError, match="comments or trailing commas"):
            harness_support.install("devin", ctx)
        assert config_path.read_text(encoding="utf-8") == original

    def test_install_refuses_unparseable_config(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        original = '{"permissions": '
        config_path.write_text(original, encoding="utf-8")
        self._patch_shims(monkeypatch, ctx)
        with pytest.raises(ValueError, match="could not be parsed"):
            harness_support.install("devin", ctx)
        assert config_path.read_text(encoding="utf-8") == original
        assert not (ctx.guard_home / "managed" / "devin" / "install.state.json").exists()

    def test_install_refuses_non_object_config(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text("[]", encoding="utf-8")
        self._patch_shims(monkeypatch, ctx)
        with pytest.raises(ValueError, match="could not be parsed"):
            harness_support.install("devin", ctx)
        assert config_path.read_text(encoding="utf-8") == "[]"

    def test_install_handles_empty_config_file(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text("", encoding="utf-8")
        self._patch_shims(monkeypatch, ctx)
        manifest = harness_support.install("devin", ctx)
        assert manifest["active"] is True
        payload = json.loads(config_path.read_text(encoding="utf-8"))
        assert set(payload["hooks"].keys()) == {
            "PreToolUse",
            "PermissionRequest",
            "UserPromptSubmit",
            "PostToolUse",
            "SessionStart",
            "Stop",
            "PostCompaction",
        }

    def test_uninstall_leaves_unparseable_config_untouched(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        original = '{"permissions": '
        config_path.write_text(original, encoding="utf-8")
        self._patch_shims(monkeypatch, ctx)
        manifest = harness_support.uninstall("devin", ctx)
        assert config_path.read_text(encoding="utf-8") == original
        assert any("could not be parsed" in note for note in manifest["notes"])
        assert not any("entries removed" in note for note in manifest["notes"])

    def test_uninstall_leaves_managed_handlers_in_jsonc_config(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        self._patch_shims(monkeypatch, ctx)
        harness_support.install("devin", ctx)
        config_path = _user_config_path(ctx)
        commented = config_path.read_text(encoding="utf-8").replace('"hooks"', '// user comment\n  "hooks"', 1)
        config_path.write_text(commented, encoding="utf-8")
        manifest = harness_support.uninstall("devin", ctx)
        assert config_path.read_text(encoding="utf-8") == commented
        assert any("left its managed hook entries in place" in note for note in manifest["notes"])
        assert not any("entries removed" in note for note in manifest["notes"])

    def test_uninstall_removes_only_managed_handlers(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        _write(_user_config_path(ctx), _fixture_payload("user_config.json"))
        self._patch_shims(monkeypatch, ctx)
        harness_support.install("devin", ctx)
        manifest = harness_support.uninstall("devin", ctx)
        assert manifest["active"] is False
        payload = json.loads(_user_config_path(ctx).read_text(encoding="utf-8"))
        assert _managed_commands(payload) == []
        pretool_commands = [
            handler["command"] for group in payload["hooks"]["PreToolUse"] for handler in group.get("hooks", [])
        ]
        assert pretool_commands == ["echo user-pretool"]
        assert "SessionStart" in payload["hooks"]
        assert not (ctx.guard_home / "managed" / "devin" / "install.state.json").exists()

    def test_uninstall_drops_empty_hooks_object(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        self._patch_shims(monkeypatch, ctx)
        harness_support.install("devin", ctx)
        harness_support.uninstall("devin", ctx)
        payload = json.loads(_user_config_path(ctx).read_text(encoding="utf-8"))
        assert "hooks" not in payload

    def test_rendered_command_detected_managed_without_marker(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        parts = tuple(harness_ops.hook_argv("devin", ctx))  # pyright: ignore[reportAttributeAccessIssue]
        for windows in (False, True):
            rendered = _shell_command(parts, windows=windows)
            assert GUARD_MANAGED_MARKER not in rendered
            assert is_guard_managed_hook_command(rendered), rendered

    def test_legacy_marker_entries_pruned_on_reinstall_and_uninstall(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": ".*",
                                "hooks": [
                                    {"type": "command", "command": "echo user-hook", "timeout": 10},
                                    {
                                        "type": "command",
                                        "command": f"old-guard # {GUARD_MANAGED_MARKER}",
                                        "timeout": 10,
                                    },
                                ],
                            }
                        ]
                    }
                }
            ),
            encoding="utf-8",
        )
        self._patch_shims(monkeypatch, ctx)
        harness_support.install("devin", ctx)
        payload = json.loads(config_path.read_text(encoding="utf-8"))
        commands = [
            handler["command"] for group in payload["hooks"]["PreToolUse"] for handler in group.get("hooks", [])
        ]
        assert "echo user-hook" in commands
        assert not any(GUARD_MANAGED_MARKER in command for command in commands)
        managed = _managed_commands(payload)
        assert len(managed) == 7
        harness_support.uninstall("devin", ctx)
        payload = json.loads(config_path.read_text(encoding="utf-8"))
        assert _managed_commands(payload) == []
        remaining = [
            handler["command"] for group in payload["hooks"]["PreToolUse"] for handler in group.get("hooks", [])
        ]
        assert remaining == ["echo user-hook"]

    def test_install_refuses_non_object_hooks_value(self, tmp_path: Path, monkeypatch) -> None:
        ctx = _ctx(tmp_path)
        config_path = _user_config_path(ctx)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        original = json.dumps({"hooks": ["not-a-dict"]})
        config_path.write_text(original, encoding="utf-8")
        self._patch_shims(monkeypatch, ctx)
        with pytest.raises(ValueError, match="non-object hooks"):
            harness_support.install("devin", ctx)
        assert config_path.read_text(encoding="utf-8") == original


class TestDevinManagedMarker:
    def test_marker_detects_guard_commands(self) -> None:
        assert is_guard_managed_hook_command(f"echo hi # {GUARD_MANAGED_MARKER}") is True
        assert is_guard_managed_hook_command("echo hi") is False
        assert is_guard_managed_hook_command(None) is False
        assert is_guard_managed_hook_command(42) is False

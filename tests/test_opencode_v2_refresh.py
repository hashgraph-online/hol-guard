from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from tests import harness_ops_support as harness_support
from tests.opencode_test_support import pretool_plugin_source
from tests.test_opencode_pretool import _bun_executable, _ctx


def _stale_companion(tmp_path: Path):
    ctx = _ctx(tmp_path)
    config = ctx.home_dir / ".config" / "opencode" / "opencode.json"
    config.parent.mkdir(parents=True)
    config.write_text(
        json.dumps(
            {
                "mcp": {
                    "test": {
                        "type": "local",
                        "command": ["python3", "server.py"],
                        "enabled": True,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    harness_support.install("opencode", ctx)
    payload = json.loads(config.read_text(encoding="utf-8"))
    companion = payload["mcp"]["hol-guard::test"]
    argv = companion["command"]
    companion["command"] = ["/removed/versions/3.12.0/hol-guard", *argv[argv.index("opencode-mcp-proxy") :]]
    config.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return ctx, config, payload


@pytest.mark.skipif(os.name == "nt", reason="POSIX file mode contract")
def test_refresh_preserves_jsonc_comments_and_existing_mode(tmp_path: Path) -> None:
    from codex_plugin_scanner.json_comment_stripping import strip_jsonc_comments
    from tests.opencode_test_support import refresh_opencode_proxy_launchers

    ctx, config, payload = _stale_companion(tmp_path)
    text = config.read_text(encoding="utf-8")
    text = "// user configuration\n" + text.replace(
        '"/removed/versions/3.12.0/hol-guard",',
        '"/removed/versions/3.12.0/hol-guard", // launcher note\n',
    )
    config.write_text(text, encoding="utf-8")
    config.chmod(0o640)
    assert refresh_opencode_proxy_launchers(ctx) == 1
    result = config.read_text(encoding="utf-8")
    assert "// user configuration" in result
    assert "// launcher note" in result
    assert stat.S_IMODE(config.stat().st_mode) == 0o640
    expected = payload["mcp"]["hol-guard::test"]["command"]
    actual = json.loads(strip_jsonc_comments(result))
    actual["mcp"]["hol-guard::test"]["command"] = expected
    assert actual == payload


def test_invalid_workspace_config_does_not_block_valid_global_refresh(tmp_path: Path) -> None:
    from tests.opencode_test_support import refresh_opencode_proxy_launchers

    ctx, config, _ = _stale_companion(tmp_path)
    other = config.with_name("opencode.jsonc")
    other.parent.mkdir(parents=True, exist_ok=True)
    other.write_text("{invalid", encoding="utf-8")
    warnings: list[str] = []
    assert refresh_opencode_proxy_launchers(ctx, warnings=warnings) == 1
    assert len(warnings) == 1
    assert other.read_text(encoding="utf-8") == "{invalid"
    assert "/removed/versions/" not in config.read_text(encoding="utf-8")


def test_refresh_skips_changed_transport(tmp_path: Path) -> None:
    from tests.opencode_test_support import refresh_opencode_proxy_launchers

    ctx, config, payload = _stale_companion(tmp_path)
    payload["mcp"]["test"]["type"] = "remote"
    config.write_text(json.dumps(payload), encoding="utf-8")
    before = config.read_bytes()
    assert refresh_opencode_proxy_launchers(ctx) == 0
    assert config.read_bytes() == before


def test_invalid_config_does_not_prevent_independent_plugin_refresh(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.cli.update_opencode import _refresh_opencode_pretool_plugin
    from codex_plugin_scanner.guard.store import GuardStore
    from tests.opencode_test_support import global_plugin_path, install_pretool_plugin

    ctx = _ctx(tmp_path)
    install_pretool_plugin(ctx)
    global_plugin_path(ctx).write_text("// stale plugin", encoding="utf-8")
    config = ctx.home_dir / ".config" / "opencode" / "opencode.json"
    config.write_text("{invalid", encoding="utf-8")
    store = GuardStore(ctx.guard_home)
    store.set_managed_install("opencode", True, None, {}, "2026-09-01T00:00:00+00:00")
    note = _refresh_opencode_pretool_plugin(context=ctx, store=store)
    assert note is not None
    assert "Could not refresh OpenCode MCP companion launchers" in note
    assert "Refreshed the OpenCode pretool plugin" in note
    assert global_plugin_path(ctx).read_text(encoding="utf-8") == pretool_plugin_source(ctx)
    assert config.read_text(encoding="utf-8") == "{invalid"


@pytest.mark.parametrize("exit_code", [0, 1, 2])
def test_pretool_v2_registers_and_preserves_guard_decisions(tmp_path: Path, exit_code: int) -> None:
    bun = _bun_executable()
    if bun is None:
        pytest.skip("bun not installed")
    source = pretool_plugin_source(_ctx(tmp_path)).replace(
        "result = await runGuardHook(", "result = await globalThis.guardTestHook("
    )
    (tmp_path / "plugin.ts").write_text(source, encoding="utf-8")
    runner = tmp_path / "runner.ts"
    runner.write_text(
        "import plugin, { HolGuardPretoolPlugin } from './plugin';\n"
        "let handler; let calls = 0; let registered = 0; let promptHandler;\n"
        "globalThis.guardTestHook = async (directory, payload) => {\n"
        "  calls++;\n"
        "  if (directory !== '/project' || payload.cwd !== '/project' ||\n"
        "      payload.tool_name !== 'bash' || payload.tool_input.command !== 'pwd')\n"
        "    throw new Error('incorrect Guard action');\n"
        f"  return {{ exitCode: {exit_code}, stdout: '', stderr: 'test rejection' }};\n"
        "};\n"
        "if (typeof plugin !== 'object' || plugin.id !== 'hol-guard-pretool' ||\n"
        "    plugin.server !== HolGuardPretoolPlugin)\n"
        "  throw new Error('incorrect entrypoint');\n"
        "const context = { location: { directory: '/project' },\n"
        "  session: { async hook(name, callback) {\n"
        "    if (name !== 'prompt') throw new Error('incorrect session hook');\n"
        "    promptHandler = callback;\n"
        "  } },\n"
        "  tool: { async hook(name, callback) {\n"
        "    if (name !== 'execute.before') throw new Error('incorrect hook');\n"
        "    registered++; handler = callback;\n"
        "  } } };\n"
        "await plugin.setup(context);\n"
        "if (registered !== 1 || typeof promptHandler !== 'function')\n"
        "  throw new Error('registration missing');\n"
        "let blocked = false;\n"
        "try { await handler({ tool: 'bash', input: { command: ['pwd'] } }); }\n"
        "catch (error) { blocked = true; }\n"
        f"if (blocked !== {str(exit_code != 0).lower()}) throw new Error('decision lost');\n"
        "await handler({ tool: 'unrelated', input: { command: 'pwd' } });\n"
        "if (calls !== 1) throw new Error('incorrect interception count');\n"
        "console.log('ok');\n",
        encoding="utf-8",
    )
    completed = subprocess.run([bun, str(runner)], capture_output=True, text=True, timeout=15, check=False)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "ok"


@pytest.mark.parametrize("answered", [True, False])
def test_pretool_v2_prompt_hook_joins_the_cigar_note(tmp_path: Path, answered: bool) -> None:
    """The v2 prompt hook runs CIGAR's lookup and joins its note to the prompt
    text; a prompt Guard cannot answer goes ahead unchanged."""
    bun = _bun_executable()
    if bun is None:
        pytest.skip("bun not installed")
    stdout = (
        json.dumps(
            {
                "hookSpecificOutput": {
                    "additionalContext": "CIGAR: the renderer lives in rust/crates/.../opencode_plugin_render.rs"
                }
            }
        )
        if answered
        else ""
    )
    source = pretool_plugin_source(_ctx(tmp_path)).replace(
        "lookup = runGuardHook(", "lookup = globalThis.guardTestHook("
    )
    (tmp_path / "plugin.ts").write_text(source, encoding="utf-8")
    runner = tmp_path / "runner.ts"
    runner.write_text(
        "import plugin from './plugin';\n"
        "let promptHandler;\n"
        "const lookups = [];\n"
        "globalThis.guardTestHook = async (directory, payload) => {\n"
        "  lookups.push({ directory, payload });\n"
        "  return { exitCode: 0, stdout: " + json.dumps(stdout) + ", stderr: '' };\n"
        "};\n"
        "const assertLookup = (lookup, scope) => {\n"
        "  const payload = lookup.payload;\n"
        "  const cwd = scope === 'project' ? '/project' : process.cwd();\n"
        "  if (lookup.directory !== cwd || payload.cwd !== cwd ||\n"
        "      payload.event !== 'UserPromptSubmit' || payload.prompt !== 'where does the note go?' ||\n"
        "      payload.guard_prompt_context !== true || payload.session_id !== 'ses_1' ||\n"
        "      payload.source_scope !== scope)\n"
        "    throw new Error('incorrect lookup payload: ' + JSON.stringify(lookup));\n"
        "};\n"
        "const assertNote = (event) => {\n"
        f"  const joined = event.prompt.text !== 'where does the note go?';\n"
        f"  if (joined !== {str(answered).lower()}) throw new Error('note handling wrong');\n"
        "  if (joined && !event.prompt.text.startsWith('where does the note go?\\n\\nCIGAR:'))\n"
        "    throw new Error('note not joined after the prompt');\n"
        "};\n"
        "await plugin.setup({ location: { directory: '/project' },\n"
        "  session: { async hook(name, callback) { promptHandler = callback; } },\n"
        "  tool: { async hook() {} } });\n"
        "if (typeof promptHandler !== 'function') throw new Error('no prompt hook');\n"
        "const event = { sessionID: 'ses_1', prompt: { text: 'where does the note go?' } };\n"
        "await promptHandler(event);\n"
        "// An empty location directory is a global lookup, not a project one.\n"
        "await plugin.setup({ location: { directory: '' },\n"
        "  session: { async hook(name, callback) { promptHandler = callback; } },\n"
        "  tool: { async hook() {} } });\n"
        "const globalEvent = { sessionID: 'ses_1', prompt: { text: 'where does the note go?' } };\n"
        "await promptHandler(globalEvent);\n"
        "if (lookups.length !== 2) throw new Error('lookup count wrong: ' + lookups.length);\n"
        "assertLookup(lookups[0], 'project');\n"
        "assertLookup(lookups[1], 'global');\n"
        "assertNote(event);\n"
        "assertNote(globalEvent);\n"
        "console.log('ok');\n",
        encoding="utf-8",
    )
    completed = subprocess.run([bun, str(runner)], capture_output=True, text=True, timeout=15, check=False)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "ok"


def test_pretool_v2_setup_survives_a_context_without_a_session_domain(tmp_path: Path) -> None:
    """An OpenCode build whose plugin context lacks the session domain keeps
    Guard's shell review instead of failing the whole plugin load."""
    bun = _bun_executable()
    if bun is None:
        pytest.skip("bun not installed")
    (tmp_path / "plugin.ts").write_text(pretool_plugin_source(_ctx(tmp_path)), encoding="utf-8")
    runner = tmp_path / "runner.ts"
    runner.write_text(
        "import plugin from './plugin';\n"
        "let registered = 0;\n"
        "await plugin.setup({ location: { directory: '/project' },\n"
        "  tool: { async hook() { registered++; } } });\n"
        "if (registered !== 1) throw new Error('tool hook lost');\n"
        "console.log('ok');\n",
        encoding="utf-8",
    )
    completed = subprocess.run([bun, str(runner)], capture_output=True, text=True, timeout=15, check=False)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "ok"


@pytest.mark.parametrize("mismatched_binding", [False, True])
@pytest.mark.parametrize("frozen_runtime", [False, True])
def test_refresh_companion_launcher_preserves_permissions_and_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mismatched_binding: bool,
    frozen_runtime: bool,
) -> None:
    from tests.opencode_test_support import refresh_opencode_proxy_launchers

    ctx = _ctx(tmp_path)
    config = ctx.home_dir / ".config" / "opencode" / "opencode.json"
    config.parent.mkdir(parents=True)
    config.write_text(
        json.dumps(
            {
                "mcp": {
                    "test": {
                        "type": "local",
                        "command": ["python3", "server.py"],
                        "enabled": True,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    harness_support.install("opencode", ctx)
    payload = json.loads(config.read_text(encoding="utf-8"))
    companion = payload["mcp"]["hol-guard::test"]
    proxy_index = companion["command"].index("opencode-mcp-proxy")
    companion["command"] = ["/removed/versions/3.12.0/hol-guard", *companion["command"][proxy_index:]]
    companion["enabled"] = False
    companion["environment"] = {"TEST_CONFIGURED_VALUE": "retained"}
    payload["permission"] = {"bash": "deny", "hol-guard::*": "ask"}
    if mismatched_binding:
        payload["mcp"]["test"]["command"] = ["python3", "changed-server.py"]
    config.write_text(json.dumps(payload), encoding="utf-8")
    before = json.loads(config.read_text(encoding="utf-8"))

    if frozen_runtime:
        from codex_plugin_scanner.guard import native_harness_client as harness_client

        stamp = harness_client.caller_identity()
        monkeypatch.setattr(
            harness_client,
            "caller_identity",
            lambda: {**stamp, "frozen": True, "executable_resolved": "/durable/current-hol-guard"},
        )

    assert refresh_opencode_proxy_launchers(ctx) == (0 if mismatched_binding else 1)
    after = json.loads(config.read_text(encoding="utf-8"))
    if not mismatched_binding:
        refreshed = after["mcp"]["hol-guard::test"]["command"]
        assert refreshed[0] != "/removed/versions/3.12.0/hol-guard"
        if frozen_runtime:
            assert refreshed[:2] == ["/durable/current-hol-guard", "opencode-mcp-proxy"]
        else:
            assert refreshed[1:4] == ["-m", "codex_plugin_scanner.cli", "guard"]
        assert refreshed[refreshed.index("opencode-mcp-proxy") :] == before["mcp"]["hol-guard::test"]["command"][1:]
        after["mcp"]["hol-guard::test"]["command"] = before["mcp"]["hol-guard::test"]["command"]
    assert after == before
    assert refresh_opencode_proxy_launchers(ctx) == 0

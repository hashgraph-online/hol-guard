import pytest

from codex_plugin_scanner.guard import native_restricted_pytest as transport
from codex_plugin_scanner.guard.runtime.restricted_pytest import prepare_restricted_pytest
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import RestrictedPytestError


@pytest.mark.parametrize(
    "reason",
    ["git_restricted_invalid_metadata", "git_restricted_sandbox_unavailable", "git_restricted_invalid_command"],
)
def test_native_git_refusals_keep_their_reason_code(monkeypatch, reason):
    monkeypatch.setattr(
        transport,
        "_call",
        lambda *args, **kwargs: {"reason_code": reason, "message": "protected Git plan refused"},
    )

    with pytest.raises(RestrictedPytestError) as raised:
        transport._request("prepare_git", {}, dict)

    assert raised.value.reason_code == reason
    assert "invalid_reply" not in str(raised.value)


@pytest.mark.parametrize("reason", ["workspace_box_unavailable", "workspace_box_not_applied"])
def test_a_windows_box_refusal_reaches_the_user_as_written(monkeypatch, reason):
    message = "Guard could not make a private copy of the workspace. The command did not run."
    monkeypatch.setattr(transport, "_call", lambda *args, **kwargs: {"reason_code": reason, "message": message})

    with pytest.raises(RestrictedPytestError, match="could not make a private copy") as raised:
        transport._request("prepare_workspace_contained", {}, dict)

    assert raised.value.reason_code == reason


@pytest.mark.parametrize("profile", ["unknown", "pytest-restricted-v1"])
def test_readonly_request_rejects_lowered_or_unknown_native_profile(monkeypatch, tmp_path, profile):
    reply = {
        "profile_version": profile,
        "backend": "macos-seatbelt",
        "backend_executable": "/usr/bin/true",
        "workspace": str(tmp_path),
        "cwd": str(tmp_path),
        "command": ["/usr/bin/python3", "-m", "pytest"],
        "executable": "/usr/bin/python3",
        "allowed_executables": ["/usr/bin/python3"],
        "denied_capabilities": ["network"],
    }
    monkeypatch.setattr(transport, "_call", lambda *args, **kwargs: {"value": reply})
    with pytest.raises(RestrictedPytestError, match="Invalid native restricted launch plan"):
        prepare_restricted_pytest(["python3", "-m", "pytest"], workspace=tmp_path, read_only_workspace=True)


@pytest.mark.parametrize("profile", ["node-tool-readonly-v1", "node-build-output-v1"])
def test_a_node_tool_plan_may_read_the_node_modules_a_linked_worktree_borrows(tmp_path, profile):
    workspace = tmp_path / "feature" / "dashboard"
    borrowed = tmp_path / "main" / "dashboard" / "node_modules"
    reply = {
        "profile_version": profile,
        "backend": "macos-seatbelt",
        "backend_executable": "/usr/bin/sandbox-exec",
        "workspace": str(workspace),
        "cwd": str(workspace),
        "command": ["/usr/bin/node", str(borrowed / "vite" / "bin" / "vite.js"), "build"],
        "executable": "/usr/bin/node",
        "allowed_executables": ["/usr/bin/node"],
        "denied_capabilities": ["network"],
        "read_only_roots": [str(borrowed)],
    }
    if profile == "node-build-output-v1":
        reply["output_roots"] = [str(workspace / "dist")]
    plan = transport.decode_native_plan(reply, (profile,))
    assert plan.read_only_roots == (borrowed,)

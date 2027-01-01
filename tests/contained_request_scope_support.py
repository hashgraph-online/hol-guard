"""Installed contained-sink launch scope regression shared by all platforms."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.runtime.contained_test_request import read_contained_test_request
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import RestrictedPytestError
from codex_plugin_scanner.guard.windows_paths import trusted_windows_local_temp

_CLAIM_FEATURE = "contained-consume-request-v2"
_REFUSAL = b"contained_run_authorization_failed"
_RECEIPT = b"contained-scope-refusal-checked"

# The installed CLI still uses the real parser, context, and one-shot helper.
# Neither authority nor the execution sink may be reached on a mismatched launch.
_CLI_SCOPE_CHECK = """
import sys
from pathlib import Path
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.cli import commands_hook_native_authority
from codex_plugin_scanner.guard.runtime import contained_test_hook

expected = Path(sys.argv.pop(1)).resolve(strict=True)
original = native_runtime._run_native_process
seen = []
status = native_runtime.native_runtime_status()
native_sink = sys.platform in {"darwin", "linux"} and "contained-cli-sink-v1" in status.capabilities.features
def audit(event, args):
    if event == "subprocess.Popen" and args[1][1:2] == ["contained-workspace-sink"]:
        assert native_sink and Path(args[0]).resolve(strict=True) == expected
        seen.append(expected)
sys.addaudithook(audit)
def observe(path, args, **options):
    if args == ("contained-consume-request", "--stdin"):
        assert not native_sink and Path(path).resolve(strict=True) == expected
        seen.append(expected)
    return original(path, args, **options)
def unexpected(*args, **kwargs):
    raise AssertionError("mismatched launch reached authorization or execution")
native_runtime._run_native_process = observe
commands_hook_native_authority.try_native_hook_authority = unexpected
contained_test_hook.run_authorized_contained_test = unexpected
from codex_plugin_scanner.cli import main
outcome = main(sys.argv[1:])
assert seen == [expected], seen
print("contained-scope-refusal-checked")
raise SystemExit(outcome)
"""


def test_installed_contained_launch_scope_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Both selected generations refuse the wrong launch cwd before claim or authorization."""

    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    selected = native_runtime.native_runtime_status()
    assert selected.available and selected.compatible and selected.identity and selected.capabilities
    binary = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert selected.identity.path.resolve(strict=True) == binary
    helper = selected
    if _CLAIM_FEATURE not in selected.capabilities.features:
        helper = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
    assert helper.available and helper.compatible and helper.identity and helper.capabilities
    assert _CLAIM_FEATURE in helper.capabilities.features
    helper_path = helper.identity.path.resolve(strict=True)

    launch = tmp_path.resolve() / "launch-a"
    workspace = tmp_path.resolve() / "workspace-b"
    home = tmp_path.resolve() / "home"
    guard = home / ".hol-guard"
    launch.mkdir()
    workspace.mkdir()
    guard.mkdir(parents=True, mode=0o700)
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": "pytest -q"},
        "cwd": str(workspace),
    }
    raw = json.dumps(
        {"schema": "guard-contained-test-request.v1", "workspace": str(workspace), "payload": payload}
    ).encode()
    digest = hashlib.sha256(raw).hexdigest()
    # Windows' claim helper accepts its actual profile Temp, not an arbitrary
    # TEMP setting or a synthetic directory outside that location.
    root = trusted_windows_local_temp() if os.name == "nt" else tmp_path.resolve()
    env = {**os.environ, "HOL_GUARD_HOME": str(guard), "HOME": str(home)}
    with tempfile.TemporaryDirectory(prefix="hol-guard-contained-test-", dir=root) as directory:
        request = Path(directory) / "request.json"
        request.write_bytes(raw)
        request.chmod(0o600)
        args = [
            "--harness",
            "omp",
            "--guard-home",
            str(guard),
            "--workspace",
            str(workspace),
            "--request-file",
            str(request),
            "--request-sha256",
            digest,
            "--home",
            str(home),
        ]
        result = subprocess.run(
            [sys.executable, "-I", "-c", _CLI_SCOPE_CHECK, str(helper_path), "guard", "execute-contained-test", *args],
            cwd=launch,
            env=env,
            capture_output=True,
            timeout=45,
        )
        assert result.returncode == 126, result.stderr
        assert _RECEIPT in result.stdout and _REFUSAL in result.stderr, result
        assert request.read_bytes() == raw

        # Only the matching new native POSIX sink has the independent cwd
        # check. A previous selected binary is not presented as implementing
        # that new check; its installed Python entry uses the verified helper.
        if kind == "current" and sys.platform in {"linux", "darwin"}:
            result = subprocess.run(
                [str(binary), "contained-workspace-sink", *args],
                cwd=launch,
                env=env,
                capture_output=True,
                timeout=45,
            )
            assert result.returncode == 126 and _REFUSAL in result.stderr, result
            assert request.read_bytes() == raw

        # Correct-cwd control, using the actual selected (or verified bundled)
        # helper. This proves compatibility and that the same request survives
        # the mismatch. It is not a proof that a hook produced these bytes.
        monkeypatch.chdir(workspace)
        seen: list[Path] = []
        original = native_runtime._run_native_process

        def observe(path: Path, args: tuple[str, ...], **options: Any) -> Any:
            if args == ("contained-consume-request", "--stdin"):
                seen.append(path.resolve(strict=True))
                assert seen[-1] == helper_path
            return original(path, args, **options)

        monkeypatch.setattr(native_runtime, "_run_native_process", observe)
        assert read_contained_test_request(request, digest, workspace=workspace, consume=True) == payload
        assert seen == [helper_path] and not request.exists()
        with pytest.raises(RestrictedPytestError) as refused:
            read_contained_test_request(request, digest, workspace=workspace, consume=True)
        assert refused.value.reason_code == _REFUSAL.decode()
        assert seen == [helper_path, helper_path]

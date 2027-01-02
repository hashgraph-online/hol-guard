"""Installed static credential and approval scanner uses the pinned native helper."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from zipfile import ZipFile

import pytest
from codex_plugin_scanner.checks import security, security_scan_batch, security_transport
from codex_plugin_scanner.checks.security_wire import SecurityProjectionError
from codex_plugin_scanner.guard import native_runtime

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
        reason="requires the isolated candidate wheel",
    ),
    pytest.mark.usefixtures("native_hook_force"),
]


def test_installed_security_category_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from tests.test_installed_surface_read_retirement import _selected_identity

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    status = native_runtime.native_runtime_status()
    assert status.capabilities is not None
    assert (security_transport.FEATURE in status.capabilities.features) == (kind == "current")
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert Path(security_transport.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/checks/security_transport.py"
        )
        for name in (
            "security_credential_legacy.py",
            "security_approval_legacy.py",
            "security_shell_reads.py",
            "security_python_reads.py",
            "security_secret_patterns.py",
            "security_test_values.py",
        ):
            assert "codex_plugin_scanner/checks/" + name not in archive.namelist()
    content = {
        "fixture.py": 'import os\nos.getenv("FIXTURE_TOKEN")\n',
        "fixture.sh": 'TOKEN="$(printenv TOKEN)"\n',
        "source.ts": 'const F: Record<string,string> = {accessToken:"ACCESS_TOKEN",apiKey:"API_KEY"};\n',
        "README.md": "Never enable `danger-full-access`.\n",
        "SKILL.md": "Use `danger-full-access` now.\n",
        "config.toml": 'token = "synthetic-unlisted-value"\n',
        "function.py": "import os\ndef read():\n    return os.getenv('SYNTHETIC_TOKEN')\nread()\n",
        "chain.pyw": "import os\nos.getenv('SYNTHETIC_TOKEN')" + "[0]" * 700 + "\n",
        "zzz-deep.py": "import os\n" + "not " * 75 + 'os.getenv("SYNTHETIC_TOKEN")\n',
    }
    for name, text in content.items():
        (tmp_path / name).write_bytes(text.encode("utf-8"))  # exact LF fixture on Windows too
    marker = '\npassword="synthetic-unlisted-value"\n'
    (tmp_path / "large.txt").write_bytes(("a" * (16 * 1024 * 1024 - len(marker)) + marker).encode("utf-8"))
    original = native_runtime._run_native_process
    calls = []
    outcomes: list[dict[str, object]] = []
    projection_errors: list[str] = []
    original_result = native_runtime._run_native_process_result
    original_popen = subprocess.Popen
    large_launches: list[dict[str, object]] = []
    capture = None
    expected_helper = native_runtime._bundled_runtime_candidate().resolve()

    def observe_popen(args, *positional, **kwargs):
        if (
            capture is not None
            and isinstance(args, (tuple, list))
            and len(args) == 3
            and list(args[1:]) == ["hook-launch", "--stdin"]
        ):
            large_launches.append({"launcher_is_bundled": Path(args[0]).resolve() == expected_helper})
            kwargs["stderr"] = capture
        return original_popen(args, *positional, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", observe_popen)

    def observe_result(path, args, **kwargs):
        result = original_result(path, args, **kwargs)
        if args in ((security_transport.COMMAND, "--stdin"), (security_transport.LARGE_COMMAND, "--stdin")):
            outcomes.append(
                {
                    "command": args[0],
                    "returncode": result.returncode,
                    "timed_out": result.timed_out,
                    "output_limit": result.output_limit_exceeded,
                    "containment_failed": result.containment_failed,
                    "never_started": result.never_started,
                    "stdout_present": bool(result.stdout),
                    "stderr_present": bool(result.stderr),
                }
            )
        return result

    def observe_projection(original_projection):
        def wrapped(*args, **kwargs):
            try:
                return original_projection(*args, **kwargs)
            except SecurityProjectionError as error:
                # The projection layer emits only fixed diagnostic strings, not source text.
                projection_errors.append(str(error))
                raise

        return wrapped

    monkeypatch.setattr(native_runtime, "_run_native_process_result", observe_result)
    monkeypatch.setattr(security_transport.Runtime, "call", observe_projection(security_transport.Runtime.call))
    monkeypatch.setattr(security_scan_batch, "file_result", observe_projection(security_scan_batch.file_result))
    monkeypatch.setattr(security_scan_batch, "batch_results", observe_projection(security_scan_batch.batch_results))

    def observe(path, args, **kwargs):
        nonlocal capture
        if args in ((security_transport.COMMAND, "--stdin"), (security_transport.LARGE_COMMAND, "--stdin")):
            request = json.loads(kwargs["input_text"])
            if request["schema"] == "guard.scanner-security-batch.v1":
                assert 1 <= len(request["requests"]) <= 64
                files = [json.loads(row) for row in request["requests"]]
            else:
                files = [request]
            names = [item["path_parts"][-1] for item in files]
            assert all(item["schema"] == "guard.scanner-security-category.v2" for item in files)
            assert all("lexical_text_spans" not in item for item in files)
            calls.append((Path(path).resolve(), args[0], names))
        if args != (security_transport.LARGE_COMMAND, "--stdin"):
            return original(path, args, **kwargs)
        # Only the synthetic large-file launch: collect a fixed error code, never raw stderr.
        with tempfile.TemporaryFile() as stream:
            capture = stream
            try:
                return original(path, args, **kwargs)
            finally:
                capture = None
                stream.seek(0)
                error = stream.read(4096)
                allowed_codes = (
                    b"hook_launch_request_invalid",
                    b"hook_launch_request_too_large",
                    b"hook_launch_request_unreadable",
                    b"hook_launch_scanner_frame_invalid",
                    b"hook_launch_scanner_frame_timed_out",
                    b"hook_launch_response_encode_failed",
                )
                large_launches.append(
                    {
                        "requested_bundled": Path(path).resolve() == expected_helper,
                        "fixed_error_codes": [code.decode("ascii") for code in allowed_codes if code in error],
                        "stderr_present": bool(error),
                    }
                )

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    actual_literals, actual_runtime = security.check_credential_access(tmp_path)
    actual_approval = security.check_no_approval_bypass_defaults(tmp_path)
    if actual_literals.passed or not actual_runtime.passed or actual_approval.passed:
        pytest.fail(
            json.dumps(
                {
                    "calls": [(command, names) for _, command, names in calls],
                    "outcomes": outcomes,
                    "projection_errors": projection_errors,
                    "large_launches": large_launches,
                    "completed": [actual_literals.completed, actual_runtime.completed, actual_approval.completed],
                },
                indent=2,
            ),
            pytrace=False,
        )
    assert {(f.file_path, f.line_number) for f in actual_literals.findings} == {
        ("config.toml", 1),
        ("large.txt", 2),
    }
    assert {(f.file_path, f.line_number) for f in actual_runtime.findings} == {
        ("fixture.py", 2),
        ("fixture.sh", 1),
        ("function.py", 3),
        ("chain.pyw", 2),
        ("zzz-deep.py", 2),
    }
    assert [f.file_path for f in actual_approval.findings] == ["SKILL.md"]
    if kind == "current":
        expected_path = selected[0]
    else:
        helper = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 20)
        assert helper.identity is not None and helper.manifest is not None
        expected_path = helper.identity.path.resolve()
    assert calls and all(path == expected_path for path, _, _ in calls)
    assert [names for _, command, names in calls if command == security_transport.LARGE_COMMAND] == [["large.txt"]]
    assert any("zzz-deep.py" in names for _, _, names in calls)
    assert _selected_identity(kind) == selected

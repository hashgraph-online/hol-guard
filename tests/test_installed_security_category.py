"""Installed static credential and approval scanner uses the pinned native helper."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from zipfile import ZipFile

import pytest
from codex_plugin_scanner.checks import security, security_transport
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
    content = {
        "fixture.py": 'import os\nos.getenv("FIXTURE_TOKEN")\n',
        "fixture.sh": 'TOKEN="$(printenv TOKEN)"\n',
        "source.ts": 'const F: Record<string,string> = {accessToken:"ACCESS_TOKEN",apiKey:"API_KEY"};\n',
        "README.md": "Never enable `danger-full-access`.\n",
        "SKILL.md": "Use `danger-full-access` now.\n",
        "config.toml": 'token = "synthetic-unlisted-value"\n',
        "zzz-deep.py": "import os\n" + "not " * 75 + 'os.getenv("SYNTHETIC_TOKEN")\n',
    }
    for name, text in content.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    with monkeypatch.context() as patches:
        patches.setattr(security, "select_security_runtime", lambda **kwargs: None)
        expected_literals, expected_runtime = security.check_credential_access(tmp_path)
        expected_approval = security.check_no_approval_bypass_defaults(tmp_path)
    assert not expected_literals.passed and expected_runtime.passed and not expected_approval.passed
    original = native_runtime._run_native_process
    calls = []

    def observe(path, args, **kwargs):
        if args == (security_transport.COMMAND, "--stdin"):
            request = json.loads(kwargs["input_text"])
            assert request["schema"] == "guard.scanner-security-batch.v1"
            assert 1 <= len(request["requests"]) <= 64
            assert all(json.loads(row)["path_parts"][-1] != "zzz-deep.py" for row in request["requests"])
            calls.append(Path(path).resolve())
        return original(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    actual_literals, actual_runtime = security.check_credential_access(tmp_path)
    actual_approval = security.check_no_approval_bypass_defaults(tmp_path)
    assert (actual_literals, actual_runtime, actual_approval) == (
        expected_literals,
        expected_runtime,
        expected_approval,
    )
    if kind == "current":
        assert calls == [selected[0], selected[0]]
    elif calls:
        helper = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
        assert helper.identity is not None and helper.manifest is not None
        assert calls == [helper.identity.path.resolve(), helper.identity.path.resolve()]
    assert _selected_identity(kind) == selected

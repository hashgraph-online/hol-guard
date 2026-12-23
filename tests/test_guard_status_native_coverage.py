"""Public status renders the native registration diagnostic in JSON and terminal output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import protection_coverage
from codex_plugin_scanner.guard.store import GuardStore


@pytest.mark.usefixtures("native_approval_reuse_runtime")
@pytest.mark.parametrize("as_json", [True, False], ids=["json", "terminal"])
def test_guard_status_uses_the_native_registration_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, as_json: bool
) -> None:
    def not_native(*_args: object) -> None:
        pytest.fail("The matching runtime must supply the status registration diagnostic.")

    monkeypatch.setattr(protection_coverage, "protection_is_in_effect", not_native)
    monkeypatch.setenv("COLUMNS", "120")
    home = tmp_path / "home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    guard_home = tmp_path / "guard-home"
    # An active install with real inventory but no registered hooks is the
    # case where the legacy artifact-count fallback would wrongly say true.
    GuardStore(guard_home).set_managed_install("codex", True, str(workspace), {}, "2026-01-01T00:00:00Z")
    config = home / ".codex" / "config.toml"
    config.parent.mkdir(parents=True)
    _ = config.write_text(
        '[mcp_servers.fixture_inventory]\ncommand = "node"\nargs = ["fixture-tool.js"]\n',
        encoding="utf-8",
    )
    argv = [
        "guard",
        "status",
        "--home",
        str(home),
        "--guard-home",
        str(guard_home),
        "--workspace",
        str(workspace),
    ]
    if as_json:
        argv.append("--json")

    assert main(argv) == 0
    output = capsys.readouterr().out
    if as_json:
        payload = cast(dict[str, object], json.loads(output))
        assert payload["protection_in_effect"] is False
        rows = cast(list[dict[str, object]], payload["harnesses"])
        codex = next(row for row in rows if row["harness"] == "codex")
        assert codex["managed"] is True
        assert codex["artifacts_scanned"] is True
        artifact_count = codex["artifact_count"]
        assert isinstance(artifact_count, int) and artifact_count > 0
        assert codex["guard_registered"] is False
    else:
        assert "no app has Guard hooks registered" in " ".join(output.split())

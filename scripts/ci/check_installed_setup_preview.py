"""Exercise native, no-write setup previews through the installed console."""

from __future__ import annotations

import io
import json
import os
import runpy
import sys
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile


def _invoke(console: Path, *args: str) -> str:
    output = io.StringIO()
    with patch.object(sys, "argv", [str(console), *args]), redirect_stdout(output):
        try:
            runpy.run_path(str(console), run_name="__main__")
        except SystemExit as error:
            if error.code != 0:
                raise RuntimeError("installed setup preview failed") from error
        else:
            raise RuntimeError("installed console did not exit")
    return output.getvalue()


def main(wheel: Path) -> None:
    from codex_plugin_scanner.guard.cli import native_install_preview as preview

    prefix = Path(sys.prefix).resolve()
    module = Path(preview.__file__).resolve()
    console = Path(sys.executable).parent / "hol-guard"
    if not module.is_relative_to(prefix) or not console.is_file() or not console.resolve().is_relative_to(prefix):
        raise RuntimeError("setup preview check must use the installed wheel")
    with ZipFile(wheel) as archive:
        if archive.read("codex_plugin_scanner/guard/cli/native_install_preview.py") != module.read_bytes():
            raise RuntimeError("installed setup preview does not match the candidate wheel")

    real = preview.native_runner_authority
    observed: list[list[str]] = []

    def observe(kind: str, args: dict[str, object]) -> dict[str, object]:
        answer = real(kind, args)
        if kind == "harness_setup_preview":
            targets = args["targets"]
            if not isinstance(targets, list) or not all(isinstance(name, str) for name in targets):
                raise TypeError("native setup preview targets must be a list of harness names")
            observed.append(targets.copy())
        return answer

    with TemporaryDirectory(prefix="setup-preview-wheel-") as scratch:
        root = Path(scratch)
        home, guard, workspace = root / "home", root / "guard", root / "workspace"
        for directory in (home, guard, workspace):
            directory.mkdir()
        options = ("--home", str(home), "--guard-home", str(guard), "--workspace", str(workspace))
        env = {"HOME": str(home), "HOL_GUARD_HOME": str(guard), "HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY": "1"}
        commands = (
            ("install", "claude", "--dry-run", "--json", *options),
            ("install", "cursor", "codex", "cursor", "--dry-run", "--json", *options),
            ("apps", "repair", "codex", "--dry-run", "--json", *options),
        )

        def older_peer(_kind: str, _args: dict[str, object]) -> dict[str, object]:
            raise preview.NativeRunnerAuthorityRefusalError("native_runner_authority_unknown_kind")

        with patch.dict(os.environ, env):
            with patch.object(preview, "native_runner_authority", observe):
                native_stdout = [_invoke(console, *command) for command in commands]
            with patch.object(preview, "native_runner_authority", older_peer):
                legacy_stdout = [_invoke(console, *command) for command in commands]
        assert native_stdout == legacy_stdout, "native preview changed the installed CLI JSON bytes"
        single, multi, repair = (json.loads(output) for output in native_stdout)
        assert single["harness"] == "claude-code"
        assert single["setup_plan"] == single["setup_plans"][0]
        assert single["workspace"] == str(workspace)
        assert isinstance(single["settings_target"], dict)
        assert [row["harness"] for row in multi["setup_plans"]] == ["cursor", "codex"]
        assert isinstance(multi["setup_plans"][0]["cursor_action"], dict)
        assert "setup_plan" not in multi
        assert repair["action"] == "repair"
        assert repair["steps"] == repair["contract"]["repair_steps"]
        assert observed == [["claude-code"], ["cursor", "codex"], ["codex"]]
        assert all(not (home / path).exists() for path in (".claude", ".cursor", ".codex")), (
            "preview wrote user app configuration"
        )
        assert not list(workspace.rglob("*")), "preview wrote workspace configuration"


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_installed_setup_preview.py WHEEL")
    main(Path(sys.argv[1]).resolve())

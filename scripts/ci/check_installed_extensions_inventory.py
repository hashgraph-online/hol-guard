"""Exercise public extension and MCP inventory commands from an installed native wheel."""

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


def _console(console: Path, home: Path, *options: str, command: str = "extensions") -> str:
    output = io.StringIO()
    argv = [str(console), command, "list", "--home", str(home), *options]
    with patch.object(sys, "argv", argv), redirect_stdout(output):
        try:
            runpy.run_path(str(console), run_name="__main__")
        except SystemExit as exc:
            if exc.code != 0:
                raise
        else:
            raise RuntimeError("installed console script did not exit")
    return output.getvalue()


def _check(root: Path) -> None:
    from codex_plugin_scanner.guard import native_runner_authority
    from codex_plugin_scanner.guard.models import GuardArtifact
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status
    from codex_plugin_scanner.guard.store import GuardStore

    console = Path(sys.executable).parent / "hol-guard"
    module = Path(native_runner_authority.__file__).resolve()
    if not module.is_relative_to(Path(sys.prefix).resolve()) or not console.is_file():
        raise RuntimeError("extensions inventory must load from the installed wheel")
    status = native_runtime_status()
    manifest, capabilities, identity = status.manifest, status.capabilities, status.identity
    if (
        status.mode != "auto"
        or not status.available
        or not status.compatible
        or manifest is None
        or capabilities is None
        or identity is None
        or identity.sha256 != manifest.runtime_sha256
        or capabilities.build_sha != manifest.source_sha
        or capabilities.runtime_version != manifest.package_version
        or "fleet-extension-rows-v1" not in capabilities.features
        or capabilities.features.count("connector-mcp-report-v1") != 1
    ):
        raise RuntimeError("installed runtime identity or extensions inventory capability did not verify")

    home = root / "guard"
    real_call = native_runner_authority.native_runner_authority
    calls: list[str] = []

    def observe(kind: str, *args, **kwargs):
        if kind == "fleet_inventory_rows":
            raise AssertionError("the compatible installed runtime must not select the legacy inventory operation")
        if kind == "fleet_extension_rows":
            calls.append(kind)
        return real_call(kind, *args, **kwargs)

    with patch.object(native_runner_authority, "native_runner_authority", observe):
        empty = json.loads(_console(console, home, "--json"))
        assert empty["kind"] == "extensions" and empty["count"] == 0 and empty["items"] == []
        assert "Guard has not recorded any yet." in _console(console, home)

        store = GuardStore(home)
        for harness, kind, name in (
            ("opencode", "plugin", "sample-notify"),
            ("gemini", "extension", "sample-panel"),
            ("codex", "skill", "excluded-skill"),
        ):
            store.record_inventory_artifact(
                artifact=GuardArtifact(
                    artifact_id=f"synthetic:{name}",
                    name=name,
                    harness=harness,
                    artifact_type=kind,
                    source_scope="global",
                    config_path=str(root / f"{name}.json"),
                ),
                artifact_hash="a" * 64,
                policy_action="allow",
                changed=False,
                now="2026-10-16T12:00:00+00:00",
                approved=True,
            )
        listed = json.loads(_console(console, home, "--json"))
        assert listed["kind"] == "extensions" and listed["count"] == 2
        assert [(row["name"], row["harness"], row["artifact_type"]) for row in listed["items"]] == [
            ("sample-panel", "gemini", "extension"),
            ("sample-notify", "opencode", "plugin"),
        ]
        assert listed["items"][0]["policy_action"] == "allow"
        assert listed["items"][0]["last_seen_at"] == "2026-10-16T12:00:00Z"
        text = _console(console, home)
        assert "2 in the local Guard inventory" in text
        assert "sample-panel" in text and "sample-notify" in text and "excluded-skill" not in text
    assert calls == ["fleet_extension_rows"] * 4, calls
    _check_mcp_report(console, root)


def _check_mcp_report(console: Path, root: Path) -> None:
    from datetime import datetime, timezone

    from codex_plugin_scanner.guard import native_harness_client, native_runner_authority
    from codex_plugin_scanner.guard.cli import inventory_list_commands
    from codex_plugin_scanner.guard.runtime.observed_mcp_tools import ObservedMcpTool
    from codex_plugin_scanner.guard.store import GuardStore

    home = root / "mcp-guard"
    store = GuardStore(home)
    now = datetime.now(timezone.utc).isoformat()
    for name, state in (("sample-pending", None), ("sample-allowed", "allowed"), ("sample-blocked", "blocked")):
        tool = ObservedMcpTool(
            harness="codex",
            namespace=f"mcp__{name}__",
            name="read",
            qualified_name=f"mcp__{name}__read",
            server_name=name,
        )
        identity = tool.server_identity
        store.ensure_local_mcp_observation(
            tool.identity,
            seen_at=now,
            server_identity_hash=identity.identity_hash,
            server_command=identity.command,
            server_args_hash=identity.args_hash,
            source_label="Synthetic tool observation",
        )
        if state is not None:
            store.upsert_local_cli_grant(
                identity=tool.identity, state=state, expected_revision=store.read_local_cli_revision(), updated_at=now
            )
    revision = store.read_local_cli_revision()
    real_call = native_runner_authority.native_runner_authority
    reports: list[str] = []

    def observe(kind: str, *args, **kwargs):
        if kind == "connector_mcp_report":
            reports.append(kind)
        return real_call(kind, *args, **kwargs)

    # Discovery still runs through the installed runtime. Bound its location
    # and omit caller harness redirects so this fixture cannot scan real settings.
    previous_dir = Path.cwd()
    os.chdir(root)
    try:
        with (
            patch.object(native_harness_client, "request_environment", return_value={}),
            patch.object(native_runner_authority, "native_runner_authority", observe),
            patch.object(inventory_list_commands, "_legacy_mcp_list", side_effect=AssertionError("legacy report used")),
        ):
            report = json.loads(_console(console, home, "--json", command="mcp"))
            text = _console(console, home, command="mcp")
    finally:
        os.chdir(previous_dir)
    assert report["counts"] == {"needs_setup": 1, "allowed": 1, "blocked": 1}
    assert [row["name"] for row in report["items"]] == ["sample-pending", "sample-allowed", "sample-blocked"]
    assert report["protect_url"] is None
    assert "1 needing setup" in text and "sample-pending" in text
    assert store.read_local_cli_revision() == revision
    assert reports == ["connector_mcp_report", "connector_mcp_report"]


def main() -> int:
    if not sys.flags.isolated or sys.prefix == sys.base_prefix:
        raise RuntimeError("run with the installed virtual environment's Python -I")
    if "HOL_GUARD_NATIVE_BINARY" in os.environ:
        raise RuntimeError("this check must use the runtime embedded in the wheel")
    with TemporaryDirectory(prefix="guard-installed-extensions-") as temporary:
        root = Path(temporary)
        with patch.dict(os.environ, {"HOME": str(root), "XDG_CACHE_HOME": str(root / "cache")}):
            _check(root)
    print("Installed extensions inventory: empty and populated text/JSON used the native operation.")
    print("Installed MCP inventory: grouped text and JSON used Rust without changing local grants.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

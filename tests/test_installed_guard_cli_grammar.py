"""Verify the same CLI grammar in the installed Python wheel and native runtime."""

from __future__ import annotations

import hashlib
import json
import os
from importlib.resources import files
from pathlib import Path
from zipfile import ZipFile

import pytest
from codex_plugin_scanner.argparse_utils import FriendlyArgumentParser
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.cli.commands_parser_cloud import _configure_guard_cloud_parsers
from codex_plugin_scanner.guard.cli.commands_parser_local import _configure_guard_local_parsers
from codex_plugin_scanner.guard.cli.commands_parser_policy import _configure_guard_policy_parsers
from tests.test_installed_surface_read_retirement import _selected_identity

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]


def test_installed_cli_grammar_current_or_prior():
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    groups = (
        ("cloud", _configure_guard_cloud_parsers, 23),
        ("policy", _configure_guard_policy_parsers, 8),
        ("local", _configure_guard_local_parsers, 37),
    )
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as wheel:
        for group, configure, command_count in groups:
            resource_name = f"contracts/data/cli/{group}.v1.json"
            resource = files("codex_plugin_scanner.guard")
            for part in resource_name.split("/"):
                resource = resource.joinpath(part)
            raw = resource.read_bytes()
            assert b"\r" not in raw
            assert raw == wheel.read(f"codex_plugin_scanner/guard/{resource_name}")
            parser = FriendlyArgumentParser(prog="guard")
            subs = parser.add_subparsers(dest="command")
            configure(subs)
            assert len(subs.choices) == command_count
            if kind == "current":
                status = native_runtime.native_runtime_status()
                assert status.identity is not None
                assert status.identity.path.resolve() == selected[0]
                result = native_runtime._run_native_process(
                    status.identity.path,
                    ("guard-cli-grammar", "--stdin"),
                    input_text=json.dumps({"schema": "guard.cli-grammar.v1", "group": group}),
                    timeout_seconds=10.0,
                    output_limit=65536,
                )
                assert result is not None
                operations = json.loads(raw)["operations"]
                direct = [
                    op["args"][0]["literal"]
                    for op in operations
                    if op.get("method") == "add_parser" and op.get("target") == "guard_subparsers"
                ]
                assert json.loads(result) == {
                    "schema": "guard.cli-grammar.v1",
                    "group": group,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "operations": len(operations),
                    "root_commands": direct,
                }
    assert _selected_identity(kind) == selected

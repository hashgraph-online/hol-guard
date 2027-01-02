"""The shared CLI grammar retains argument construction and hidden command semantics."""

from __future__ import annotations

import json
from importlib.resources import files

import pytest
from codex_plugin_scanner.argparse_utils import FriendlyArgumentParser
from codex_plugin_scanner.guard.cli.commands_parser_cloud import _configure_guard_cloud_parsers
from codex_plugin_scanner.guard.cli.commands_parser_local import _configure_guard_local_parsers
from codex_plugin_scanner.guard.cli.commands_parser_policy import _configure_guard_policy_parsers


def _group(configure):
    parser = FriendlyArgumentParser(prog="guard")
    commands = parser.add_subparsers(dest="command")
    configure(commands)
    return parser, commands


@pytest.mark.parametrize(
    ("name", "configure", "operations", "commands"),
    [
        ("cloud", _configure_guard_cloud_parsers, 268, 23),
        ("policy", _configure_guard_policy_parsers, 244, 8),
        ("local", _configure_guard_local_parsers, 308, 37),
    ],
)
def test_canonical_cli_contract_is_packaged(name, configure, operations, commands):
    resource = (
        files("codex_plugin_scanner.guard")
        .joinpath("contracts")
        .joinpath("data")
        .joinpath("cli")
        .joinpath(f"{name}.v1.json")
    )
    raw = resource.read_bytes()
    assert b"\r" not in raw
    grammar = json.loads(raw)
    assert grammar["schema"] == "guard.cli-grammar.v1"
    assert grammar["group"] == name
    assert len(grammar["operations"]) == operations
    _, subcommands = _group(configure)
    assert len(subcommands.choices) == commands


def test_cloud_and_policy_argument_constraints_are_preserved():
    _, cloud = _group(_configure_guard_cloud_parsers)
    connect = cloud.choices["connect"]
    assert connect.parse_args(["--headless", "--label", "fixture"]).headless is True
    with pytest.raises(SystemExit):
        connect.parse_args(["--cluster-inbox", "fixture", "--inbox-setup"])
    hidden = {action.dest for action in cloud._choices_actions}
    assert "daemon" not in hidden and "hook" not in hidden
    _, policy = _group(_configure_guard_policy_parsers)
    check = policy.choices["policy"]
    with pytest.raises(SystemExit):
        check.parse_args(["check", "fixture.yaml"])
    args = check.parse_args(["check", "fixture.yaml", "--command", "fixture"])
    assert args.command_text == "fixture"


def test_local_run_and_shim_defaults_are_preserved():
    _, local = _group(_configure_guard_local_parsers)
    run = local.choices["run"]
    parsed = run.parse_args(["codex", "--dry-run", "--arg", "fixture"])
    assert parsed.dry_run is True and parsed.passthrough_args == ["fixture"]
    shim = local.choices["run-shim"].parse_args(["codex", "fixture"])
    assert shim.dry_run is False and shim.passthrough_args == ["fixture"]


def test_single_component_traversable_compatibility(monkeypatch):
    """Python 3.10 Traversable.joinpath accepts one child, not *children."""
    from codex_plugin_scanner.guard.cli import command_grammar

    class SingleComponent:
        def __init__(self, resource):
            self.resource = resource

        def joinpath(self, child):
            assert "/" not in child
            return SingleComponent(self.resource.joinpath(child))

        def open(self, *args, **kwargs):
            return self.resource.open(*args, **kwargs)

    actual = files("codex_plugin_scanner.guard")
    monkeypatch.setattr(command_grammar, "files", lambda _: SingleComponent(actual))
    _, commands = _group(_configure_guard_cloud_parsers)
    assert len(commands.choices) == 23

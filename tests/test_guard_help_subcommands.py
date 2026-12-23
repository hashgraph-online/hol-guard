"""Every launcher subcommand prints its help without an approval."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from codex_plugin_scanner.guard.cli.commands_parser import add_guard_root_parser

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "rust/crates/guard-command/src/pretool/guard_diagnostics_help.rs"
# Started by a harness config, never typed by an agent.
INTERNAL_SUFFIX = "mcp-proxy"


def _names(constant: str) -> set[str]:
    source = SOURCE.read_text(encoding="utf-8")
    match = re.search(rf"const {constant}: &\[&str\] =\s*&\[(.*?)\];", source, re.DOTALL)
    assert match is not None, constant
    return set(re.findall(r'"([^"]+)"', match.group(1)))


def _subcommands() -> dict[str, argparse.ArgumentParser]:
    parser = argparse.ArgumentParser(prog="hol-guard")
    add_guard_root_parser(parser)
    actions = [action for action in parser._actions if isinstance(action, argparse._SubParsersAction)]
    return dict(actions[0].choices)


def test_every_launcher_subcommand_is_a_known_help_subject() -> None:
    known = _names("HELP_SUBCOMMANDS") | _names("HELP_ONLY_WHEN_FIRST")
    typed = {name for name in _subcommands() if not name.endswith(INTERNAL_SUFFIX)}

    assert typed - known == set()


def test_a_subcommand_that_runs_its_words_is_held_to_a_leading_help_flag() -> None:
    running = {
        name
        for name, parser in _subcommands().items()
        # A parser without its own help flag hands its words to a command that reads the flag itself.
        if parser.add_help and any(action.nargs == argparse.REMAINDER for action in parser._actions)
    }

    assert running == _names("HELP_ONLY_WHEN_FIRST")

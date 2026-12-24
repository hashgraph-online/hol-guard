"""Say what each required Rust test check compiles and which tests it runs.

The checks of one package share main's build of that package and split its
tests. ``test-<package>-<n>`` runs one share of the library's unit tests and
compiles nothing else. ``test-<package>-programs`` runs the rest: the
integration tests, and the few unit tests that start a built program. The two
filters are exact opposites, so together the checks run every test once.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

PACKAGES: Final = {
    "core": ("--workspace", "--exclude", "guard-command", "--exclude", "hol-guard-runtime"),
    "command": ("--package", "guard-command"),
    "runtime": ("--package", "hol-guard-runtime"),
}
EVERYTHING: Final = ("--all-targets",)
LIBRARY: Final = ("--lib",)
# Every target except the library's unit tests. No crate has a bench target.
PROGRAMS: Final = ("--bins", "--examples", "--test", "*")

COMMAND_LIBRARY_TESTS: Final = "kind(lib)"
# These library modules start the built runtime, so Cargo has to build it too.
RUNTIME_PROGRAM_MODULES: Final = (
    "contained_overlay_box",
    "contained_pin_check",
    "contained_workspace_sink::wrapper::entry_run_tests",
)
RUNTIME_LIBRARY_TESTS: Final = f"kind(lib) & !test(/^({'|'.join(RUNTIME_PROGRAM_MODULES)})::/)"


@dataclass(frozen=True)
class Selection:
    """One check: its package, the builds that compile its tests, and its share of them."""

    partition: str
    # Separate builds, in order. The last one names every target the check runs.
    builds: tuple[tuple[str, ...], ...]
    tests: str = ""
    share: str = ""

    def run_arguments(self, *, archived: bool) -> list[str]:
        """The nextest arguments that pick this check's tests; an archive already fixes the targets."""
        built = [] if archived else [*self.builds[-1], *PACKAGES[self.partition]]
        tests = ["--filterset", self.tests] if self.tests else []
        share = ["--partition", f"hash:{self.share}"] if self.share else []
        return [*built, *tests, *share]


# The runtime's library and its unit tests are the two largest compilations.
# Building the programs first keeps the two out of memory at the same time.
_PROGRAMS_FIRST: Final = (PROGRAMS, EVERYTHING)
SELECTIONS: Final = {
    "test-core": Selection("core", (EVERYTHING,)),
    **{f"test-command-{n}": Selection("command", (LIBRARY,), COMMAND_LIBRARY_TESTS, f"{n}/2") for n in (1, 2)},
    **{
        f"test-command-programs-{n}": Selection("command", (PROGRAMS,), f"!({COMMAND_LIBRARY_TESTS})", f"{n}/2")
        for n in (1, 2)
    },
    **{f"test-runtime-{n}": Selection("runtime", (LIBRARY,), RUNTIME_LIBRARY_TESTS, f"{n}/4") for n in (1, 2, 3, 4)},
    "test-runtime-programs": Selection("runtime", _PROGRAMS_FIRST, f"!({RUNTIME_LIBRARY_TESTS})"),
    # Main compiles whole packages under these names to save their state.
    "test-command": Selection("command", _PROGRAMS_FIRST),
    "test-runtime": Selection("runtime", _PROGRAMS_FIRST),
}


def selection(check: str) -> Selection:
    if check not in SELECTIONS:
        raise ValueError(f"unsupported workspace check: {check}")
    return SELECTIONS[check]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", required=True, help="workspace check to select tests for")
    parser.add_argument("--archived", action="store_true", help="the tests come from a finished archive")
    arguments = parser.parse_args(argv)
    try:
        chosen = selection(arguments.check)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 64
    print("\n".join(chosen.run_arguments(archived=arguments.archived)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

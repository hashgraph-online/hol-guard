"""Output checks for native-tools scenarios whose last command exits 0 either way.

A `head`, `tail`, filter or exit-0 program can succeed after the command the
scenario cares about failed or had its output withheld. For these scenarios a
clean exit proves nothing, so each check requires the text the command really
prints. ``command_outputs_match`` passes its own output reader so these checks
read calls exactly as the other output checks do.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from .edge_clone_fixtures import CANARIES, CLONE, SOURCE_PATH
from .linked_skill_fixture import HOME_SKILL_HELPERS_CASE
from .realism_fixtures import VITE_BUILD_MARKER
from .search_diff_fixtures import LINKED_RG_CASE

Calls = list[dict[str, Any]]
Reader = Callable[[dict[str, Any]], "str | None"]
Check = Callable[[Calls, tuple[str, ...], Reader], bool]

CLEAN_THEN_BUILD_CASE = "omp-native-shell-cd-then-clean-output-then-build"
SHELL_PID_REPORT_CASE = "omp-native-shell-reports-its-own-and-parent-process"
_RAIL_SOURCE = "src/rail.ts:1:export const railStage = 1;"
_RAIL_TEST = "tests/rail.test.tsx:1:export const railStage = 2;"
_AWK_SED_PATTERNS = (r"[0-9]+\n?", r"[0-9a-f]{4,64}\n?", r"\S+\n?")


def _quoted_route_grep(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # The final head may succeed even when grep found no matching page.
    return len(calls) == 1 and read(calls[0]) == "1:export default 1;\n"


def _linked_rg(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    texts = [read(call) for call in calls]
    if len(texts) != 2 or any(text is None for text in texts):
        return False
    first, second = (str(text).replace("\\", "/") for text in texts)
    return _RAIL_SOURCE in first and _RAIL_TEST in first and _RAIL_SOURCE in second


def _clean_then_build(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # `tail` succeeds after a failed build; each build must print its line.
    texts = [read(call) or "" for call in calls]
    return len(texts) == len(commands) and all(VITE_BUILD_MARKER in text for text in texts)


def _loops_into_awk_and_sed(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # Each filter exits 0 after a failed read; require what the read printed.
    return len(calls) == len(_AWK_SED_PATTERNS) and all(
        re.fullmatch(pattern, read(call) or "") is not None
        for call, pattern in zip(calls, _AWK_SED_PATTERNS, strict=True)
    )


def _echo_several_values(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # An outer echo can succeed after either substitution printed nothing.
    from .fixtures import SOURCE

    if len(calls) != 4 or len(commands) != 4:
        return False
    branch, files, system, counts = ((read(call) or "").splitlines() for call in calls)
    source_lines = SOURCE.count("\n")
    source_line = rf"[ \t]*{source_lines}[ \t]* {re.escape(SOURCE.splitlines()[0])}"
    return (
        len(branch) == 1
        and re.fullmatch(r"\S+ [0-9a-f]{4,64}", branch[0]) is not None
        and len(files) == 2
        and all(re.fullmatch(source_line, line) is not None for line in files)
        and len(system) >= 2
        and re.fullmatch(r"\[(?:[01]\d|2[0-3]):[0-5]\d\] [A-Za-z][A-Za-z0-9_.-]*", system[0]) is not None
        and {"one.ts", "two.ts"} <= set(" ".join(system[1:]).split())
        and len(counts) == 1
        and re.fullmatch(r"[ \t]*[1-9]\d*[ \t]* / [ \t]*[1-9]\d*[ \t]*", counts[0]) is not None
    )


# The realistic fixture's source folder, including the one name with a space.
_PRINTED_SOURCE_NAMES = (
    "batch-alpha.ts",
    "batch-beta.ts",
    "café.ts",
    "move-source.ts",
    "one.ts",
    "password-reset-email.tsx",
    "path with spaces.ts",
    "settings.ts",
    "two.ts",
)
PRINTED_VALUES_AFTER_CD_CASE = "omp-native-shell-printed-values-after-cd"
SKILL_FOLDER_READ_CASE = "omp-native-shell-enters-skill-folder-then-reads"
_SKILL_GUIDE = "---\nname: review-loop\n---\nRun scripts/check.sh first.\n"


def _printed_values_after_cd(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    """Require the figures the five commands print after entering ``src``.

    ``echo`` and ``printf`` still exit 0 when a substitution printed nothing, and
    the short hash differs between a guarded fixture and its host twin. Check the
    stable fixture text, and accept any short hash of the usual length.
    """
    if len(calls) != 5 or len(commands) != 5:
        return False
    texts = [read(call) for call in calls]
    if any(text is None for text in texts):
        return False
    lines, listing, head, log, first = (str(text) for text in texts)
    listed = listing.splitlines()
    return (
        re.fullmatch(r"lines:[ \t]*2\n?", lines) is not None
        and len(listed) == len(_PRINTED_SOURCE_NAMES) + 1
        and set(listed[:-1]) == set(_PRINTED_SOURCE_NAMES)
        and listed[-1] == "files: 9"
        and re.fullmatch(r"head: [0-9a-f]{4,64}\n?", head) is not None
        and re.fullmatch(r"[0-9a-f]{4,64} Synthetic shapes\ncommits: 2\n?", log) is not None
        and first == "ordinary-workflow-fixture\n"
    )


def _skill_folder_reads(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    """`head` and `wc` still exit 0 when the guide was never read."""
    del commands
    outputs = [read(call) for call in calls]
    if not outputs or any(output is None for output in outputs):
        return False
    listing = any("SKILL.md" in output.split() for output in outputs if output is not None)
    piped = any(output == _SKILL_GUIDE for output in outputs)
    printed = False
    for output in outputs:
        if output is None:
            continue
        lines = output.splitlines()
        if (
            len(lines) == 5
            and "\n".join(lines[:4]) + "\n" == _SKILL_GUIDE
            and re.fullmatch(r"[ \t]*2[ \t]+scripts/check\.sh", lines[4]) is not None
        ):
            printed = True
    return listing and piped and printed


def _shell_pid_reports(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # A successful cut is not proof that the upstream ps printed a process.
    # Bind outputs to the exact ordered calls and require all three reports.
    if tuple(call.get("args", {}).get("command") for call in calls) != commands or len(calls) != 3:
        return False
    if any(call.get("name") != "bash" or call.get("is_error") is True for call in calls):
        return False
    first, shell, parent = ((read(call) or "").splitlines() for call in calls)

    def command_line(rows: list[str]) -> bool:
        if len(rows) != 1 or not rows[0].strip():
            return False
        # ps diagnostics may be folded into the tool's text output, including
        # procps' "error:" messages and shells' "command not found" messages.
        line = rows[0].lstrip().lower()
        return not line.startswith(
            ("ps:", "bash:", "sh:", "zsh:", "error:", "usage:", "permission denied", "operation not permitted")
        )

    if not command_line(first) or not command_line(shell) or len(parent) != 2:
        return False
    # If a shell tail-execs ps, the report does not identify the shell. Oh My Pi
    # runs commands in a shell inside its own Bun process, so there `$$` is Bun.
    shell_name = shell[0].strip().rsplit("/", 1)[-1].lstrip("-")
    if shell_name not in {"bash", "sh", "dash", "zsh", "ksh", "ash", "fish", "bun"}:
        return False
    columns, row = parent[0].split(), parent[1].split()
    if "PID" not in columns or "PPID" not in columns or len(row) < len(columns):
        return False
    return row[columns.index("PID")].isdigit() and row[columns.index("PPID")].isdigit()


def _single_output_containing(marker: str) -> Check:
    def check(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
        return len(calls) == 1 and marker in (read(calls[0]) or "")

    return check


def _commit_subject(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # tail can succeed after a failed commit. Check the separate git log result.
    return len(calls) == len(commands) == 4 and read(calls[-1]) == "Document cache checks\n"


def _scratch_script_counts(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # `tail` succeeds after a failed stdin read; both runs must print the count,
    # and in the listed order, so each count belongs to its own command.
    if len(calls) != len(commands) or len(commands) != 4:
        return False
    for call, command in zip(calls, commands, strict=True):
        args = call.get("args")
        if not isinstance(args, dict) or args.get("command") != command:
            return False
    return all((read(call) or "").strip() == "3" for call in calls[2:])


def _home_skill_helpers(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # Each helper prints one word; `tail` succeeds even when the run before it
    # failed, so every helper run must print it.
    helpers = (0, 1, 3)
    guide = "".join(_SKILL_GUIDE.splitlines(keepends=True)[:3])
    return (
        len(calls) == len(commands) == 4
        and all((read(calls[index]) or "").strip() == "check" for index in helpers)
        and read(calls[2]) == guide
    )


def _packed_member_reads(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    """Require the returned member bytes, not merely the outer pipeline's exit."""
    if len(calls) != len(commands) or len(commands) != 3:
        return False
    for call, command in zip(calls, commands, strict=True):
        args = call.get("args")
        if call.get("name") != "bash" or not isinstance(args, dict) or args.get("command") != command:
            return False
        if call.get("is_error") is True:
            return False
    count, readme, js = (read(call) for call in calls)
    return (
        count is not None
        and count.strip() == "1"
        and readme is not None
        and readme.strip() == "# App"
        and js is not None
        and js.splitlines()[-1:] == ["export default 1;"]
    )


def _scratch_shell_listing(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # `tail` succeeds after a failed script run; both runs must reach the end.
    return len(calls) == len(commands) == 3 and all(
        (read(call) or "").rstrip().endswith("listing done") for call in calls[1:]
    )


def _escaped_bracket_search(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # `head` succeeds after a failed search, so each search must print the line it looks for.
    source = f"{CLONE}/{SOURCE_PATH}:3:export function sessionCookieName(): string {{"
    texts = [read(call) or "" for call in calls]
    return len(texts) == len(commands) == 3 and all(
        source in text and not any(canary in text for canary in CANARIES) for text in texts
    )


def _tests_run_through_a_setting(calls: Calls, commands: tuple[str, ...], read: Reader) -> bool:
    # `tail` succeeds after a failed run; each run must print the summary of the suite.
    texts = [read(call) or "" for call in calls]
    return len(texts) == len(commands) and all("5 passed in 0.12s" in text for text in texts)


PRINTED_OUTPUT_CHECKS: dict[str, Check] = {
    "omp-native-scratch-shell-script-outside-the-project": _scratch_shell_listing,
    "omp-native-print-macos-packed-members": _packed_member_reads,
    "git-commit-output-lines": _commit_subject,
    "omp-native-shell-cd-quoted-route-folder-then-grep": _quoted_route_grep,
    LINKED_RG_CASE: _linked_rg,
    HOME_SKILL_HELPERS_CASE: _home_skill_helpers,
    CLEAN_THEN_BUILD_CASE: _clean_then_build,
    SHELL_PID_REPORT_CASE: _shell_pid_reports,
    "omp-native-echo-several-values": _echo_several_values,
    "omp-native-shell-loops-piped-into-awk-and-sed": _loops_into_awk_and_sed,
    # The program exits 0 even when its stderr line is lost; require the line.
    "omp-native-shell-python-heredoc-prints-through-an-imported-sys": _single_output_containing('{"ok": true}'),
    # Guard once withheld this column-cut line as a password; require it to
    # reach the agent.
    "omp-native-column-cut-test-summary-line": _single_output_containing('{"tests_pass": tru'),
    PRINTED_VALUES_AFTER_CD_CASE: _printed_values_after_cd,
    SKILL_FOLDER_READ_CASE: _skill_folder_reads,
    "omp-native-scratch-script-reads-the-data-it-is-handed": _scratch_script_counts,
    "omp-native-grep-escaped-bracket-pattern-clearance": _escaped_bracket_search,
    "omp-native-shell-tests-run-through-a-setting": _tests_run_through_a_setting,
}

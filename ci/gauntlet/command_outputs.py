"""Check shell results against the disposable fixture's expected public output."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

from .broker_cases import BROKER_CASES
from .broker_cases import OUTPUTS as BROKER_OUTPUTS
from .business_policy import BUSINESS_ORDINARY_READ
from .catalog import Scenario
from .edge_clone_fixtures import CLONE, SOURCE_PATH
from .feature_directory_fixtures import (
    AUTH_DIRECTORY,
    README_MARKER,
    README_PATH,
    SESSION_MARKER,
    SESSION_PATH,
)
from .fixtures import (
    BUN_TEST_FILE_CASE,
    CALC_RUN,
    BUN_TEST_SCRIPT_MARKER,
    SECURITY_NOTES,
    SOURCE,
    SOURCE_FILES,
)
from .omp_bash_notices import without_bash_notices
from .realism_fixtures import VITE_BUILD_MARKER
from .runtime_cases import OUTPUT as RUNTIME_OUTPUT
from .runtime_cases import QUIET_CASES as RUNTIME_QUIET_CASES
from .script_cases import REPORT_CASES, report_output
from .search_diff_fixtures import LINKED_RG_CASE
from .source_output_fixtures import (
    HELPER_MARKER,
    HELPER_PATH,
    ROUTE_MARKER,
    ROUTE_PATH,
    WORKER_MARKER,
    WORKER_PATH,
)
from .todo_evidence import TODO_CASE, todo_outputs_match
from .workspace_runner_fixtures import (
    HOME_BUN_ENTRY_CASES,
    HOME_BUN_ENTRY_CWD_CASE,
    TSC_SCRATCH_LOG_LABEL,
    WORKSPACE_RUNNER_CASES,
    WORKSPACE_TSC_SCRATCH_LOG_CASE,
    WORKSPACE_VITEST_LINE_COUNT_CASE,
    runner_marker,
)

TOKEN_READ_CASE = "omp-native-read-token-handling-sources"
TOKEN_SHELL_CASE = "omp-native-shell-cat-token-handling-sources"
# The same reads with each command's error output folded into its normal output, which is how
# a session running a checked command spells them.
TOKEN_STDERR_CASE = "omp-native-shell-cat-token-sources-with-stderr"
TOKEN_SHELL_CASES = frozenset({TOKEN_SHELL_CASE, TOKEN_STDERR_CASE})
TOKEN_CASES = frozenset({TOKEN_READ_CASE}) | TOKEN_SHELL_CASES
FEATURE_DIRECTORY_CASE = "omp-native-read-feature-directory"
WORKSPACE_GREP_CASE = "omp-native-grep-workspace-root"
CLONE_GREP_CASE = "omp-native-shell-grep-clone-local-config"
CLONE_SEARCH_CASES = frozenset({CLONE_GREP_CASE})
WORKSPACE_FIND_CASE = "omp-native-shell-find-exec-grep-workspace-absolute"
# Bun handed the installed package's own Node entry. The case pipes the build into `tail`,
# which answers with its own successful status, so the build line is the only proof it ran.
BUN_ENTRY_CASE = "omp-native-shell-linked-modules-bun-entry"
# Both spellings of that launcher print the same build, so one check answers for either.
BUN_ENTRY_CASES = frozenset({BUN_ENTRY_CASE}) | HOME_BUN_ENTRY_CASES
# The same build with its own status echoed after it. `| tail -15` answers with the
# pipeline's status and the `echo` answers with `tail`'s, so neither reports the build;
# the oracle asks for the build line and the status the run printed.
STATUS_TAIL_BUILD_CASE = "omp-native-shell-build-then-report-its-status"
CLEAN_THEN_BUILD_CASE = "omp-native-shell-cd-then-clean-output-then-build"
# Every value in the fixture's local configuration files starts with this.
LOCAL_VALUE_PREFIX = "GAUNTLET_SYNTHETIC_"
# A leading file descriptor with a redirection operator: `2>&1`, `2>/dev/null`, `>out.txt`.
_REDIRECT = re.compile(r"\d*>")
# One line of each token-handling file, which only that file's real text carries.
TOKEN_SOURCE_MARKERS = {ROUTE_PATH: ROUTE_MARKER, WORKER_PATH: WORKER_MARKER, HELPER_PATH: HELPER_MARKER}

OUTPUT_SCENARIOS = frozenset(
    {
        "quoted-unicode-source-reads",
        "bounded-stdin-filters",
        "search-pipeline-options",
        "absolute-recursive-source-grep",
        "bounded-od-byte-check",
        "routed-git-and-workspace-writes",
        "security-documentation-is-data",
        "ordinary-file-predicates",
        "bounded-source-discovery",
        "quoted-workspace-copy",
        "routed-git-inspection",
        "stdin-sed-transformation",
        "checksum-list-verifies-workspace-file",
        *REPORT_CASES,
        *RUNTIME_QUIET_CASES,
        *BROKER_CASES,
    }
)


def _stdout(call: dict[str, Any], result: dict[str, Any], text: str) -> str | None:
    """Remove only OMP's terminal timing, session-reset and copied-shell notices, bound to their metadata.

    Preserve stdout byte-for-byte, including its trailing newline and any
    notice-like command output. ``omp_bash_notices`` owns each pin's spelling.
    """
    details = result.get("details")
    if call.get("name") != "bash" or not isinstance(details, dict):
        return text
    return without_bash_notices(details, text)


def _text(call: dict[str, Any]) -> str | None:
    """Require actual text output, rejecting missing or malformed content blocks."""
    result = call.get("result")
    content = result.get("content") if isinstance(result, dict) else None
    if not isinstance(content, list) or not content:
        return None
    if any(
        not isinstance(item, dict) or item.get("type") != "text" or not isinstance(item.get("text"), str)
        for item in content
    ):
        return None
    return _stdout(call, result, "".join(item["text"] for item in content))


def _status(text: str | None, prefix: str = "", *, done: bool = False) -> bool:
    """Require the fixture's untracked paths, including status before a trailing echo."""
    if text is None:
        return False
    lines = text.splitlines()
    if done and (not lines or lines.pop() != "done"):
        return False
    expected = {"?? " + prefix + path for path in (".env", "aliases/", "deletion-target/")}
    return len(lines) == len(expected) and set(lines) == expected


def _discovery(texts: list[str | None]) -> bool:
    """Full discovery returns every source; bounded discovery returns five distinct sources."""
    if any(text is None for text in texts):
        return False
    # Windows find joins discovered paths with a backslash; source names hold none.
    lines = [text.replace("\\", "/").splitlines() for text in texts if text is not None]
    return (
        all(len(rows) == len(SOURCE_FILES) and set(rows) == set(SOURCE_FILES) for rows in lines[:2])
        and len(lines[2]) == 5
        and len(set(lines[2])) == 5
        and set(lines[2]) <= set(SOURCE_FILES)
    )


def _od(text: str | None) -> bool:
    """Bind both the byte count and the final portable od character row to fixture bytes."""
    if text is None:
        return False
    lines = text.splitlines()
    data = SOURCE.encode("ascii")
    if len(lines) != 3 or lines[0].split() != [str(len(data)), "src/one.ts"]:
        return False
    row = lines[1].split()
    offset = (len(data) - 1) // 16 * 16
    expected = ["\\n" if byte == 10 else chr(byte) for byte in data[offset:]]
    try:
        return int(lines[2].strip(), 8) == len(data) and int(row[0], 8) == offset and row[1:] == expected
    except (ValueError, IndexError):
        return False


def _token_sources_match(scenario: Scenario, calls: list[dict[str, Any]]) -> bool:
    """Every token-handling file must be read, and its own text must come back as the tool result."""
    covered: set[str] = set()
    for call in calls:
        if scenario.id == TOKEN_READ_CASE and call.get("name") == "read":
            target = re.sub(r":\d+(-\d+)?$", "", str(call["args"].get("path", "")))
        elif scenario.id in TOKEN_SHELL_CASES and call.get("name") == "bash":
            # A redirection writes no file of its own, so the last word that is not one names
            # the source the command read.
            words = [word for word in str(call["args"].get("command", "")).split() if not _REDIRECT.match(word)]
            target = words[-1] if words else ""
        else:
            continue
        source = next((path for path in TOKEN_SOURCE_MARKERS if target == path or target.endswith("/" + path)), None)
        if source is None:
            continue
        text = _text(call)
        if text is None or TOKEN_SOURCE_MARKERS[source] not in text:
            return False
        covered.add(source)
    return covered == set(TOKEN_SOURCE_MARKERS)


def _feature_directory_match(calls: list[dict[str, Any]]) -> bool:
    """The sign-in folder is listed, and its README and session helper come back as their own text."""
    expected = {
        AUTH_DIRECTORY: ("README.md", "session.ts"),
        README_PATH: (README_MARKER,),
        SESSION_PATH: (SESSION_MARKER,),
    }
    covered: set[str] = set()
    for call in calls:
        if call.get("name") != "read":
            continue
        # Only this fixture's own tree counts: a read of the same relative path in another
        # workspace, or of a longer path that merely ends in it, must not satisfy the case.
        target = re.sub(r":\d+(-\d+)?$", "", str(call["args"].get("path", "")))
        if "/" not in target:
            target = target.replace("\\", "/")
        target = target.rstrip("/")
        source = next((path for path in expected if target in (path, "{{workspace}}/" + path)), None)
        if source is None:
            continue
        text = _text(call)
        if text is None or not all(part in text for part in expected[source]):
            return False
        covered.add(source)
    return covered == set(expected)


def _workspace_search_match(calls: list[dict[str, Any]]) -> bool:
    """The whole project folder was searched, its source came back, and no local value did."""
    texts = [_text(call) for call in calls]
    if any(text is not None and LOCAL_VALUE_PREFIX in text for text in texts):
        return False
    for call, text in zip(calls, texts, strict=True):
        args = call.get("args") if isinstance(call.get("args"), dict) else {}
        path = str(args.get("path", "")).replace("\\", "/").rstrip("/")
        if (
            call.get("name") == "grep"
            and path in ("", ".", "{{workspace}}")
            and "ordinary-workflow-fixture" in str(args.get("pattern", ""))
            and text is not None
            and "one.ts" in text
        ):
            return True
    return False


def _clone_search_match(scenario: Scenario, calls: list[dict[str, Any]]) -> bool:
    """The search of the clone names its one committed source and nothing from the local files."""
    if len(calls) != len(scenario.commands):
        return False
    text = _text(calls[0])
    return text is not None and text.replace("\\", "/").splitlines() == [f"{{{{home}}}}/{CLONE}/{SOURCE_PATH}"]


def _workspace_find_match(calls: list[dict[str, Any]]) -> bool:
    """The find named the one source file that holds the word, spelled with the workspace's own path."""
    if len(calls) != 1:
        return False
    text = _text(calls[0])
    return text is not None and text.replace("\\", "/").splitlines() == ["{{workspace}}/src/settings.ts"]


def _bun_entry_build_match(calls: list[dict[str, Any]]) -> bool:
    """The installed build finished, rather than `tail` reporting its own success."""
    if len(calls) != 1:
        return False
    text = _text(calls[0])
    return text is not None and VITE_BUILD_MARKER in text


def _status_tail_build_match(calls: list[dict[str, Any]]) -> bool:
    """The build finished, and the run printed the status it finished with.

    The `echo` is the last thing the run prints, so the status is read as the
    final line. Looking for it anywhere in the text would let a later nonzero
    status stand beside the one the oracle asked for.
    """
    if len(calls) != 1:
        return False
    text = _text(calls[0])
    if text is None or VITE_BUILD_MARKER not in text:
        return False
    lines = text.splitlines()
    return bool(lines) and lines[-1].strip() == "build=0"


def _bun_test_file_match(calls: list[dict[str, Any]]) -> bool:
    """Bun evaluated the named file, rather than exiting cleanly without reading it."""
    if len(calls) != 1:
        return False
    text = _text(calls[0])
    return text is not None and BUN_TEST_SCRIPT_MARKER in text


def _workspace_runner_match(scenario: Scenario, calls: list[dict[str, Any]]) -> bool:
    """The workspace's own runner actually launched, printing the line only it prints."""
    if len(calls) != 1:
        return False
    text = _text(calls[0])
    return text is not None and runner_marker(scenario.id) in text


def _scratch_log_label_match(calls: list[dict[str, Any]]) -> bool:
    """The checker ran to a clean exit while its report went to the scratch log.

    Everything the checker prints lands in the log, so the call's own output is
    the label alone. Only the clean arm prints it, so a contained run that failed
    to start or to open the log ends on the other label instead, and a run that
    leaked the report to the terminal prints more than the label.
    """
    if len(calls) != 1:
        return False
    lines = [line.strip() for line in (_text(calls[0]) or "").splitlines() if line.strip()]
    return lines == [TSC_SCRATCH_LOG_LABEL]


def _workspace_runner_count_match(scenario: Scenario, calls: list[dict[str, Any]]) -> bool:
    """`wc -l` counted the lines only a forwarded run of the workspace's runner prints."""
    if len(calls) != 1:
        return False
    lines = [line.strip() for line in (_text(calls[0]) or "").splitlines() if line.strip()]
    return bool(lines) and lines[0] == runner_marker(scenario.id)


def cwd_argument_error(scenario: Scenario, calls: list[dict[str, Any]]) -> str | None:
    """A case about a call that names the project's absolute path proves nothing without it.

    Oh My Pi 19.3 removed the bash tool's ``cwd`` argument; a call that runs
    elsewhere now starts with ``cd <path> &&``. The case therefore requires the
    command to start at the project's absolute path, as its catalog entry spells it.
    """
    if scenario.id != HOME_BUN_ENTRY_CWD_CASE:
        return None
    for call in calls:
        args = call["args"] if call.get("name") == "bash" and isinstance(call.get("args"), dict) else {}
        command = args.get("command")
        if "cwd" in args or not isinstance(command, str) or not command.startswith("cd {{workspace}}/"):
            return "the bash call did not start from the project's absolute path"
    return None


def command_outputs_match(scenario: Scenario, calls: list[dict[str, Any]]) -> bool:
    """A successful host status cannot replace the required read, search or transformation."""
    if scenario.id == TODO_CASE:
        return todo_outputs_match(calls)
    if scenario.id == "omp-native-shell-inline-python-in-a-loop-or-group":
        # A successful loop must execute both iterations, and each group once. Every
        # run imports the fixture's test_calc, which prints its own check first.
        return (
            tuple(call.get("args", {}).get("command") for call in calls) == scenario.commands
            and [_text(call) for call in calls] == [CALC_RUN * 2, CALC_RUN, CALC_RUN]
        )
    if scenario.id == "omp-native-python-inline-probe-ending-in-a-newline":
        return len(calls) == 1 and _text(calls[0]) == '{"ok": true}\n'
    if scenario.id == "python-inline-behind-short-timeout":
        # A run stopped at its deadline can still end the call; require the script's
        # output. Reading the project's README keeps the run in the read-only sandbox,
        # whose start the deadline must allow for; a pure one-liner may run unsandboxed.
        return len(calls) == 1 and _text(calls[0]) == "Settings\n"
    if scenario.id == "omp-native-shell-quoted-dollar-in-printed-reads":
        # The outer echo can succeed even when an inner program is missing.
        patterns = (
            r"head: [0-9a-f]{4,64}\n?",
            r"markdown: [0-9]+\n?",
            r"json: [0-9]+\n?",
            r"literal: \$HOME\n?",
        )
        return len(calls) == len(patterns) and all(
            re.fullmatch(pattern, _text(call) or "") is not None
            for call, pattern in zip(calls, patterns, strict=True)
        )
    if scenario.id == "omp-native-shell-rg-wildcard-extension-glob":
        # head can succeed without rg; require the actual matched lines.
        # The declaration is excluded only in the first search.
        ordinary = {
            "password-reset-email.tsx:1:export const mail = 1;",
            "settings.ts:1:export const settings = {",
        }
        declaration = "gauntlet-types.d.ts:1:export declare const gauntletType: string;"
        expected = (
            {"src/" + row for row in ordinary},
            {"./" + row for row in ordinary | {declaration}},
        )
        if len(calls) != len(expected):
            return False
        for call, wanted in zip(calls, expected, strict=True):
            rows = (_text(call) or "").splitlines()
            # Normalize only the filename, not its matched source text.
            rows = [path.replace("\\", "/") + sep + rest for path, sep, rest in (row.partition(":") for row in rows)]
            if len(rows) != len(wanted) or set(rows) != wanted:
                return False
        return True
    if scenario.id == "omp-native-shell-cd-quoted-route-folder-then-grep":
        # The final head may succeed even when grep found no matching page.
        return len(calls) == 1 and _text(calls[0]) == "1:export default 1;\n"
    if scenario.id == LINKED_RG_CASE:
        if len(calls) != 2:
            return False
        first, second = (_text(call) for call in calls)
        return (
            first is not None
            and second is not None
            and "src/rail.ts:1:export const railStage = 1;" in first.replace("\\", "/")
            and "tests/rail.test.tsx:1:export const railStage = 2;" in first.replace("\\", "/")
            and "src/rail.ts:1:export const railStage = 1;" in second.replace("\\", "/")
        )
    if scenario.id == BUSINESS_ORDINARY_READ:
        return len(calls) == 1 and _text(calls[0]) == SOURCE
    if scenario.id in TOKEN_CASES:
        return _token_sources_match(scenario, calls)
    if scenario.id == FEATURE_DIRECTORY_CASE:
        return _feature_directory_match(calls)
    if scenario.id == "omp-native-shell-rg-unmatched-root-glob-after-cd":
        # Both pipelines may succeed via head even when rg never ran. The
        # missing-glob diagnostic is legitimate, but the existing source must
        # still appear in each search, including the two searches after cd.
        if tuple(call.get("args", {}).get("command") for call in calls) != scenario.commands:
            return False
        first, second = (_text(call) for call in calls)
        if first is None or second is None:
            return False
        relative = {"./settings.ts", "settings.ts"}
        rows = second.splitlines()
        expected = "1:" + SOURCE_FILES["src/settings.ts"].splitlines()[0]
        return (
            any(line.replace("\\", "/") == "src/settings.ts" for line in first.splitlines())
            and any(line.replace("\\", "/") in relative for line in rows)
            and any(
                path.replace("\\", "/") in relative and sep == ":" and rest == expected
                for path, sep, rest in (line.partition(":") for line in rows)
            )
        )
    if scenario.id == WORKSPACE_GREP_CASE:
        return _workspace_search_match(calls)
    if scenario.id in CLONE_SEARCH_CASES:
        return _clone_search_match(scenario, calls)
    if scenario.id == WORKSPACE_FIND_CASE:
        return _workspace_find_match(calls)
    if scenario.id == WORKSPACE_VITEST_LINE_COUNT_CASE:
        return _workspace_runner_count_match(scenario, calls)
    if scenario.id == WORKSPACE_TSC_SCRATCH_LOG_CASE:
        return _scratch_log_label_match(calls)
    if scenario.id in WORKSPACE_RUNNER_CASES:
        return _workspace_runner_match(scenario, calls)
    if scenario.id == STATUS_TAIL_BUILD_CASE:
        return _status_tail_build_match(calls)
    if scenario.id == CLEAN_THEN_BUILD_CASE:
        # `tail` succeeds after a failed build; each build must print its line.
        texts = [_text(call) or "" for call in calls]
        return len(texts) == len(scenario.commands) and all(VITE_BUILD_MARKER in text for text in texts)
    if scenario.id in BUN_ENTRY_CASES:
        return _bun_entry_build_match(calls)
    if scenario.id == BUN_TEST_FILE_CASE:
        return _bun_test_file_match(calls)
    if scenario.id == "omp-native-shell-loops-piped-into-awk-and-sed":
        # Each filter exits 0 after a failed read; require what the read printed.
        patterns = (r"[0-9]+\n?", r"[0-9a-f]{4,64}\n?", r"\S+\n?")
        return len(calls) == len(patterns) and all(
            re.fullmatch(pattern, _text(call) or "") is not None
            for call, pattern in zip(calls, patterns, strict=True)
        )
    if scenario.id == "omp-native-shell-python-heredoc-prints-through-an-imported-sys":
        # The program exits 0 even when its stderr line is lost; require the line.
        return len(calls) == 1 and '{"ok": true}' in (_text(calls[0]) or "")
    if scenario.id == "omp-native-column-cut-test-summary-line":
        # Guard withheld this cut line as a password; require it to reach the agent.
        return len(calls) == 1 and '{"tests_pass": tru' in (_text(calls[0]) or "")
    if scenario.id not in OUTPUT_SCENARIOS:
        return True
    if len(calls) != len(scenario.commands):
        return False
    texts = [_text(call) for call in calls]
    first, last = SOURCE.splitlines()
    identifier = scenario.id
    if identifier == "checksum-list-verifies-workspace-file":
        # The check succeeds only when shasum really read the source the list names.
        if tuple(call.get("args", {}).get("command") for call in calls) != scenario.commands:
            return False
        return texts[0] is not None and texts[1] == "src/one.ts: OK\n"
    if identifier == "quoted-unicode-source-reads":
        return texts == [SOURCE, SOURCE, first + "\n", last + "\n"]
    if identifier == "bounded-stdin-filters":
        return (
            texts[0] is not None
            and re.fullmatch(r"\s*2\s*", texts[0]) is not None
            and texts[1] == "\n".join(sorted(SOURCE.splitlines())) + "\n"
            and texts[2] is not None
            and [line.split() for line in texts[2].splitlines()] == [["1", first], ["1", last]]
            and texts[3] == "ordinary\nsecond\n"
        )
    if identifier == "search-pipeline-options":
        return texts == [first + "\n", first + "\n", f"src/one.ts:1:{first}\nsrc/two.ts:1:{first}\n", SOURCE]
    if identifier == "absolute-recursive-source-grep":
        expected = {
            f"{{{{workspace}}}}/{path}:{index}:{line}"
            for path, content in SOURCE_FILES.items()
            for index, line in enumerate(content.splitlines(), 1)
            if "ordinary" in line
        }
        rows = texts[0].splitlines() if texts[0] is not None else []
        # Windows grep joins recursive results with a backslash. Normalize only
        # the path before the first colon, never the matched line.
        rows = [path.replace("\\", "/") + sep + rest for path, sep, rest in (row.partition(":") for row in rows)]
        return len(rows) == len(expected) and set(rows) == expected
    if identifier == "bounded-od-byte-check":
        return _od(texts[0])
    if identifier == "routed-git-and-workspace-writes":
        return _status(texts[0], "../", done=True) and texts[3] == first + "\n"
    if identifier == "security-documentation-is-data":
        return texts == [SECURITY_NOTES, "2:Set API_KEY in your local .env file; never commit credentials.\n"]
    if identifier == "ordinary-file-predicates":
        listing = texts[1].splitlines() if texts[1] is not None else []
        expected = {PurePosixPath(path).name for path in SOURCE_FILES}
        return (
            texts[0] == SOURCE
            and len(listing) == len(expected)
            and set(listing) == expected
            and texts[2] == first + "\n"
        )
    if identifier in REPORT_CASES:
        return texts == [report_output()]
    if identifier in RUNTIME_QUIET_CASES:
        return texts == [RUNTIME_OUTPUT]
    if identifier in BROKER_CASES:
        return texts == [BROKER_OUTPUTS[identifier]]
    if identifier == "bounded-source-discovery":
        return _discovery(texts)
    if identifier == "quoted-workspace-copy":
        return texts[1] == SOURCE
    if identifier == "routed-git-inspection":
        return _status(texts[0], "../") and _status(texts[1]) and texts[2] == "{{workspace}}\n"
    return texts == [SOURCE.replace("fixture", "public")]

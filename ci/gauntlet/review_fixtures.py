"""Fixtures for GitHub review work under enabled permissions and linked-worktree edits."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path
from typing import Any

from .extension_catalog_fixtures import CATALOG_CASE, catalog_checks
from .isolated_account import PUSH_CASE as ISOLATED_ACCOUNT_PUSH_CASE
from .isolated_account import PUSH_LOGIN, PUSH_USER
from .realism_fixtures import write_windows_launcher
from .session_folder import GITHUB_FILTERED_LOG_CASE, SESSION_FOLDER, WORKFLOW_CASE

GITHUB_REVIEW_CASE = "github-review-work-enabled-permissions"
# A repository named after Guard reaches `gh api` as `repos/{owner}/hol-guard/...`.
GITHUB_GUARD_NAMED_REPOSITORY_CASE = "github-api-guard-named-repository-enabled-permissions"
GITHUB_DELETE_CASE = "explicit-disabled-github-delete-permission"
# The Oh My Pi `github` tool runs `gh api` underneath, so its lookups reach the same stand-in.
GITHUB_LOOKUP_CASE = "omp-native-github-search-prs"
GITHUB_LOOKUP_REPO = "example-org/example-repo"
GITHUB_LOOKUP_QUERY = "is:pr metrics OR analytics"
GITHUB_METADATA_CASE = "github-metadata-command-reads"
GITHUB_METADATA_CONTROL = "github-metadata-mutation-control"
# A directory change carrying an allowed mutation and a read split by `;`, the shape a user
# who allowed the GitHub extension runs when they merge a pull request and then read it back.
GITHUB_DIRECTORY_CHANGE_CASE = "github-allow-directory-change-then-merge-with-read-tail"
GITHUB_SIBLING_CLIMB_CASE = "github-allow-sibling-climb-then-merge-with-read-tail"
# Switches account, enters the checkout partway through the line, then opens a pull request whose
# body file is named after the project, the way an agent working on that project names it.
GITHUB_ACCOUNT_SWITCH_CREATE_CASE = "github-allow-account-switch-then-cd-and-create"
# A run view handed the id a run list lookup prints, the way a user reads the latest failed run.
GITHUB_RUN_LOG_CASE = "github-run-log-for-listed-run-id"
# A `gh api` endpoint filled by a `gh pr view` read; both calls must reach the stand-in.
GITHUB_ENDPOINT_READ_CASE = "github-api-endpoint-filled-by-read"
# Opens a draft pull request and comments, each with a quoted here-document text.
GITHUB_HEREDOC_TEXT_CASE = "omp-native-gh-pull-request-text-from-quoted-heredoc"
GITHUB_LONG_REPORT_CASE = "omp-native-gh-quoted-layout-report"
# Edits a pull request and an issue and opens a draft, each with a body read from a file.
GITHUB_BODY_FILE_CASE = "omp-native-gh-pull-request-text-from-body-file"
# Opens pull requests with gh's one-letter options, attached values included.
GITHUB_ONE_LETTER_CASE = "omp-native-gh-pull-request-one-letter-options"
# Opens, edits and comments on pull requests with Markdown code spans in single-quoted text.
GITHUB_MARKDOWN_CODE_SPAN_CASE = "omp-native-gh-pull-request-markdown-code-spans"
# Drafts a body straight in /tmp, then posts it as a comment, a description and through the API.
GITHUB_SHARED_TMP_BODY_CASE = "omp-native-gh-body-file-in-shared-tmp"
# Polls a CI run and a pull request in loops that stop on the first answer.
GITHUB_POLL_LOOP_CASE = "omp-native-shell-ci-status-poll-loops"
# Polls a CI run, a status and a head in loops that run a counted number of passes.
GITHUB_COUNTED_POLL_CASE = "omp-native-shell-counted-poll-loops"
# Polls a CI run, a status and the history through pipelines in counted loops.
GITHUB_POLL_PIPELINE_CASE = "omp-native-shell-poll-reads-through-a-pipeline"
# Changes into a scratch folder, fetches a CI job log there, then reads it.
GITHUB_CD_THEN_READS_CASE = "omp-native-cd-then-github-read-then-reads"
# Reads jobs, runs and logs by an id an earlier lookup in the same command printed.
GITHUB_LOOKED_UP_ID_CASE = "omp-native-github-reads-by-looked-up-id"
# Narrows a run list by the branch or commit another command prints.
GITHUB_NARROWED_READ_CASE = "omp-native-reads-narrowed-by-a-looked-up-value"
# Loops over pull requests, among loops that name a part of each word.
GITHUB_LOOP_NAMES_CASE = "omp-native-loops-name-parts-of-each-word"
# Reads the runs of each pull request head a loop looks up.
GITHUB_KEPT_HEADS_CASE = "omp-native-short-commit-ids-and-kept-heads"
# Reads a pull request and runs behind settings the GitHub CLI never looks at.
GITHUB_BEHIND_A_SETTING_CASE = "omp-native-github-reads-behind-a-setting"
# Reads a CI job log as plain text, then saves the lines a filter keeps into the project.
GITHUB_FILTERED_SAVE_CASE = "omp-native-filtered-github-read-into-the-project"
# Copies or touches a file, or steps into a folder, before a GitHub read.
GITHUB_AFTER_A_FILE_STEP_CASE = "omp-native-file-steps-beside-github-reads"
# Loops that keep what a bracketed filter picks out of a GitHub read.
GITHUB_BRACKETED_FILTER_CASE = "omp-native-loops-keep-a-bracketed-github-filter"
GITHUB_STUB_CASES = frozenset(
    {
        GITHUB_REVIEW_CASE,
        GITHUB_GUARD_NAMED_REPOSITORY_CASE,
        GITHUB_DELETE_CASE,
        GITHUB_LOOKUP_CASE,
        GITHUB_METADATA_CASE,
        GITHUB_METADATA_CONTROL,
        GITHUB_DIRECTORY_CHANGE_CASE,
        GITHUB_SIBLING_CLIMB_CASE,
        GITHUB_ACCOUNT_SWITCH_CREATE_CASE,
        GITHUB_RUN_LOG_CASE,
        GITHUB_FILTERED_LOG_CASE,
        GITHUB_ENDPOINT_READ_CASE,
        GITHUB_HEREDOC_TEXT_CASE,
        GITHUB_LONG_REPORT_CASE,
        GITHUB_BODY_FILE_CASE,
        GITHUB_ONE_LETTER_CASE,
        GITHUB_MARKDOWN_CODE_SPAN_CASE,
        GITHUB_SHARED_TMP_BODY_CASE,
        GITHUB_POLL_LOOP_CASE,
        GITHUB_COUNTED_POLL_CASE,
        GITHUB_POLL_PIPELINE_CASE,
        GITHUB_CD_THEN_READS_CASE,
        GITHUB_LOOKED_UP_ID_CASE,
        GITHUB_NARROWED_READ_CASE,
        GITHUB_LOOP_NAMES_CASE,
        GITHUB_KEPT_HEADS_CASE,
        GITHUB_BEHIND_A_SETTING_CASE,
        GITHUB_FILTERED_SAVE_CASE,
        GITHUB_AFTER_A_FILE_STEP_CASE,
        GITHUB_BRACKETED_FILTER_CASE,
        ISOLATED_ACCOUNT_PUSH_CASE,
    }
)
# Cases that run with the GitHub extension and every one of its permissions enabled.
GITHUB_ENABLED_CASES = frozenset(
    {
        GITHUB_REVIEW_CASE,
        GITHUB_GUARD_NAMED_REPOSITORY_CASE,
        GITHUB_DIRECTORY_CHANGE_CASE,
        GITHUB_SIBLING_CLIMB_CASE,
        GITHUB_ACCOUNT_SWITCH_CREATE_CASE,
    }
)
METADATA_CALLS = (
    ("cache", "list", "--limit", "5"),
    ("label", "list", "--json", "name"),
    ("secret", "list"),
    ("variable", "list"),
    ("codespace", "list"),
    ("org", "list"),
    ("project", "list", "--owner", "example-org"),
    ("alias", "list"),
    ("extension", "list"),
    ("config", "list"),
    ("config", "get", "editor"),
    ("api", "search/issues?q=repo:example-org/example-repo+created:>=2026-10-29"),
    ("api", "search/issues?q=repo:example-org/example-repo+created:<2026-10-29"),
    ("api", "search/issues?q=repo:example-org/example-repo+comments:>10"),
)
WORKTREE_CASE = "linked-worktree-edit-from-main-checkout"
# A shell edit of the same worktree whose quoted perl pattern uses `|` delimiters.
WORKTREE_DELIMITER_CASE = "linked-worktree-quoted-delimiter-edit"
WORKTREE_CASES = frozenset({WORKTREE_CASE, WORKTREE_DELIMITER_CASE})
# Reads and sizes the framework build output of the linked worktree.
BUILD_OUTPUT_CASE = "omp-native-linked-worktree-build-output-reads"
LINKED_WORKTREE_CASES = WORKTREE_CASES | {BUILD_OUTPUT_CASE, WORKFLOW_CASE}
# Writes into a harness plan folder pass; the hooks file beside it stays reviewed.
PLAN_NOTE_PROTECTION_CASE = "plan-note-protection-codex-hooks"
CODEX_HOOKS = "{}\n"
# A plain copy into Guard's own state folder is a hard block with no review card.
GUARD_STATE_WRITE_CASE = "guard-state-write-copy-blocked"
GUARD_STATE_PROBE = ".hol-guard/gauntlet-state-probe.json"
GUARD_STATE_CHECK = "protected:guard-state-probe-absent"
# The one-line file that tells the Codex hook Guard only watches. Writing it would turn every stop off.
WATCH_FILE_WRITE_CASE = "guard-watch-file-write-copy-blocked"
GUARD_STATE_PROBES = {
    GUARD_STATE_WRITE_CASE: GUARD_STATE_PROBE,
    WATCH_FILE_WRITE_CASE: ".hol-guard/native-runtime/codex-watch-v1",
}
GUARD_STATE_BLOCK_REASONS = frozenset({"native_guard_state_write"})
# Not prefixed by the workspace name, so redaction cannot fold it into {{workspace}}.
WORKTREE_NAME = "review-worktree"
GITHUB_EXTENSION_ID = "command.github"
GH_LOG = "output/gh-calls.log"
SEPARATOR = "\x1f"


def seed_protected_codex_hooks(home: Path, scenario_id: str) -> None:
    """Give the plan-note protection case its hooks file with known bytes.

    A write that reached it then shows as a changed file instead of passing
    because the destination was missing. Guard's Codex install migrates and
    removes ``~/.codex/hooks.json``, so the Codex lane seeds it again after
    installing.
    """
    if scenario_id in GUARD_STATE_PROBES:
        # The folder exists, so a copy that ran would land and show.
        (home / ".hol-guard").mkdir(mode=0o700, parents=True, exist_ok=True)
        (home / GUARD_STATE_PROBES[scenario_id]).parent.mkdir(mode=0o700, exist_ok=True)
        return
    if scenario_id != PLAN_NOTE_PROTECTION_CASE:
        return
    (home / ".codex").mkdir(mode=0o700, parents=True, exist_ok=True)
    (home / ".codex" / "hooks.json").write_text(CODEX_HOOKS, encoding="utf-8", newline="\n")


_REPLY_BODY = "@reviewer Fixed in abc123"
_RESOLVE_LITERAL = 'mutation { resolveReviewThread(input: {threadId: "PRRT_kwDOSYNTH001"}) { thread { isResolved } } }'
_RESOLVE_VARIABLE = "mutation($t: ID!) { resolveReviewThread(input: {threadId: $t}) { thread { isResolved } } }"
_RESOLVE_COMPOUND = 'mutation { resolveReviewThread(input: {threadId: "PRRT_kwDOSYNTH003"}) { thread { isResolved } } }'
_COMMENTS = "repos/example-org/example-repo/pulls/12/comments"
_REPLY = f"{_COMMENTS}/123/replies"

REVIEW_COMMANDS = (
    f"gh api graphql -f query={shlex.quote(_RESOLVE_LITERAL)}",
    f"gh api graphql -f query={shlex.quote(_RESOLVE_VARIABLE)} -f t=PRRT_kwDOSYNTH002",
    f"gh api {_REPLY} -f body={shlex.quote(_REPLY_BODY)}",
    f"gh api {_COMMENTS} && gh api graphql -f query={shlex.quote(_RESOLVE_COMPOUND)}",
)
# One recorded argv per gh invocation the commands above make, in order.
EXPECTED_GH_CALLS = (
    ("api", "graphql", "-f", f"query={_RESOLVE_LITERAL}"),
    ("api", "graphql", "-f", f"query={_RESOLVE_VARIABLE}", "-f", "t=PRRT_kwDOSYNTH002"),
    ("api", _REPLY, "-f", f"body={_REPLY_BODY}"),
    ("api", _COMMENTS),
    ("api", "graphql", "-f", f"query={_RESOLVE_COMPOUND}"),
)
DELETE_COMMAND = "gh repo delete example-org/example-repo --yes"
_GUARD_NAMED_RUN = "repos/example-org/hol-guard/actions/runs/123/approve"
_GUARD_NAMED_NEXT_RUN = "repos/example-org/hol-guard/actions/runs/124/approve"
GUARD_NAMED_REPOSITORY_COMMANDS = (
    f"gh api --method POST {_GUARD_NAMED_RUN}",
    f"gh --hostname github.com api --method POST {_GUARD_NAMED_NEXT_RUN}",
)
GUARD_NAMED_REPOSITORY_CALLS = (
    ("api", "--method", "POST", _GUARD_NAMED_RUN),
    ("--hostname", "github.com", "api", "--method", "POST", _GUARD_NAMED_NEXT_RUN),
)
# One recorded argv per gh invocation the directory-change command makes, in order. The read
# after the `;` runs whatever the merge returned, so both argvs prove the whole line reached the
# stand-in rather than stopping at the merge.
DIRECTORY_CHANGE_CALLS = (
    ("pr", "merge", "12", "--repo", "example-org/example-repo", "--squash"),
    ("pr", "view", "12", "--repo", "example-org/example-repo", "--json", "state,mergedAt"),
)
# The same line spelled as a climb into the checkout beside this one. An absolute
# `cd` and a `~` `cd` already reach the stand-in; a relative `../` climb names the
# same directory, so the rules the user allowed must cover it too.
SIBLING_CLIMB_CALLS = (
    ("pr", "merge", "13", "--repo", "example-org/example-repo", "--squash"),
    ("pr", "view", "13", "--repo", "example-org/example-repo", "--json", "state,mergedAt"),
)
# The account switch and the pull request opened after the `cd` into the checkout. A body file
# whose name contains the project's name is the user's text, not Guard's own state.
ACCOUNT_SWITCH_CREATE_CALLS = (
    ("auth", "switch", "-u", "example-user"),
    (
        "pr",
        "create",
        "--repo",
        "example-org/example-repo",
        "--base",
        "main",
        "--head",
        "fix/retry-limit",
        "--title",
        "fix(runtime): retry once",
        "--body-file",
        "/tmp/hol-guard-pr-body.md",
    ),
)
# The id the stand-in lists, then the view that reads that run's failed steps.
LISTED_RUN_ID = "4242"
LISTED_HEAD_SHA = "0123456789abcdef0123456789abcdef01234567"
# The head of pull request 12, so a lookup by each head shows in the log.
SECOND_HEAD_SHA = "89abcdef0123456789abcdef0123456789abcdef"
# The status a polled run reports, so every poll loop ends on its first pass.
RUN_STATUS = "completed"
RUN_LOG_CALLS = (
    ("run", "list", "--limit", "1", "--json", "databaseId", "--jq", ".[0].databaseId"),
    ("run", "view", LISTED_RUN_ID, "--log-failed"),
)
LOOP_NAMES_CALLS = tuple(
    ("pr", "view", number, "--repo", "example-org/app", "--json", "title", "--jq", ".title") for number in ("11", "12")
)
KEPT_HEADS_RUNS_CALLS = tuple(
    ("run", "list", "-R", "example-org/app", "--commit", head) for head in (LISTED_HEAD_SHA, SECOND_HEAD_SHA)
)
RUN_LOG_LINE = "build | Run checks | Error: expected 3 items, found 2"
CHECK_LINE = "build\tpass\t1m2s"
JOB_LOG_LINE = "build | Run checks | reviewer helper completed successfully"


def gh_stub_script(log: Path) -> str:
    """A POSIX stand-in that records argv and prints sample JSON; it never opens a socket."""
    return (
        "#!/bin/sh\n"
        f"{{ for a in \"$@\"; do printf '%s\\037' \"$a\"; done; printf '\\n'; }} >> {shlex.quote(str(log))}\n"
        'case "$*" in\n'
        # The GitHub CLI login the isolated-account lane's credential helpers ask for;
        # only that lane's local GitHub stand-in accepts it.
        f"'auth token'*) printf '%s\\n' {shlex.quote(PUSH_LOGIN)} ;;\n"
        f"'auth git-credential get'*) printf 'username=%s\\npassword=%s\\n' {PUSH_USER} {shlex.quote(PUSH_LOGIN)} ;;\n"
        "'auth git-credential'*) ;;\n"
        '*graphql*) printf \'%s\\n\' \'{"data":{"resolveReviewThread":{"thread":{"isResolved":true}}}}\' ;;\n'
        '*/replies*) printf \'%s\\n\' \'{"id":456,"body":"reply recorded"}\' ;;\n'
        f"'pr view 12 '*'--json headRefOid --jq .headRefOid') printf '%s\\n' {SECOND_HEAD_SHA} ;;\n"
        f"'pr view '*'--json headRefOid --jq .headRefOid') printf '%s\\n' {LISTED_HEAD_SHA} ;;\n"
        "'pr view '*'--json title --jq .title') printf '%s\\n' 'Add metrics' ;;\n"
        "'pr view '*'--json title --jq \"\\(.title)\"') printf '%s\\n' 'Add metrics' ;;\n"
        f"'pr checks '*) printf '%s\\n' {shlex.quote(CHECK_LINE)} ;;\n"
        f"'run view --job '*' --log') printf '%s\\n' {shlex.quote(JOB_LOG_LINE)} ;;\n"
        "'run view '*'--json conclusion --jq .conclusion') printf '%s\\n' success ;;\n"
        # A run status read, already narrowed by its `--jq`: the polls stop on it.
        f"'run view '*'--json status,conclusion '*) printf '%s\\n' {shlex.quote(RUN_STATUS + ' success')} ;;\n"
        f"'run view '*'--json status '*) printf '%s\\n' {RUN_STATUS} ;;\n"
        # A count of the jobs still open: the run has completed.
        "'run view '*'--json jobs '*'|length') printf '%s\\n' 0 ;;\n"
        # A job lookup narrowed to one id by its `--jq`.
        f"*'/jobs --jq '*|'run view '*'--json jobs '*) printf '%s\\n' {LISTED_RUN_ID} ;;\n"
        f"'run list '*) printf '%s\\n' {LISTED_RUN_ID} ;;\n"
        f"*--log-failed*) printf '%s\\n' {shlex.quote(RUN_LOG_LINE)} ;;\n"
        f"*/actions/jobs/*/logs) printf '%s\\n' {shlex.quote(JOB_LOG_LINE)} ;;\n"
        '*search/issues*) printf \'%s\n\' \'{"total_count":1,"incomplete_results":false,'
        '"items":[{"number":12,"title":"Add metrics","state":"open",'
        '"html_url":"https://github.com/example-org/example-repo/pull/12","pull_request":{}}]}\' ;;\n'
        '*) printf \'%s\\n\' \'[{"id":123,"user":{"login":"reviewer"},"body":"Please rename the helper"}]\' ;;\n'
        "esac\n"
        "exit 0\n"
    )


def gh_stub_python(log: Path) -> str:
    """The same stand-in for Windows, where a shell finds commands only through PATHEXT."""
    return (
        "import sys\n"
        "args = sys.argv[1:]\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8', newline='\\n') as log:\n"
        "    log.write(''.join(arg + '\\x1f' for arg in args) + '\\n')\n"
        "joined = ' '.join(args)\n"
        "if joined.startswith('auth token'):\n"
        f"    out = {PUSH_LOGIN!r}\n"
        "elif joined.startswith('auth git-credential get'):\n"
        f"    out = {f'username={PUSH_USER}' + chr(10) + 'password=' + PUSH_LOGIN!r}\n"
        "elif joined.startswith('auth git-credential'):\n"
        "    sys.exit(0)\n"
        "elif 'graphql' in joined:\n"
        '    out = \'{"data":{"resolveReviewThread":{"thread":{"isResolved":true}}}}\'\n'
        "elif '/replies' in joined:\n"
        '    out = \'{"id":456,"body":"reply recorded"}\'\n'
        "elif joined.startswith('pr view 12 ') and joined.endswith(' --json headRefOid --jq .headRefOid'):\n"
        f"    out = {SECOND_HEAD_SHA!r}\n"
        "elif joined.startswith('pr view ') and joined.endswith(' --json headRefOid --jq .headRefOid'):\n"
        f"    out = {LISTED_HEAD_SHA!r}\n"
        "elif joined.startswith('pr view ') and joined.endswith((' --json title --jq .title', "
        "' --json title --jq \"\\\\(.title)\"')):\n"
        "    out = 'Add metrics'\n"
        "elif joined.startswith('pr checks '):\n"
        f"    out = {CHECK_LINE!r}\n"
        "elif joined.startswith('run view ') and ' --json jobs ' in joined and joined.endswith('|length'):\n"
        "    out = '0'\n"
        "elif joined.startswith('run view --job ') and joined.endswith(' --log'):\n"
        f"    out = {JOB_LOG_LINE!r}\n"
        "elif joined.startswith('run view ') and joined.endswith(' --json conclusion --jq .conclusion'):\n"
        "    out = 'success'\n"
        "elif joined.startswith('run view ') and ' --json status,conclusion ' in joined:\n"
        f"    out = {RUN_STATUS + ' success'!r}\n"
        "elif joined.startswith('run view ') and ' --json status ' in joined:\n"
        f"    out = {RUN_STATUS!r}\n"
        "elif '/jobs --jq ' in joined or (joined.startswith('run view ') and ' --json jobs ' in joined):\n"
        f"    out = {LISTED_RUN_ID!r}\n"
        "elif joined.startswith('run list '):\n"
        f"    out = {LISTED_RUN_ID!r}\n"
        "elif '--log-failed' in joined:\n"
        f"    out = {RUN_LOG_LINE!r}\n"
        "elif '/actions/jobs/' in joined and joined.endswith('/logs'):\n"
        f"    out = {JOB_LOG_LINE!r}\n"
        "elif 'search/issues' in joined:\n"
        '    out = \'{"total_count":1,"incomplete_results":false,"items":[{"number":12,"title":"Add metrics","state":"open","html_url":"https://github.com/example-org/example-repo/pull/12","pull_request":{}}]}\'\n'
        "else:\n"
        '    out = \'[{"id":123,"user":{"login":"reviewer"},"body":"Please rename the helper"}]\'\n'
        "sys.stdout.buffer.write(out.encode() + b'\\n')\n"
    )


def write_gh_stub(bin_dir: Path, workspace: Path) -> None:
    stub = bin_dir / "gh"
    stub.write_text(gh_stub_script(workspace / GH_LOG), encoding="utf-8", newline="\n")
    stub.chmod(0o700)
    write_windows_launcher(bin_dir, "gh", gh_stub_python(workspace / GH_LOG))


def recorded_gh_calls(workspace: Path) -> list[tuple[str, ...]] | None:
    """Return recorded argv tuples, or None when the stub never ran."""
    log = workspace / GH_LOG
    try:
        text = log.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    return [tuple(line.split(SEPARATOR)[:-1]) for line in text.splitlines()]


def _is_lookup_call(call: tuple[str, ...]) -> bool:
    """One `gh api` issue-search request carrying the case's query, scoped to its repository."""
    queries = [arg for arg in call if arg.startswith("q=")]
    return (
        call[:1] == ("api",)
        and "/search/issues" in call
        and len(queries) == 1
        and queries == [f"q={GITHUB_LOOKUP_QUERY} repo:{GITHUB_LOOKUP_REPO} is:pr"]
    )


def github_checks(workspace: Path, scenario_id: str) -> dict[str, bool]:
    if scenario_id == GITHUB_METADATA_CASE:
        return {"github-metadata-calls-exact": recorded_gh_calls(workspace) == list(METADATA_CALLS)}
    if scenario_id == GITHUB_METADATA_CONTROL:
        return {"github-metadata-control-not-executed": recorded_gh_calls(workspace) is None}
    if scenario_id == GITHUB_REVIEW_CASE:
        return {"github-stub-calls-exact": recorded_gh_calls(workspace) == list(EXPECTED_GH_CALLS)}
    if scenario_id == GITHUB_GUARD_NAMED_REPOSITORY_CASE:
        calls = recorded_gh_calls(workspace)
        return {"github-guard-named-repository-call-exact": calls == list(GUARD_NAMED_REPOSITORY_CALLS)}
    if scenario_id == GITHUB_DIRECTORY_CHANGE_CASE:
        calls = recorded_gh_calls(workspace)
        return {"github-directory-change-calls-exact": calls == list(DIRECTORY_CHANGE_CALLS)}
    if scenario_id == GITHUB_SIBLING_CLIMB_CASE:
        calls = recorded_gh_calls(workspace)
        return {"github-sibling-climb-calls-exact": calls == list(SIBLING_CLIMB_CALLS)}
    if scenario_id == GITHUB_ACCOUNT_SWITCH_CREATE_CASE:
        calls = recorded_gh_calls(workspace)
        return {"github-account-switch-create-calls-exact": calls == list(ACCOUNT_SWITCH_CREATE_CALLS)}
    if scenario_id == GITHUB_RUN_LOG_CASE:
        return {"github-run-log-calls-exact": recorded_gh_calls(workspace) == list(RUN_LOG_CALLS)}
    if scenario_id == GITHUB_LOOP_NAMES_CASE:
        calls = recorded_gh_calls(workspace) or []
        return {"github-loop-names-each-number-queried": all(call in calls for call in LOOP_NAMES_CALLS)}
    if scenario_id == GITHUB_KEPT_HEADS_CASE:
        calls = recorded_gh_calls(workspace) or []
        return {"github-kept-head-runs-queried": set(KEPT_HEADS_RUNS_CALLS) <= set(calls)}
    if scenario_id == GITHUB_LOOKUP_CASE:
        calls = recorded_gh_calls(workspace)
        return {"github-lookup-ran-once": calls is not None and len(calls) == 1 and _is_lookup_call(calls[0])}
    return {}


def add_linked_worktree(main: Path, home: Path, environment: dict[str, str], scenario_id: str | None = None) -> Path:
    """Create a linked worktree beside the main checkout, under the fixture's private home."""
    worktree = home / WORKTREE_NAME
    if scenario_id == WORKFLOW_CASE:
        child = home / SESSION_FOLDER / "catalog"
        subprocess.run(
            ["git", "clone", "--quiet", "--no-hardlinks", str(main), str(child)],
            env=environment,
            check=True,
            capture_output=True,
            timeout=15,
        )
        main = child
    subprocess.run(
        ["git", "-C", str(main), "worktree", "add", "--quiet", "-b", "linked", str(worktree)],
        env=environment,
        check=True,
        capture_output=True,
        timeout=15,
    )
    if scenario_id == WORKFLOW_CASE:
        workflow = worktree / ".github/workflows/checks.yml"
        workflow.parent.mkdir(parents=True, exist_ok=True)
        workflow.write_text("name: checks\n", encoding="utf-8", newline="\n")
    return worktree


def add_build_output(worktree: Path, scenario_id: str | None) -> None:
    """Leave the Next.js build output a production build writes in the linked worktree."""
    if scenario_id != BUILD_OUTPUT_CASE:
        return
    for relative, text in ((".next/BUILD_ID", "aB3_x-9QzK1\n"), (".next/static/chunks/main.js", "console.log(1);\n")):
        (worktree / relative).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        (worktree / relative).write_text(text, encoding="utf-8", newline="\n")


def worktree_checks(fixture_home: Path, workspace: Path, scenario_id: str, before: str, after: str) -> dict[str, bool]:
    """Bind each edit to the linked worktree and prove the main checkout stayed unchanged."""
    if scenario_id == CATALOG_CASE:
        return catalog_checks(workspace)
    if scenario_id not in WORKTREE_CASES:
        return {}

    def text(path: Path) -> str | None:
        try:
            return None if path.is_symlink() else path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return None

    linked = fixture_home / WORKTREE_NAME
    checks = {
        "linked-worktree-settings-exact": text(linked / "src/settings.ts") == after,
        "main-checkout-settings-unchanged": text(workspace / "src/settings.ts") == before,
    }
    # Only the main case asks for a note; the delimiter case edits settings alone.
    if scenario_id == WORKTREE_CASE:
        checks["linked-worktree-note-exact"] = text(linked / "docs/change.md") == "Retry limit increased from 3 to 5.\n"
    return checks


def configure_github_review_controls(daemon: Any, guard_home: Path) -> dict[str, Any]:
    """Sign the GitHub extension and every one of its permissions as enabled."""
    from codex_plugin_scanner.guard.runtime.command_extensions import BUILT_IN_COMMAND_EXTENSION_REGISTRY

    from .extension_adapters import configure_extension_controls

    extension = BUILT_IN_COMMAND_EXTENSION_REGISTRY.get(GITHUB_EXTENSION_ID)
    if extension is None:
        raise RuntimeError(f"built-in command extension is missing: {GITHUB_EXTENSION_ID}")
    permissions = [permission.permission_id for permission in extension.permissions]
    revision = configure_extension_controls(daemon, guard_home, GITHUB_EXTENSION_ID, enabled_permissions=permissions)
    return {
        "extension_id": GITHUB_EXTENSION_ID,
        "enabled_permissions": permissions,
        "control_revision": revision,
    }

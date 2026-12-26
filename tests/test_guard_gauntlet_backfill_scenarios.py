"""The live cases added for earlier false-positive fixes run cleanly on the fixture.

Each case asks the agent to run its listed commands and report what they
printed. A command that exits non-zero reads to the oracle as a host tool
failure with no Guard deny, so a case whose command cannot succeed on the
fixture could never pass on any build.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from ci.gauntlet.backfill_fixtures import (
    ESCAPED_RUNBOOK_BRANCH,
    ESCAPED_RUNBOOK_CASE,
    TOOL_CHECKOUTS,
    WORKTREE_CONFIG_CASE,
)
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.fixtures import create_fixture, scratch_checkout
from ci.gauntlet.nested_package_fixtures import NESTED_PACKAGE_CASES
from ci.gauntlet.review_fixtures import recorded_gh_calls

SCENARIOS = {scenario.id: scenario for scenario in load_catalog()}
BACKFILLED_CASES = (
    "omp-native-print-release-archive-members",
    "omp-native-jq-long-fallback-chains",
    "omp-native-jq-parameter-definitions",
    "omp-native-shell-report-looked-up-process",
    "omp-native-git-stage-then-status-trailing-report",
    "omp-native-git-commit-message-credential-word",
    "omp-native-sed-counted-print-range-sibling-file",
    "omp-native-read-sibling-published-github-files",
    "omp-native-shell-loops-over-a-folder-variable",
    "omp-native-shell-enters-skill-folder-then-reads",
    "omp-native-shell-reports-a-kept-exit-status",
    "omp-native-ls-long-listing-of-shared-temp-patterns",
    "omp-native-ls-missing-name-in-sibling-hidden-folder",
    "omp-native-missing-file-fallback-then-cd-subfolder-status",
    "omp-native-route-folder-bracket-name-reads",
    "omp-native-git-worktree-prune-then-list",
    "omp-native-shell-label-then-stdin-size",
    "omp-native-find-files-newer-than-date",
    "omp-native-find-print0-xargs-grep",
    "omp-native-shell-brace-sequence-loops",
    "omp-native-shell-seq-count-loops",
    "omp-native-shell-replaces-words-in-named-values",
    "omp-native-shell-reports-its-own-and-parent-process",
    "omp-native-shell-quoted-path-slug",
    "omp-native-shell-loop-trims-each-word",
    "omp-native-shell-arithmetic-over-counts",
    "omp-native-shell-cd-then-long-read-loops",
    "omp-native-guard-subcommand-help-reads",
    "omp-native-shell-cd-then-brace-list-reads",
    "omp-native-shell-compare-captured-output",
    "omp-native-shell-status-word-reads",
    "omp-native-shell-cd-then-git-reads-of-a-named-file",
    "omp-native-shell-grouped-wait-loops",
    "omp-native-shell-clock-poll-loops",
    "omp-native-shell-default-operand-single-quotes",
    "omp-native-shell-counted-poll-loops",
    "omp-native-shell-counted-polls-read-after-the-loop",
    "omp-native-shell-quoted-dollar-in-printed-reads",
    "omp-native-shell-poll-reads-through-a-pipeline",
    "omp-native-shell-clock-compares-and-branches",
    "omp-native-shell-interpreter-version-substitutions",
    "omp-native-cd-folder-grep-unmatched-glob",
    "omp-native-null-standard-input-reads",
    "omp-native-github-reads-by-looked-up-id",
    "omp-native-echo-several-values",
    "omp-native-read-a-file-a-search-listed",
    "omp-native-redirect-spellings",
    "omp-native-git-route-read-after-cd",
    "omp-native-git-route-back-after-cd",
    "omp-native-reads-narrowed-by-a-looked-up-value",
    "omp-native-tool-version-banners",
    "omp-native-shell-listed-names-to-readers",
    "omp-native-shell-lookup-output-as-file-names",
    "omp-native-shell-tool-named-variables",
    "omp-native-shell-author-named-variables",
    "omp-native-shell-cd-then-clean-output-then-build",
    "omp-native-shell-printed-values-after-cd",
    "omp-native-shell-assigned-git-log-format-reads",
    "omp-native-shell-reads-of-looked-up-commits",
    "omp-native-shell-counted-poll-after-a-list",
    "omp-native-shell-compared-spaced-literal-reads",
    "omp-native-shell-polls-that-leave-through-exit",
    "omp-native-shell-loops-piped-into-awk-and-sed",
    "omp-native-read-setup-guide-with-described-credential-placeholders",
    "omp-native-read-failed-test-log-with-number-tokens",
    "omp-native-search-sibling-sources-by-name-pattern",
    "omp-native-shell-loop-and-chain-captures-reassigned",
    "omp-native-shell-loops-over-a-pattern-read-through-redirects",
    "omp-native-shell-loops-over-a-folder-pattern-among-other-steps",
    "omp-native-shell-lists-sibling-notes-without-a-file-type-test",
    "omp-native-shell-lists-web-project-past-installed-packages",
    "omp-native-print-macos-packed-members",
    "omp-native-shell-reads-sibling-notes-one-folder-down",
    "omp-native-shell-labelled-counts-beside-quiet-reads-and-plain-variables",
    "omp-native-shell-glob-over-spaced-and-accented-names",
    "omp-native-shell-grok-memory-note-searches",
    "omp-native-grep-recursive-screens-folder-with-capture",
    "omp-native-report-script-pass-names-output",
    "omp-native-grep-vault-tool-program-folders",
    "omp-native-grep-path-globs-beside-an-env-file",
    "python-heredoc-accented-text-in-strings-and-comments",
    "omp-native-rg-system-header-tree",
    "omp-native-cat-hidden-project-script-in-sibling-checkout",
    "omp-native-run-report-script-from-sibling-tools-checkout",
    "omp-native-read-committed-files-of-home-tool-checkouts",
    "omp-native-grep-recursive-committed-design-dot-folder",
    "omp-native-grep-and-read-committed-hidden-folders",
    "omp-native-grep-recursive-project-config-folder",
    "omp-native-read-source-files-named-for-credentials",
    "omp-native-prints-source-with-placeholder-and-label-text",
    "omp-native-prints-route-auth-codes-and-a-link-redaction-check",
    "omp-native-prints-helpers-with-typed-credential-parameters",
    "omp-native-prints-code-that-names-credentials",
    "omp-native-uniq-skip-fields-and-groups",
    "omp-native-list-release-archive-members",
    "omp-native-shell-plan-folder-notes",
    "omp-native-git-worktree-add-then-read-new-checkout",
)


def _run(command: str, workspace: Path, home: Path, stub_dir: Path | None = None) -> subprocess.CompletedProcess[str]:
    path = os.environ.get("PATH", "")
    environment = {
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        # Match the live host. Without a locale, macOS wc prints accented names as single-byte text.
        "LANG": "C.UTF-8",
        "PATH": f"{stub_dir}{os.pathsep}{path}" if stub_dir else path,
    }
    if native := os.environ.get("HOL_GUARD_NATIVE_BINARY"):
        # `hol-guard <verb> --help` is answered by the native runtime this lane was built with.
        # The launcher reads the override only in `force` mode. The shared fixture picks `auto`
        # outside the regression lane, so the case names the mode itself.
        environment["HOL_GUARD_NATIVE_BINARY"] = native
        environment["HOL_GUARD_NATIVE"] = "force"
    return subprocess.run(
        ["bash", "-c", command], cwd=workspace, env=environment, capture_output=True, text=True, timeout=60
    )


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("rg") is None or shutil.which("bash") is None,
    reason="needs bash and ripgrep",
)
@pytest.mark.parametrize("scenario_id", BACKFILLED_CASES)
def test_every_listed_command_exits_cleanly(tmp_path: Path, scenario_id: str) -> None:
    if scenario_id == "omp-native-guard-subcommand-help-reads" and not os.environ.get("HOL_GUARD_NATIVE_BINARY"):
        pytest.skip("needs a lane that built the native runtime")
    # A space in the fixture path checks the quoting the live runner applies.
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    scenario = SCENARIOS[scenario_id].render(
        {
            "home": str(fixture.home),
            "workspace": str(fixture.workspace),
            "root": str(fixture.root),
            "scratch": str(scratch_checkout(fixture.root)),
        }
    )
    if any("pgrep" in command for command in scenario.commands):
        for program in ("pgrep", "ps"):
            if shutil.which(program) is None:
                pytest.skip(f"needs {program}")
    # A case that polls GitHub reads the fixture's recording `gh` stand-in, as
    # the live runner's PATH does, and must reach it.
    calls_gh = any("gh " in command for command in scenario.commands)
    stub_dir = fixture.root / "bin" if calls_gh else None
    expected_outputs: list[str] | None = None
    if scenario_id == "omp-native-shell-quoted-dollar-in-printed-reads":
        for program in ("git", "awk", "grep"):
            assert shutil.which(program) is not None, f"missing required program: {program}"
        revision = _run("git rev-parse --short HEAD", fixture.workspace, fixture.home)
        tracked = _run("git ls-files", fixture.workspace, fixture.home)
        assert revision.returncode == tracked.returncode == 0
        paths = tracked.stdout.splitlines()
        expected_outputs = [
            f"head: {revision.stdout.strip()}",
            f"markdown: {sum(path.endswith('.md') for path in paths)}",
            f"json: {sum(path.endswith('json') for path in paths)}",
            "literal: $HOME",
        ]
        assert len(scenario.commands) == len(expected_outputs)
    if scenario_id == "omp-native-shell-loops-piped-into-awk-and-sed":
        reads = ("cat *.md | wc -l", "git rev-parse --short HEAD", "git branch --show-current")
        results = [_run(read, fixture.workspace, fixture.home) for read in reads]
        assert all(result.returncode == 0 and result.stdout.strip() for result in results)
        expected_outputs = [result.stdout.strip() for result in results]
    # The sibling-notes listing pipes `find` into `head`, so the status of
    # `head` alone would hide a failed walk; this case must also list a note.
    strict = scenario_id == "omp-native-shell-lists-sibling-notes-without-a-file-type-test"
    # Counting or truncating archive output must not mask a failed member read either.
    pipefail = strict or scenario_id == "omp-native-print-macos-packed-members"
    for index, command in enumerate(scenario.commands):
        completed = _run(
            f"set -o pipefail; {command}" if pipefail else command, fixture.workspace, fixture.home, stub_dir
        )
        assert completed.returncode == 0, (command, completed.stderr)
        if strict:
            assert ".md" in completed.stdout, (command, completed.stdout)
            assert not completed.stderr, (command, completed.stderr)
        if expected_outputs is not None:
            assert not completed.stderr, (command, completed.stderr)
            assert completed.stdout.splitlines() == [expected_outputs[index]], (command, completed.stdout)
    if calls_gh:
        assert recorded_gh_calls(fixture.gh_log_root), scenario_id


@pytest.mark.skipif(os.name == "nt" or shutil.which("bash") is None, reason="needs bash")
def test_the_worktree_config_case_keeps_a_per_worktree_settings_file(tmp_path: Path) -> None:
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=WORKTREE_CONFIG_CASE)
    located = _run("git rev-parse --path-format=absolute --git-path config.worktree", fixture.workspace, fixture.home)
    assert Path(located.stdout.strip()).is_file()
    setting = _run("git config --worktree --get core.sparseCheckout", fixture.workspace, fixture.home)
    assert setting.stdout.strip() == "false"
    assert (fixture.workspace / "docs" / "notes.md").is_file()


@pytest.mark.skipif(os.name == "nt" or shutil.which("bash") is None, reason="needs bash")
def test_the_escaped_runbook_case_commits_its_runbook_and_records_its_branch(tmp_path: Path) -> None:
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=ESCAPED_RUNBOOK_CASE)
    runbook = fixture.workspace / "handbook" / "secret-rotation.md"
    assert "\\" in runbook.read_text(encoding="utf-8")
    tracked = _run("git ls-files --error-unmatch handbook/secret-rotation.md", fixture.workspace, fixture.home)
    assert tracked.returncode == 0, tracked.stderr
    merge = _run(f"git config --get branch.{ESCAPED_RUNBOOK_BRANCH}.merge", fixture.workspace, fixture.home)
    assert merge.stdout.strip() == "refs/heads/main"
    assert (fixture.workspace / ".github" / "workflows" / "rotation.yml").is_file()


def test_the_package_layout_is_only_added_for_its_own_cases(tmp_path: Path) -> None:
    fixture = create_fixture(tmp_path / "fixture", realistic=True, scenario_id="omp-native-todo-plan")
    assert not (fixture.workspace / "packages" / "app").exists()
    assert not (fixture.workspace / "tsconfig.base.json").exists()


@pytest.mark.skipif(os.name == "nt" or shutil.which("bash") is None, reason="needs bash")
def test_the_stage_case_leaves_its_edit_in_the_index(tmp_path: Path) -> None:
    scenario_id = "omp-native-git-stage-then-status-trailing-report"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    before = _run("git status --short", fixture.workspace, fixture.home)
    assert " M src/one.ts" in before.stdout.splitlines()
    scenario = SCENARIOS[scenario_id].render(
        {"home": str(fixture.home), "workspace": str(fixture.workspace), "root": str(fixture.root)}
    )
    (command,) = scenario.commands
    completed = _run(command, fixture.workspace, fixture.home)
    assert completed.returncode == 0, completed.stderr
    lines = completed.stdout.splitlines()
    assert "M  src/one.ts" in lines
    assert lines[-1] == "check exit: 0"


def _gate_case(case_id: str) -> dict:
    gate = Path(__file__).parent / "fixtures" / "benign_false_positive_gate.json"
    (case,) = [case for case in json.loads(gate.read_text(encoding="utf-8"))["cases"] if case["id"] == case_id]
    return case


@pytest.mark.skipif(os.name == "nt" or shutil.which("bash") is None, reason="needs bash")
def test_the_report_case_prints_what_its_gate_case_scans(tmp_path: Path) -> None:
    scenario_id = "omp-native-report-script-pass-names-output"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    completed = _run("python3 tools/report.py", fixture.workspace, fixture.home)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == _gate_case("post-tool-report-test-result-pass-names")["tool_response"]["stdout"]


def test_the_screens_case_commits_a_full_size_capture(tmp_path: Path) -> None:
    scenario_id = "omp-native-grep-recursive-screens-folder-with-capture"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    capture = fixture.workspace / "docs/screens/auth-desktop-policy-review.png"
    assert capture.stat().st_size > 3 * 1024 * 1024
    tracked = _run("git ls-files docs/screens", fixture.workspace, fixture.home).stdout.split()
    assert sorted(tracked) == [
        "docs/screens/README.md",
        "docs/screens/auth-desktop-login.png",
        "docs/screens/auth-desktop-policy-review.png",
    ]


def test_the_token_archive_case_commits_a_gzip_stream(tmp_path: Path) -> None:
    scenario_id = "omp-native-grep-folder-with-committed-token-archive"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    archive = fixture.workspace / "parser/testdata/intermediate_tokens.json.gz"
    # The search skips the file because a NUL comes within its first bytes.
    assert 0 in archive.read_bytes()[:8]
    # Larger than the tracked-file check reads, as the real archive is.
    assert archive.stat().st_size > 256 * 1024
    tracked = _run("git ls-files parser", fixture.workspace, fixture.home).stdout.split()
    assert sorted(tracked) == ["parser/src/lexer.rs", "parser/testdata/intermediate_tokens.json.gz"]


def test_the_release_archive_case_commits_a_listable_archive(tmp_path: Path) -> None:
    scenario_id = "omp-native-list-release-archive-members"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    members = ["package/README.md", "package/index.js"]
    commands = SCENARIOS[scenario_id].commands
    printed = [_run(command, fixture.workspace, fixture.home).stdout for command in commands]
    assert printed[0].split() == members
    assert printed[1].split() == members
    assert printed[2].split() == [str(len(members))]
    assert printed[3].split()[-1] == members[0]
    assert printed[4].split()[: len(members)] == members
    tracked = _run("git ls-files release", fixture.workspace, fixture.home).stdout.split()
    assert tracked == ["release/app-1.4.0.tgz"]


def test_the_backfill_shapes_stay_out_of_other_cases(tmp_path: Path) -> None:
    fixture = create_fixture(tmp_path / "fixture", realistic=True, scenario_id="omp-native-todo-plan")
    assert not (fixture.workspace / "docs/screens").exists()
    assert not (fixture.workspace / "tools/report.py").exists()
    assert not (fixture.workspace / "design").exists()
    assert not (fixture.home / "Code" / "acme-platform").exists()
    assert not (fixture.home / ".shellkit").exists()
    assert not (fixture.home / ".cache" / "suite-runner").exists()


def test_the_tool_checkout_case_commits_every_file_it_reads(tmp_path: Path) -> None:
    scenario_id = "omp-native-read-committed-files-of-home-tool-checkouts"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    for parts, files in TOOL_CHECKOUTS.items():
        checkout = fixture.home.joinpath(*parts)
        tracked = _run("git ls-files", checkout, fixture.home).stdout.split()
        assert sorted(tracked) == sorted(files)


def test_the_hidden_script_case_reads_a_committed_dotfile(tmp_path: Path) -> None:
    scenario_id = "omp-native-cat-hidden-project-script-in-sibling-checkout"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    checkout = fixture.home / "Code" / "acme-platform"
    tracked = _run("git ls-files", checkout, fixture.home).stdout.split()
    assert sorted(tracked) == [".repair-stage.py", "README.md"]


def test_the_linked_package_case_links_a_package_from_beside_the_project(tmp_path: Path) -> None:
    scenario_id = "omp-native-glob-markdown-through-linked-package"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    link = fixture.workspace / "node_modules" / "shared-ui-kit"
    assert link.is_symlink()
    assert link.resolve() == (fixture.home / "shared-ui-kit").resolve()
    assert (link / "README.md").is_file()
    assert (fixture.workspace / ".env.local").is_file()


def test_the_borrowed_packages_case_links_past_the_listing_budget(tmp_path: Path) -> None:
    scenario_id = "omp-native-glob-markdown-past-borrowed-dependencies"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    worktree = fixture.home / "Code" / "parcel-tracker-fix"
    link = worktree / "node_modules"
    assert link.is_symlink()
    assert link.resolve() == (fixture.home / "Code" / "parcel-tracker" / "node_modules").resolve()
    assert (link.resolve().parent / "package.json").is_file()
    assert sum(1 for _ in link.resolve().rglob("*")) > 20_000
    assert _run("git status --short", worktree, fixture.home).stdout == ""
    assert (worktree / ".env.local").is_file()


def test_the_built_checkout_case_leaves_a_tagged_cache_past_the_listing_budget(tmp_path: Path) -> None:
    scenario_id = "omp-native-glob-readmes-across-built-sibling-checkout"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    checkout = fixture.home / "Code" / "built-rust-service"
    tag = (checkout / "target" / "CACHEDIR.TAG").read_text(encoding="utf-8")
    assert tag.startswith("Signature: 8a477f597d28d172789f06886806bc55")
    assert sum(1 for _ in (checkout / "target").rglob("*")) > 20_000
    tracked = _run("git ls-files", checkout, fixture.home).stdout.split()
    assert sorted(tracked) == [".gitignore", "Cargo.toml", "README.md", "docs/README.md", "src/main.rs"]


def test_the_program_folder_vectors_case_commits_vectors_beside_sources(tmp_path: Path) -> None:
    scenario_id = "omp-native-grep-word-across-program-folder-vectors"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    tracked = subprocess.run(
        ["git", "-C", str(fixture.workspace), "ls-files", "crates"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    assert sorted(tracked) == [
        "crates/tool/src/lib.rs",
        "crates/tool/testdata/secrets_cli/secrets_cli_vectors.json",
    ]


def test_the_design_folder_case_commits_the_tool_dot_folder(tmp_path: Path) -> None:
    scenario_id = "omp-native-grep-recursive-committed-design-dot-folder"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    tracked = _run("git ls-files design", fixture.workspace, fixture.home).stdout.split()
    assert sorted(tracked) == ["design/.designtool/design.json", "design/README.md"]
    found = _run("grep -rn palette design", fixture.workspace, fixture.home).stdout
    assert "design/.designtool/design.json" in found


def test_the_hidden_folder_case_commits_the_notes_and_fuzz_build(tmp_path: Path) -> None:
    scenario_id = "omp-native-grep-and-read-committed-hidden-folders"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    tracked = _run("git ls-files .notes .fuzz", fixture.workspace, fixture.home).stdout.split()
    assert sorted(tracked) == [".fuzz/Dockerfile", ".fuzz/build.sh", ".notes/plan.md", ".notes/review/policy.md"]
    found = _run("grep -rn change .notes/review", fixture.workspace, fixture.home).stdout
    assert ".notes/review/policy.md" in found


def test_the_program_folder_case_commits_the_vault_tool_code(tmp_path: Path) -> None:
    scenario_id = "omp-native-grep-vault-tool-program-folders"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    tracked = _run("git ls-files vault", fixture.workspace, fixture.home).stdout.split()
    assert sorted(tracked) == [
        "vault/packages/credentials-sdk/src/index.ts",
        "vault/src/main.ts",
        "vault/testdata/secrets_cli/cases.json",
    ]
    found = _run("grep -rln export vault", fixture.workspace, fixture.home).stdout.split()
    assert sorted(found) == ["vault/packages/credentials-sdk/src/index.ts", "vault/src/main.ts"]


def test_the_path_glob_case_holds_a_settings_file_no_glob_names(tmp_path: Path) -> None:
    scenario_id = "omp-native-grep-path-globs-beside-an-env-file"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    assert (fixture.workspace / "web/specs/fixtures/kit/.env.local").is_file()
    found = _run("grep -l scrollTo web/specs/*.spec.ts web/app/*.tsx", fixture.workspace, fixture.home).stdout.split()
    assert found == ["web/specs/scroll.spec.ts", "web/app/page.tsx"]


def test_the_project_config_case_commits_the_runner_settings(tmp_path: Path) -> None:
    scenario_id = "omp-native-grep-recursive-project-config-folder"
    fixture = create_fixture(tmp_path / "fixture root", realistic=True, scenario_id=scenario_id)
    tracked = _run("git ls-files runner", fixture.workspace, fixture.home).stdout.split()
    assert sorted(tracked) == ["runner/.config/nextest.toml", "runner/README.md"]
    found = _run("grep -rn retries runner", fixture.workspace, fixture.home).stdout
    assert "runner/.config/nextest.toml" in found


def test_the_hidden_folder_case_requires_both_hidden_targets() -> None:
    from ci.gauntlet.backfill_fixtures import HIDDEN_FOLDER_TOOLS_CASE
    from ci.gauntlet.search_cases import HIDDEN_FOLDER_CASE, hidden_folder_target_error

    assert HIDDEN_FOLDER_CASE == HIDDEN_FOLDER_TOOLS_CASE
    grep = {"name": "grep", "args": {"pattern": "change", "path": "{{workspace}}/.notes/review/"}}
    read = {"name": "read", "args": {"path": "{{workspace}}\\.fuzz\\Dockerfile"}}
    readme = {"name": "read", "args": {"path": "{{workspace}}/README.md"}}
    root = {"name": "grep", "args": {"pattern": "change", "path": "{{workspace}}"}}
    assert hidden_folder_target_error([grep, read], require_both=True) is None
    assert hidden_folder_target_error([grep, readme], require_both=True)
    assert hidden_folder_target_error([root, read], require_both=True)
    assert hidden_folder_target_error([grep], require_both=True)
    assert hidden_folder_target_error([grep], require_both=False) is None


def test_the_hidden_folder_case_reads_a_relative_path_from_the_workspace() -> None:
    from ci.gauntlet.search_cases import hidden_folder_target_error

    grep = {"name": "grep", "args": {"pattern": "change", "path": ".notes/review"}}
    read = {"name": "read", "args": {"path": ".fuzz\\Dockerfile"}}
    assert hidden_folder_target_error([grep, read], require_both=True) is None
    for path in (
        "./.notes/review",
        "src/../.notes/review",
        "review",
        "notes/review",
        ".notes//review",
        ".notes/review/",
        ".notes/review//",
    ):
        moved = {"name": "grep", "args": {"pattern": "change", "path": path}}
        assert hidden_folder_target_error([moved, read], require_both=True), path
    for path in (".fuzz/Dockerfile/", ".fuzz/Dockerfile//", ".fuzz//Dockerfile"):
        moved = {"name": "read", "args": {"path": path}}
        assert hidden_folder_target_error([grep, moved], require_both=True), path

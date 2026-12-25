"""Serialize writers to each immutable platform asset set while platforms run in parallel."""

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("name", "publisher", "platform"),
    [
        ("desktop-core-alpha-feed.yml", "publish-macos-arm64", "macos-arm64"),
        ("desktop-core-linux-feed.yml", "publish-linux-x64", "linux-x64"),
    ],
)
def test_platform_feed_writer_queue_retains_pending_versions(name: str, publisher: str, platform: str) -> None:
    workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / name
    config = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    assert "concurrency" not in config
    assert "concurrency" not in config["jobs"]["validate"]
    group = f"desktop-core-${{{{ inputs.release_channel == 'alpha' && 'alpha' || 'stable' }}}}-feed-{platform}"
    assert config["jobs"][publisher]["concurrency"] == {
        "group": group,
        "cancel-in-progress": False,
        "queue": "max",
    }
    writers = [name for name, job in config["jobs"].items() if job["permissions"]["contents"] == "write"]
    assert writers == [publisher]
    assert "github.event_name != 'pull_request'" in config["jobs"][publisher]["if"]
    assert "tests/test_desktop_core_feed_queue.py" in config[True]["pull_request"]["paths"]
    commands = "\n".join(step.get("run", "") for step in config["jobs"][publisher]["steps"])
    assert f"dispat run publish --package desktop-{platform} --since all" in commands
    assert "gh release upload" not in commands
    assert "gh release edit" not in commands
    assert "gh release create" not in commands


@pytest.mark.parametrize(
    ("name", "publisher"),
    [
        ("desktop-core-alpha-feed.yml", "publish-macos-arm64"),
        ("desktop-core-linux-feed.yml", "publish-linux-x64"),
    ],
)
def test_trusted_dispatch_skips_relint_but_other_events_require_it(name: str, publisher: str) -> None:
    workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / name
    config = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    assert config["jobs"]["validate"]["if"] == "github.event_name != 'workflow_dispatch'"
    job = config["jobs"][publisher]
    assert job["needs"] == ["validate", "package-tests"]
    assert "needs.package-tests.result == 'success'" in job["if"]
    condition = job["if"]
    assert condition.startswith("${{ !cancelled() &&")
    assert "github.event_name != 'pull_request'" in condition
    assert "github.repository == 'hashgraph-online/hol-guard'" in condition
    assert "needs.validate.result == 'success' ||" in condition
    assert "(github.event_name == 'workflow_dispatch' && needs.validate.result == 'skipped')" in condition


def _release(tag: str, *, prerelease: bool = False) -> dict[str, object]:
    version = tag[1:]
    names = [f"hol_guard-{version}-py3-none-macosx_11_0_arm64.whl", f"hol-guard-v{version}.intoto.jsonl"]
    return {
        "tag_name": tag,
        "draft": False,
        "prerelease": prerelease,
        "assets": [{"name": name, "state": "uploaded"} for name in names],
    }


RELEASES = [_release("v1.3.0", prerelease=True), _release("v1.2.4"), _release("v1.2.3")]


def _discover(
    tmp_path: Path,
    requested: str,
    *,
    releases: list[dict[str, object]] | None = None,
    git_tags: tuple[str, ...] = ("v1.2.3", "v1.3.0", "v1.2.4", "v1.2.10-rc.1", "extensions-2026"),
    failing_tag: str = "",
    failing_readiness: bool = False,
) -> subprocess.CompletedProcess[str]:
    releases = RELEASES if releases is None else releases
    stubs = tmp_path / "bin"
    stubs.mkdir()
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "list.json").write_text(json.dumps(releases), encoding="utf-8")
    for release in releases:
        (fixtures / f"{release['tag_name']}.json").write_text(json.dumps(release), encoding="utf-8")
    git = stubs / "git"
    git.write_text(
        "#!/bin/bash\n"
        '[[ "$1 $2 $3" == "ls-remote --tags --refs" ]] || exit 2\n'
        + "".join(f"printf '%s\\trefs/tags/%s\\n' {'0' * 40} {tag}\n" for tag in git_tags),
        encoding="utf-8",
    )
    git.chmod(0o755)
    if failing_readiness:
        python = stubs / "python3"
        python.write_text("#!/bin/sh\necho 'readiness check crashed' >&2\nexit 3\n", encoding="utf-8")
        python.chmod(0o755)
    if failing_tag:
        (fixtures / f"{failing_tag}.json").write_text("rate limited", encoding="utf-8")
    gh = stubs / "gh"
    # Emulates `gh api [--paginate] <path> --jq <filter>` against the fixtures and logs each request path.
    gh.write_text(
        "#!/bin/bash\n"
        "set -euo pipefail\n"
        'args=("$@")\n'
        "path=''; filter=''\n"
        "for ((i = 0; i < ${#args[@]}; i++)); do\n"
        '  case "${args[i]}" in\n'
        '    --jq) filter="${args[i + 1]}"; i=$((i + 1)) ;;\n'
        '    repos/*) path="${args[i]}" ;;\n'
        "  esac\n"
        "done\n"
        'echo "$path" >> "$RUNNER_TEMP/gh-requests.txt"\n'
        'case "$path" in\n'
        '  */releases/tags/*) fixture="$FIXTURES/${path##*/}.json" ;;\n'
        '  */releases\\?per_page=100) fixture="$FIXTURES/list.json" ;;\n'
        "  *) exit 2 ;;\n"
        "esac\n"
        "test -f \"$fixture\" || { echo 'HTTP 404: Not Found' >&2; exit 1; }\n"
        "grep -q 'rate limited' \"$fixture\" && { echo 'API rate limit exceeded for installation' >&2; exit 1; }\n"
        'jq -c "$filter" "$fixture"\n',
        encoding="utf-8",
    )
    gh.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        "RUNNER_TEMP": str(tmp_path),
        "FIXTURES": str(fixtures),
        "GITHUB_REPOSITORY": "example/core",
        "REQUESTED_CORE_VERSION": requested,
    }
    return subprocess.run(
        ["bash", str(ROOT / "scripts" / "release" / "discover_core_release.sh"), "macosx_.*_arm64"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_named_core_version_reads_only_that_release(tmp_path: Path) -> None:
    result = _discover(tmp_path, "1.2.3")
    assert result.returncode == 0, result.stderr
    assert "version=1.2.3\ntag=v1.2.3\n" in result.stdout
    assert (tmp_path / "gh-requests.txt").read_text(encoding="utf-8").split() == [
        "repos/example/core/releases/tags/v1.2.3"
    ]


def test_unnamed_discovery_reads_stable_tags_newest_first_until_one_is_ready(tmp_path: Path) -> None:
    result = _discover(tmp_path, "")
    assert result.returncode == 0, result.stderr
    assert "version=1.2.4\ntag=v1.2.4\n" in result.stdout
    # v1.3.0 is a prerelease, so the walk continues; it never paginates every release.
    assert (tmp_path / "gh-requests.txt").read_text(encoding="utf-8").split() == [
        "repos/example/core/releases/tags/v1.3.0",
        "repos/example/core/releases/tags/v1.2.4",
    ]


def test_unnamed_discovery_skips_tags_without_a_release(tmp_path: Path) -> None:
    result = _discover(tmp_path, "", git_tags=("v1.2.3", "v1.2.4", "v1.9.0"))
    assert result.returncode == 0, result.stderr
    assert "version=1.2.4\ntag=v1.2.4\n" in result.stdout


def test_unnamed_discovery_falls_back_to_the_full_scan_when_no_tag_is_ready(tmp_path: Path) -> None:
    result = _discover(tmp_path, "", git_tags=("v1.3.0",))
    assert result.returncode == 0, result.stderr
    assert "version=1.2.4\ntag=v1.2.4\n" in result.stdout
    assert (tmp_path / "gh-requests.txt").read_text(encoding="utf-8").split() == [
        "repos/example/core/releases/tags/v1.3.0",
        "repos/example/core/releases?per_page=100",
    ]


def test_unnamed_discovery_fails_when_the_readiness_check_fails(tmp_path: Path) -> None:
    result = _discover(tmp_path, "", failing_readiness=True)
    assert result.returncode != 0
    assert "readiness check crashed" in result.stderr
    assert "available=true" not in result.stdout
    # v1.3.0 is a prerelease; the check first runs for v1.2.4 and the failure
    # stops discovery instead of moving on to older releases.
    assert (tmp_path / "gh-requests.txt").read_text(encoding="utf-8").split() == [
        "repos/example/core/releases/tags/v1.3.0",
        "repos/example/core/releases/tags/v1.2.4",
    ]


def test_unnamed_discovery_fails_on_api_errors_other_than_not_found(tmp_path: Path) -> None:
    result = _discover(tmp_path, "", git_tags=("v1.2.5", "v1.2.4"), failing_tag="v1.2.5")
    assert result.returncode != 0
    assert "rate limit" in result.stderr
    assert "available=true" not in result.stdout


@pytest.mark.parametrize("requested", ["1.3.0", "1.2.9", "1.2", "v1.2.3", "1.2.3/../x"])
def test_named_discovery_rejects_unpublished_prerelease_or_malformed_versions(tmp_path: Path, requested: str) -> None:
    result = _discover(tmp_path, requested)
    assert result.returncode != 0
    assert "available=true" not in result.stdout


@pytest.mark.parametrize(
    ("name", "platform"),
    [("desktop-core-alpha-feed.yml", "macosx_.*_arm64"), ("desktop-core-linux-feed.yml", "manylinux_.*_x86_64")],
)
def test_feeds_discover_through_the_shared_script(name: str, platform: str) -> None:
    config = yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))
    publisher = next(job for job_name, job in config["jobs"].items() if job_name.startswith("publish-"))
    step = next(step for step in publisher["steps"] if step.get("id") == "release")
    assert step["run"] == f"bash scripts/release/discover_core_release.sh '{platform}' >> \"$GITHUB_OUTPUT\""
    assert step["env"]["REQUESTED_CORE_VERSION"] == "${{ inputs.core_version || '' }}"
    for trigger in ("pull_request", "push"):
        assert "scripts/release/discover_core_release.sh" in config[True][trigger]["paths"]

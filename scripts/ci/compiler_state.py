"""Keep main's compiler state as workflow artifacts and find it for pull requests.

The compiler can reuse the work of an earlier build when it still has that
build's incremental state. Main's warm workflow saves the state, and ordinary
pull requests start from it. Artifacts hold it because the shared cache is too
small for state this large. Anyone's pull request can upload an artifact with
the same name, so a state counts only when main's own warm workflow made it.

The compiler reuses nothing from a build with other settings. The name therefore
holds a digest of the files that choose the settings: after one of them changes,
main saves a new state at once, and nobody downloads the old one.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci import source_ids

WARM_WORKFLOW = ".github/workflows/native-ci-cache-warm.yml"
STATE_DIRECTORIES = (".fingerprint", "build", "deps", "incremental")
# The more main has changed since a state was saved, the less of it is reused.
FRESH_HOURS = 1
ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "rust/Cargo.toml"
NATIVE_RECIPE = (
    "rust/rust-toolchain.toml",
    "scripts/ci/fast_native_runtime.py",
    "scripts/ci/rustc_retry.py",
    "scripts/ci/source_ids.py",
    ".github/actions/fast-native-runtime/action.yml",
)
# The files that choose a build's compiler settings, by the start of its family name.
RECIPES = {
    "evaluators": NATIVE_RECIPE,
    "runtime": NATIVE_RECIPE,
    "rust-tests-": (
        *NATIVE_RECIPE,
        "scripts/ci/rust_test_compiler.sh",
        "scripts/ci/rust_test_selection.py",
        "scripts/ci/rust_test_state.py",
        "scripts/ci/setup_test_linker.sh",
        ".github/actions/ci-job-rust-workspace/action.yml",
    ),
    "windows-tests-": (
        *NATIVE_RECIPE,
        "scripts/ci/windows_native_tests.py",
        "scripts/release/workspace_opt_profile.py",
        ".github/actions/ci-job-windows-native-tests/action.yml",
    ),
}
# These builds date every file by its content first, see source_ids.py, so Cargo
# may keep what it recorded about crates that did not change.
DATED = ("evaluators", "runtime", "runtime-build-tools")
# Nearly every change rebuilds these, and they are the largest files.
ALWAYS_REBUILT = {"hol_guard_runtime", "guard_command_source"}
Api = Callable[[str], Mapping[str, Any]]


def profile_settings(manifest: str) -> str:
    """Return the profile tables of a Cargo manifest.

    The manifest also lists dependencies, which Cargo checks one by one. Changing
    one of those must not cost a pull request the whole saved state.
    """
    kept = []
    inside = False
    for line in map(str.strip, manifest.splitlines()):
        if line.startswith("["):
            inside = line.startswith("[profile.")
        if inside and line and not line.startswith("#"):
            kept.append(line)
    return "\n".join(kept)


def recipe(family: str, root: Path = ROOT) -> str:
    """Digest everything that chooses one build's compiler settings."""
    files = next(files for start, files in RECIPES.items() if family.startswith(start))
    digest = hashlib.sha256()
    for name in files:
        digest.update(hashlib.sha256((root / name).read_bytes()).digest())
    digest.update(profile_settings((root / MANIFEST).read_text(encoding="utf-8")).encode())
    return digest.hexdigest()[:12]


def artifact_name(family: str, environment: Mapping[str, str]) -> str:
    """Name one build's state for its settings and the runner it was made on."""
    system, architecture, image = (environment[key] for key in ("RUNNER_OS", "RUNNER_ARCH", "ImageOS"))
    return f"compiler-state-{family}-{recipe(family)}-{system}-{architecture}-{image}"


def github_api(environment: Mapping[str, str]) -> Api:
    root = f"{environment.get('GITHUB_API_URL', 'https://api.github.com')}/repos/{environment['GITHUB_REPOSITORY']}"

    def get(path: str) -> Mapping[str, Any]:
        request = urllib.request.Request(
            f"{root}/{path}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {environment['GITHUB_TOKEN']}",
            },
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.load(response)

    return get


def newest_state(name: str, repository_id: int, api: Api) -> tuple[int, datetime] | None:
    """Return the run and time of the newest state that main's warm workflow saved."""
    listed = api(f"actions/artifacts?per_page=100&name={urllib.parse.quote(name, safe='')}")
    candidates = []
    for artifact in listed["artifacts"]:
        source = artifact.get("workflow_run") or {}
        if (
            artifact["name"] == name
            and not artifact["expired"]
            and source.get("head_branch") == "main"
            and source.get("repository_id") == repository_id
            and source.get("head_repository_id") == repository_id
        ):
            candidates.append((datetime.fromisoformat(artifact["created_at"].replace("Z", "+00:00")), source["id"]))
    for created, run_id in sorted(candidates, reverse=True)[:3]:
        run = api(f"actions/runs/{run_id}")
        if run["path"].partition("@")[0] == WARM_WORKFLOW and run["event"] == "push" and run["head_branch"] == "main":
            return run_id, created
    return None


def remove_state(profile: Path) -> None:
    for name in STATE_DIRECTORIES:
        shutil.rmtree(profile / name, ignore_errors=True)
    (profile / source_ids.RECORD).unlink(missing_ok=True)


def place(unpacked: Path, profile: Path) -> None:
    """Move a complete unpacked state into a profile that may already hold dependencies."""
    for name in STATE_DIRECTORIES:
        (profile / name).mkdir(parents=True, exist_ok=True)
        for source in (unpacked / name).iterdir():
            target = profile / name / source.name
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            source.replace(target)
    # States saved before this record existed have none, and count as unknown.
    if (unpacked / source_ids.RECORD).is_file():
        (unpacked / source_ids.RECORD).replace(profile / source_ids.RECORD)


def trim(profile: Path, dated: bool = False) -> int | None:
    """Drop what Cargo recorded about this repository's own crates.

    Only their incremental state stays, and the compiler checks each piece of it
    against the current source. Without records Cargo has to rebuild every crate
    of this repository, so a state can never stand in for changed source.

    A build that dates its files by content keeps the records of all but the
    last programs. Cargo then sees which crates changed and rebuilds only those.

    Returns None when there is no incremental state worth saving.
    """
    incremental = profile / "incremental"
    # Cargo creates the directory for an ordinary build too, but leaves it empty.
    if not incremental.is_dir() or not any(incremental.iterdir()):
        return None
    # Each incremental directory is named after the crate it belongs to.
    members = {path.name.rpartition("-")[0] for path in incremental.iterdir()}
    if dated:
        members &= ALWAYS_REBUILT
    removed = 0
    for path in (profile / "deps").iterdir():
        name = path.name.split(".", 1)[0].rpartition("-")[0]
        if path.is_file() and (name in members or name.removeprefix("lib") in members):
            path.unlink()
            removed += 1
    for parent in (profile / ".fingerprint", profile / "build"):
        for path in parent.iterdir():
            if path.name.rpartition("-")[0].replace("-", "_") in members:
                shutil.rmtree(path)
                removed += 1
    return removed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    find = commands.add_parser("find", help="print the run that saved the newest state, if any")
    find.add_argument("--family", required=True)
    drop = commands.add_parser("trim", help="prepare a finished build's state for saving")
    drop.add_argument("--directory", type=Path, required=True)
    drop.add_argument("--family", required=True)
    put = commands.add_parser("place", help="move an unpacked state into a profile")
    put.add_argument("--unpacked", type=Path, required=True)
    put.add_argument("--directory", type=Path, required=True)
    arguments = parser.parse_args(argv)
    if arguments.command == "place":
        place(arguments.unpacked, arguments.directory)
        return 0
    if arguments.command == "trim":
        removed = trim(arguments.directory, arguments.family in DATED)
        print(f"saved={str(removed is not None).lower()}")
        if removed is None:
            # Pull requests would keep using an older state with nobody noticing.
            print("::error::The build left no compiler state to save.", file=sys.stderr)
            return 1
        source_ids.record(ROOT, arguments.directory)
        print(f"name={artifact_name(arguments.family, os.environ)}")
        return 0
    name = artifact_name(arguments.family, os.environ)
    print(f"name={name}")
    try:
        found = newest_state(name, int(os.environ["GITHUB_REPOSITORY_ID"]), github_api(os.environ))
    except (OSError, urllib.error.URLError, KeyError, TypeError, ValueError) as error:
        print(f"::warning::Looking up compiler state failed ({type(error).__name__}).", file=sys.stderr)
        found = None
    if found is not None:
        run_id, created = found
        fresh = datetime.now(timezone.utc) - created < timedelta(hours=FRESH_HOURS)
        print(f"run-id={run_id}\nfresh={str(fresh).lower()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

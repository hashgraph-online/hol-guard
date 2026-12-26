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
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci import source_ids
from scripts.ci.compiler_state_refresh import check_dependency_files, starting_run
from scripts.ci.compiler_state_tar import STATE_DIRECTORIES, STATE_ENTRIES, extract, plain, validate_stage

WARM_WORKFLOW = ".github/workflows/pull-request-compiler-state.yml"
PLACEMENT_COLD = 3
PLACEMENT_UNTOUCHED = 4
ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "rust/Cargo.toml"
NATIVE_RECIPE = (
    "rust/rust-toolchain.toml",
    "scripts/ci/fast_native_runtime.py",
    "scripts/ci/source_ids.py",
    "scripts/ci/source_dates.py",
    "scripts/ci/source_workers.py",
    # The producer and archive contract are part of the saved generation.
    WARM_WORKFLOW,
    "scripts/ci/compiler_state.py",
    "scripts/ci/compiler_state_refresh.py",
    "scripts/ci/compiler_state_tar.py",
    "scripts/ci/artifact_download.py",
    ".github/actions/save-compiler-state/action.yml",
    ".github/actions/restore-compiler-state/action.yml",
    ".github/actions/fast-native-runtime/action.yml",
)
# The files that choose a build's compiler settings, by the start of its family name.
RECIPES = {
    "clippy": (
        *NATIVE_RECIPE,
        "scripts/ci/clippy_report.py",
        "scripts/ci/clippy_state.py",
        ".github/actions/ci-job-rust-workspace/action.yml",
    ),
    "evaluators": NATIVE_RECIPE,
    "macos-runtime": (*NATIVE_RECIPE, "scripts/ci/darwin_cross.py", "scripts/ci/zig-requirements.txt"),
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
DATED = ("clippy", "evaluators", "runtime", "macos-runtime", "macos-runtime-build-tools")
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


def newest_state(name: str, repository_id: int, api: Api) -> int | None:
    """Return the run of the newest state that main's warm workflow saved."""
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
    for _, run_id in sorted(candidates, reverse=True)[:3]:
        run = api(f"actions/runs/{run_id}")
        if run["path"].partition("@")[0] == WARM_WORKFLOW and run["event"] == "push" and run["head_branch"] == "main":
            return run_id
    return None


class PlacementNotStartedError(ValueError):
    """Placement was refused before any live generation rename."""


class PlacementIncompleteError(RuntimeError):
    """Rollback or cold cleanup failed; refuse to build against mixed state."""


def _entry_present(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _profile_parent(profile: Path, root: Path, *, create: bool = False) -> Path:
    """Check every Cargo-target ancestor from the trusted CI checkout."""
    profile = profile.absolute()
    root = root.absolute()
    try:
        parts = profile.relative_to(root).parts
    except ValueError as error:
        raise ValueError("compiler-state profile is outside the checkout") from error
    if parts[:2] != ("rust", "target") or len(parts) < 3 or ".." in parts:
        raise ValueError("compiler-state profile is outside the Cargo target")
    parent = root
    for component in parts[:-1]:
        parent /= component
        if create:
            with suppress(FileExistsError):
                parent.mkdir()
        if _entry_present(parent) and not plain(parent, directory=True):
            raise ValueError("compiler-state ancestor is not a directory")
    if _entry_present(profile) and not plain(profile, directory=True):
        raise ValueError("compiler-state profile is not a directory")
    return parent


def validate_profile(profile: Path, root: Path) -> None:
    """Refuse an unsafe profile ancestry before touching any native outputs."""
    _profile_parent(profile, root)


def _caller_checkout(profile: Path) -> Path:
    # The non-CLI callers pass a profile under their explicit checkout.
    # Keep the anchor when tests supply an isolated checkout.
    parts = profile.absolute().parts
    matches = [i for i in range(len(parts) - 2) if parts[i : i + 2] == ("rust", "target")]
    if not matches:
        raise ValueError("compiler-state profile is outside the Cargo target")
    return Path(*parts[: matches[-1]])


def remove_state(profile: Path) -> None:
    """Cold means the complete state and record are gone or the build stops."""
    _profile_parent(profile, _caller_checkout(profile))
    if not _entry_present(profile):
        return
    entries = {name.casefold(): name for name in STATE_ENTRIES}
    present = []
    for path in profile.iterdir():
        name = entries.get(path.name.casefold())
        if name is None:
            continue
        if path.name != name or not plain(path, directory=name in STATE_DIRECTORIES):
            raise PlacementIncompleteError("compiler-state cleanup found a linked, ambiguous or non-regular entry")
        present.append((name, path))
    for name, path in present:
        if name in STATE_DIRECTORIES:
            shutil.rmtree(path)
        else:
            path.unlink()
    if any(_entry_present(profile / name) for name in STATE_ENTRIES):
        raise PlacementIncompleteError("compiler-state cleanup is incomplete")


def dependency_fallback(profile: Path) -> None:
    """Keep only the untouched dependency cache restored by setup-rust."""
    _profile_parent(profile, ROOT)
    if not _entry_present(profile):
        return
    # setup-rust disables workspace caches; its pinned action saves only these
    # directories. A previous source record, incremental state, or anything
    # ambiguous is not the dependency-only generation this route may retain.
    dependencies = {".fingerprint", "build", "deps"}
    if all(child.name in dependencies and plain(child, directory=True) for child in profile.iterdir()):
        return
    remove_state(profile)


def prepare_stage(profile: Path) -> Path:
    """Create a unique private stage on the destination filesystem."""
    parent = _profile_parent(profile, ROOT, create=True)
    return Path(tempfile.mkdtemp(prefix="compiler-state-stage-", dir=parent))


def _prepare_placement(unpacked: Path, profile: Path) -> Path:
    validate_stage(unpacked)
    stage_path, profile_path = unpacked.resolve(), profile.resolve()
    if stage_path.is_relative_to(profile_path) or profile_path.is_relative_to(stage_path):
        raise ValueError("compiler-state stage overlaps profile")
    if not plain(profile, directory=True) or not plain(profile.parent, directory=True):
        raise ValueError("compiler-state profile is not a directory")
    if not plain(unpacked.parent, directory=True):
        raise ValueError("compiler-state stage parent is not a directory")
    # Refuse case aliases and nonregular live entries before moving either
    # generation. Unrelated profile-level files remain untouched.
    aliases: dict[str, str] = {}
    for child in profile.iterdir():
        alias = child.name.casefold()
        if alias in aliases:
            raise ValueError("ambiguous compiler-state destination")
        aliases[alias] = child.name
    for name in STATE_ENTRIES:
        if aliases.get(name.casefold(), name) != name:
            raise ValueError("ambiguous compiler-state destination")
        target = profile / name
        if _entry_present(target) and not plain(target, directory=name in STATE_DIRECTORIES):
            raise ValueError("invalid compiler-state destination")
    return Path(tempfile.mkdtemp(prefix="compiler-state-backup-", dir=profile.parent))


def place(unpacked: Path, profile: Path) -> None:
    """Replace the complete saved generation, including its source record.

    The CI build is not running during placement. A journal restores the
    previous generation on a local rename failure; no claim of atomicity
    against concurrent readers or abrupt runner termination is made.
    """
    try:
        backup = _prepare_placement(unpacked, profile)
    except (OSError, ValueError) as error:
        raise PlacementNotStartedError(str(error)) from error
    renames: list[tuple[Path, Path]] = []

    def move(source: Path, target: Path) -> None:
        if _entry_present(target):
            raise PlacementIncompleteError("compiler-state rename target appeared unexpectedly")
        renames.append((source, target))
        try:
            source.replace(target)
        except BaseException as error:
            source_present, target_present = _entry_present(source), _entry_present(target)
            if source_present and not target_present:
                renames.pop()
            elif source_present or not target_present:
                renames.pop()
                raise PlacementIncompleteError("compiler-state rename outcome is uncertain") from error
            raise

    try:
        # Move each entire subtree, not individual entries. Otherwise a new
        # source record could be paired with stale, unmatched fingerprints.
        # The record is installed last and participates in the same rollback.
        for name in STATE_ENTRIES:
            target = profile / name
            if _entry_present(target):
                move(target, backup / name)
            move(unpacked / name, target)
    except BaseException as failure:
        try:
            for source, target in reversed(renames):
                target.replace(source)
        except BaseException as error:
            raise PlacementIncompleteError("compiler-state rollback failed; refusing to build") from error
        if not isinstance(failure, PlacementIncompleteError):
            shutil.rmtree(backup, ignore_errors=True)
        raise
    shutil.rmtree(backup, ignore_errors=True)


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
    stage = commands.add_parser("stage", help="create private scratch under the CI target")
    stage.add_argument("--directory", type=Path, required=True)
    unpack = commands.add_parser("extract", help="extract a verified compiler-state tar into a private stage")
    unpack.add_argument("--unpacked", type=Path, required=True)
    pair = commands.add_parser("check-pair", help="verify two profiles do not overlap")
    pair.add_argument("--directory", type=Path, required=True)
    pair.add_argument("--second-directory", type=Path, required=True)
    cold = commands.add_parser("discard", help="remove all compiler state before a cold build")
    cold.add_argument("--directory", type=Path, required=True)
    dependencies = commands.add_parser("dependency-fallback", help="keep untouched dependency-only state")
    dependencies.add_argument("--directory", type=Path, required=True)
    put = commands.add_parser("place", help="replace the complete saved generation")
    put.add_argument("--unpacked", type=Path, required=True)
    put.add_argument("--directory", type=Path, required=True)
    arguments = parser.parse_args(argv)
    if arguments.command == "stage":
        try:
            print(prepare_stage(arguments.directory).as_posix())
        except (OSError, ValueError) as error:
            print(f"::warning::Compiler-state scratch refused ({type(error).__name__}).", file=sys.stderr)
            return 1
        return 0
    if arguments.command == "extract":
        try:
            extract(sys.stdin.buffer, arguments.unpacked)
        except (OSError, ValueError, ArithmeticError, tarfile.TarError) as error:
            print(f"::warning::Compiler-state extraction refused ({type(error).__name__}).", file=sys.stderr)
            return 1
        return 0
    if arguments.command == "check-pair":
        try:
            profiles = (arguments.directory, arguments.second_directory)
            for profile in profiles:
                _profile_parent(profile, ROOT)
            first, second = (tuple(part.casefold() for part in profile.absolute().parts) for profile in profiles)
            if first[: len(second)] == second or second[: len(first)] == first:
                raise ValueError("compiler-state profiles overlap")
        except (OSError, ValueError) as error:
            print(f"::error::Compiler-state destinations refused ({type(error).__name__}).", file=sys.stderr)
            return 2
        return 0
    if arguments.command in {"discard", "dependency-fallback"}:
        try:
            _profile_parent(arguments.directory, ROOT)
            if arguments.command == "dependency-fallback":
                dependency_fallback(arguments.directory)
            else:
                remove_state(arguments.directory)
        except (OSError, ValueError, PlacementIncompleteError) as error:
            print(f"::error::Compiler-state cleanup failed ({type(error).__name__}).", file=sys.stderr)
            return 2
        return 0
    if arguments.command == "place":
        try:
            parent = _profile_parent(arguments.directory, ROOT, create=True)
            stage = arguments.unpacked.absolute().parent
            if stage.parent != parent or not stage.name.startswith("compiler-state-stage-"):
                raise ValueError("compiler-state stage is not private to the target")
            check_dependency_files(ROOT, arguments.unpacked / source_ids.RECORD, os.environ)
            arguments.directory.mkdir(exist_ok=True)
        except (OSError, ValueError) as error:
            print(f"::warning::Compiler-state placement refused ({type(error).__name__}).", file=sys.stderr)
            return PLACEMENT_UNTOUCHED
        try:
            place(arguments.unpacked, arguments.directory)
        except PlacementNotStartedError as error:
            print(f"::warning::Compiler-state placement refused ({type(error).__name__}).", file=sys.stderr)
            return PLACEMENT_UNTOUCHED
        except PlacementIncompleteError as error:
            print(f"::error::{error}", file=sys.stderr)
            return 2
        except (OSError, ValueError) as error:
            print(f"::warning::Compiler-state placement refused ({type(error).__name__}).", file=sys.stderr)
            return PLACEMENT_COLD
        return 0
    dated = arguments.family in DATED
    if arguments.command == "trim":
        if dated and not source_ids.dating_supported():
            # This platform cannot reuse a dated generation. Do not publish
            # an archive that would be downloaded only to be discarded, and
            # fail, because its pull requests would build from nothing unnoticed.
            print("saved=false")
            print("::error::This platform cannot date sources, so no state was saved.", file=sys.stderr)
            return 1
        removed = trim(arguments.directory, dated)
        if removed is None:
            print("saved=false")
            # Pull requests would keep using an older state with nobody noticing.
            print("::error::The build left no compiler state to save.", file=sys.stderr)
            return 1
        try:
            if dated:
                # The fast builder records its before/after physical input proof.
                # Never synthesize a missing dated record from a post-build snapshot.
                if not _entry_present(arguments.directory / source_ids.RECORD):
                    raise source_ids.SourceIdentityError("compiler state missing source record")
            else:
                source_ids.record(ROOT, arguments.directory)
            source_ids.read_record(arguments.directory / source_ids.RECORD)
        except (OSError, ValueError) as error:
            print("saved=false")
            print(f"::error::Compiler-state record refused ({type(error).__name__}).", file=sys.stderr)
            return 1
        print("saved=true")
        print(f"name={artifact_name(arguments.family, os.environ)}")
        return 0
    name = artifact_name(arguments.family, os.environ)
    print(f"name={name}")
    if dated and not source_ids.dating_supported():
        return 0
    try:
        api = github_api(os.environ)
        found = starting_run(newest_state(name, int(os.environ["GITHUB_REPOSITORY_ID"]), api), api, os.environ)
    except (OSError, urllib.error.URLError, KeyError, TypeError, ValueError) as error:
        print(f"::warning::Looking up compiler state failed ({type(error).__name__}).", file=sys.stderr)
        found = None
    if found is not None:
        print(f"run-id={found}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

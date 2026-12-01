"""Cached SDK prefixes and native wheels shared by qualification driver processes.

Everything under the cache root is owned by this driver: lock-keyed SDK prefixes,
per-SHA platform wheels and one persistent build worktree whose ``rust/target``
stays warm between builds. Writers serialize on flock'd lock files.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import signal
import stat
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from scripts.release.workspace_opt_profile import render_profile, workspace_member_names

from .fixtures import digest_file, mkdir_private

REQUIRED_TOOLS = ("git", "uv", "bun", "npm", "rg", "curl")
DEV_WHEEL_MARKER = "HOL_GUARD_DEV_WHEEL"
SIZE_CHECK_MARKER = "check_wheel_size.py"
DEV_WHEEL_ENV = {
    "CARGO_PROFILE_RELEASE_LTO": "false",
    "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16",
    DEV_WHEEL_MARKER: "1",
}
WHEEL_BUILD_SCRIPT = "scripts/ci/build-native-wheel-macos.sh"
GNU_SED_DIRS = (
    Path("/opt/homebrew/opt/gnu-sed/libexec/gnubin"),
    Path("/usr/local/opt/gnu-sed/libexec/gnubin"),
)
LOCK_DIR = "ci/pi-exact-continuation"
# The local Linux wheel is never published.
LINUX_LOCAL_TAG = "linux_x86_64"


def _reap_group(process: subprocess.Popen[Any]) -> None:
    """SIGTERM then SIGKILL a setup process group so it cannot outlive the driver."""
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=30)
        return
    except subprocess.TimeoutExpired:
        pass
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    with suppress(subprocess.TimeoutExpired):
        process.wait(timeout=30)


def run_logged(argv: list[str], *, cwd: Path, log: Path, env: dict[str, str] | None = None) -> None:
    """Append one setup command's output to the run log; surface only its tail on failure.

    The command runs in its own process group so an interrupted driver reaps the
    whole setup tree (including the niced wheel build) before any lock releases.
    """
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("ab") as stream:
        process = subprocess.Popen(
            argv, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True
        )
        try:
            returncode = process.wait(timeout=7200)
        except BaseException:
            _reap_group(process)
            raise
    if returncode:
        tail = log.read_text(encoding="utf-8", errors="replace").splitlines()[-20:]
        for line in tail:
            print("qualify: setup | " + line, file=sys.stderr)
        raise RuntimeError(f"setup command failed ({returncode}); full log at {log}")


def git(repo: Path, *args: str, check: bool = True) -> str:
    """Run Git in the trusted checkout, returning stdout."""
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        text=True,
        timeout=600,
    )
    if check and result.returncode:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()[:400]}")
    return result.stdout.strip()


def git_show(repo: Path, sha: str, path: str) -> bytes:
    """Read one immutable blob from the candidate commit."""
    return subprocess.check_output(
        ["git", "show", f"{sha}:{path}"], cwd=repo, env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"}, timeout=120
    )


DEFAULT_CACHE_ROOT = Path.home() / ".cache" / "hol-guard-gauntlet"
# Case fixtures, and so each case's HOME and project folders, are built here.
DEFAULT_WORK_PARENT = Path.home() / "hol-guard-gauntlet-work"


def default_tmp_root() -> Path:
    """The per-user private temporary root; POSIX only (``os.getuid``)."""
    return Path("/tmp") / f"hol-guard-gauntlet-{os.getuid()}"


def default_work_parent(cache_root: Path) -> Path:
    """Where case fixtures, and so each case's HOME, are built by default.

    A real user's home has no world-writable ancestor, and Guard's sealed
    ancestry checks depend on that: a launcher under ``~/.local/bin`` is only
    an execution root when every folder above it is closed to other users. A
    work parent under the sticky, world-writable ``/tmp`` would deny every
    home launcher.

    Nor do real projects sit below a hidden folder, and Guard reads paths
    there more carefully: a search inside a checkout under ``~/.cache`` asks
    for review where the same search in ``~/projects`` does not. So the
    default is a plain folder in the operator's home, and an explicit
    ``--cache-root`` keeps its fixtures beside its caches.
    """
    if cache_root.resolve() == DEFAULT_CACHE_ROOT.resolve():
        return DEFAULT_WORK_PARENT
    return cache_root / "w"


def hidden_component(path: Path) -> str | None:
    """The first hidden folder name in ``path``, if any."""
    return next((part for part in path.parts if part.startswith(".") and part not in (".", "..")), None)


def driver_owned(path: Path) -> bool:
    """Whether path sits inside one of the driver's own default roots."""
    resolved = path.resolve()
    defaults = (DEFAULT_CACHE_ROOT.resolve(), DEFAULT_WORK_PARENT.resolve(), default_tmp_root().resolve())
    return any(resolved.is_relative_to(root) for root in defaults)


def private_dir(path: Path, *, tighten: bool = False) -> Path:
    """Create or verify a directory only this user can enter.

    Missing components are created with mode 0o700. An existing directory with
    group or other permissions is only tightened when ``tighten`` is set (the
    driver's own default roots); every other location is verified, never
    modified, and rejected outright.
    """
    mkdir_private(path)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError("not a real directory: " + str(path))
    if info.st_uid != os.getuid():
        raise RuntimeError("not owned by this user: " + str(path))
    if info.st_mode & 0o077:
        if tighten:
            # An older version left group/other bits on this user's own roots.
            with suppress(OSError):
                os.chmod(path, 0o700)
        if os.lstat(path).st_mode & 0o077:
            raise RuntimeError("directory is not private to this user: " + str(path))
    return path


@contextmanager
def file_lock(path: Path) -> Iterator[None]:
    """Serialize cache writers across driver processes; POSIX flock only."""
    import fcntl

    private_dir(path.parent, tighten=driver_owned(path.parent))
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def gnu_sed_dir(*, probe=subprocess.run) -> Path | None:
    """Return the gnubin prefix when PATH lacks GNU sed, or None when it has one."""
    try:
        result = probe(["sed", "--version"], capture_output=True, text=True, timeout=15)
        gnu = result.returncode == 0 and "GNU" in result.stdout + result.stderr
    except (OSError, subprocess.SubprocessError):
        gnu = False
    if gnu:
        return None
    for candidate in GNU_SED_DIRS:
        if (candidate / "sed").is_file():
            return candidate
    raise RuntimeError("GNU sed is required on PATH or via a Homebrew gnu-sed gnubin directory")


def preflight(repo: Path) -> dict[str, Any]:
    """Check tools and record how trustworthy this checkout's own verifier is."""
    missing = [tool for tool in REQUIRED_TOOLS if shutil.which(tool) is None]
    if missing:
        raise RuntimeError("qualify prerequisites are missing: " + ", ".join(missing))
    sed_dir = gnu_sed_dir()
    verifier_sha = git(repo, "rev-parse", "HEAD")
    verifier_clean = not git(repo, "status", "--porcelain", "--untracked-files=all")
    subprocess.run(
        ["git", "fetch", "-q", "origin", "main"],
        cwd=repo,
        env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        timeout=120,
    )
    on_main = (
        subprocess.run(
            ["git", "merge-base", "--is-ancestor", "HEAD", "origin/main"],
            cwd=repo,
            env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
            capture_output=True,
        ).returncode
        == 0
    )
    return {
        "verifier_sha": verifier_sha,
        "verifier_clean": verifier_clean,
        "verifier_on_main": on_main,
        "independent_verifier": verifier_clean and on_main,
        "gnu_sed": sed_dir,
    }


def ensure_commit(repo: Path, sha: str) -> None:
    """Fetch the tested commit only when the trusted checkout does not already have it."""
    result = subprocess.run(
        ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
        cwd=repo,
        env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
    )
    if result.returncode:
        git(repo, "fetch", "-q", "origin", sha)


def ensure_sdk(cache_root: Path, repo: Path, sha: str, log: Path) -> dict[str, Any]:
    """One pinned Oh My Pi dependency tree per candidate lock digest, built under flock."""
    package = git_show(repo, sha, f"{LOCK_DIR}/package.json")
    lock = git_show(repo, sha, f"{LOCK_DIR}/package-lock.json")
    lock_digest = hashlib.sha256(lock).hexdigest()
    private_dir(cache_root / "sdk", tighten=driver_owned(cache_root / "sdk"))
    private_dir(cache_root / "locks", tighten=driver_owned(cache_root / "locks"))
    root = cache_root / "sdk" / lock_digest
    pinned = json.loads(package)["dependencies"]["@oh-my-pi/pi-coding-agent"]
    with file_lock(cache_root / "locks" / f"sdk-{lock_digest}.lock"):
        if not (root / ".complete").is_file():
            shutil.rmtree(root, ignore_errors=True)
            root.mkdir(parents=True)
            (root / "package.json").write_bytes(package)
            (root / "package-lock.json").write_bytes(lock)
            run_logged(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=root, log=log)
            installed = json.loads(
                (root / "node_modules" / "@oh-my-pi" / "pi-coding-agent" / "package.json").read_text()
            ).get("version")
            if installed != pinned:
                raise RuntimeError("installed Oh My Pi version differs from the candidate pin")
            (root / ".complete").touch()
    return {"root": str(root), "lock_sha256": lock_digest, "omp_version": pinned}


def host_platform() -> tuple[str, str, str]:
    """Map this host to its wheel platform tag, cargo target and macOS deployment target.

    Linux builds the host's glibc wheel for local runs; the published Linux
    wheel is the static musl build from the nightly workflow, not this one.
    """
    arch = platform.machine()
    if sys.platform == "darwin":
        if arch == "arm64":
            return "macosx_11_0_arm64", "aarch64-apple-darwin", "11.0"
        if arch == "x86_64":
            return "macosx_13_0_x86_64", "x86_64-apple-darwin", "13.0"
        raise RuntimeError(f"unsupported macOS architecture: {arch}")
    if sys.platform.startswith("linux") and arch == "x86_64":
        return LINUX_LOCAL_TAG, "x86_64-unknown-linux-gnu", ""
    raise RuntimeError("in-place wheel builds support macOS and Linux x86_64; pass --wheel on this platform")


def _dev_profile_supported(worktree: Path) -> bool:
    """Whether the checked-out candidate's wheel script accepts the dev-wheel marker."""
    return DEV_WHEEL_MARKER in (worktree / WHEEL_BUILD_SCRIPT).read_text(encoding="utf-8", errors="replace")


def _write_dev_cargo_config(worktree: Path, *, env: dict[str, str] | None = None, runner=subprocess.run) -> None:
    """Pin workspace crates to opt-level 0; dependencies keep their optimization level."""
    result = runner(
        [
            "cargo",
            "metadata",
            "--manifest-path",
            "rust/Cargo.toml",
            "--no-deps",
            "--format-version",
            "1",
        ],
        cwd=worktree,
        env=env or os.environ,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if result.returncode:
        raise RuntimeError("cargo metadata failed: " + result.stderr.strip()[:400])
    metadata = json.loads(result.stdout)
    try:
        names = workspace_member_names(metadata)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc
    config = worktree / ".cargo" / "config.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(render_profile(names, "0"), encoding="utf-8")


RELEASE_ASSETS_DIRECTORY = "release-assets"
ASSET_OUTPUT_MARKER = "HOL_GUARD_BUNDLE_ASSET_OUTPUT"
PACK_BUNDLE_SCRIPT = "scripts/command_pack_bundle_build.py"


def _version_tuple(text: str) -> tuple[int, ...] | None:
    parts = text.split(".")
    if not 2 <= len(parts) <= 3 or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts) + (0,) * (3 - len(parts))


def _required_rust(worktree: Path) -> tuple[str, tuple[int, ...]] | None:
    manifest = worktree / "rust" / "Cargo.toml"
    if not manifest.is_file():
        return None
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib
    declared = tomllib.loads(manifest.read_text()).get("workspace", {}).get("package", {}).get("rust-version")
    version = _version_tuple(declared) if isinstance(declared, str) else None
    return (declared, version) if version else None


def _probe(runner, argv: list[str], cwd: Path, env: dict[str, str]) -> str:
    """Run a toolchain probe where the build runs; rustup resolves overrides per directory."""
    try:
        result = runner(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout if result.returncode == 0 else ""


def _rustc_version(env: dict[str, str], runner, cwd: Path) -> tuple[int, ...] | None:
    words = _probe(runner, ["rustc", "--version"], cwd, env).split()
    return _version_tuple(words[1].split("-")[0]) if len(words) >= 2 else None


def _pin_rust_toolchain(worktree: Path, env: dict[str, str], *, runner=subprocess.run) -> None:
    """Build with a Rust at least as new as the candidate's declared rust-version.

    The host default can lag the workspace minimum; cargo then fails deep in the
    build. Prefer the oldest installed numeric toolchain that satisfies it (the
    release pipeline pins that minimum), and stop with a clear message otherwise.
    """
    required = _required_rust(worktree)
    if required is None:
        return
    declared, minimum = required
    current = _rustc_version(env, runner, worktree)
    if current is not None and current >= minimum:
        return
    choices = []
    for line in _probe(runner, ["rustup", "toolchain", "list"], worktree, env).splitlines():
        name = line.split()[0] if line.split() else ""
        version = _version_tuple(name.split("-")[0])
        if version is not None and len(name.split("-")[0].split(".")) == 3 and version >= minimum:
            choices.append((version, name))
    for _version, name in sorted(choices):
        pinned = {**env, "RUSTUP_TOOLCHAIN": name}
        found = _rustc_version(pinned, runner, worktree)
        if found is not None and found >= minimum:
            env["RUSTUP_TOOLCHAIN"] = name
            return
    have = ".".join(map(str, current)) if current else "no working rustc"
    raise RuntimeError(
        f"candidate requires Rust {declared} (rust/Cargo.toml) but the build would use {have}; "
        f"install it with `rustup toolchain install {declared}.0` or set RUSTUP_TOOLCHAIN"
    )


def _exported_assets(store: Path) -> Path | None:
    """The cached pack export, when the build actually wrote one."""
    assets = store / RELEASE_ASSETS_DIRECTORY
    return assets if assets.is_dir() else None


def _exports_release_assets(repo: Path, sha: str) -> bool:
    """Whether this candidate's pack build can export its assets for us."""
    try:
        return ASSET_OUTPUT_MARKER.encode() in git_show(repo, sha, PACK_BUNDLE_SCRIPT)
    except subprocess.SubprocessError:
        # A candidate from before the pack bundler has nothing to export.
        return False


def _cached_wheel(store: Path, *, assets_required: bool) -> dict[str, Any] | None:
    """Reuse a cached wheel only when its digest matches and its packs are present."""
    wheels = list(store.glob("*.whl"))
    digest_record = store / "wheel.sha256"
    if len(wheels) != 1 or not digest_record.is_file():
        return None
    digest = digest_file(wheels[0])
    if digest_record.read_text(encoding="utf-8").strip() != digest:
        return None
    assets = _exported_assets(store)
    if assets_required and assets is None:
        # A cache filled before the export existed would otherwise send the
        # extension-control cases to GitHub for an unreleased candidate.
        return None
    return {
        "path": str(wheels[0]),
        "sha256": digest,
        "cached": True,
        "release_assets": str(assets) if assets is not None else None,
    }


def _build_wheel(
    store: Path,
    repo: Path,
    sha: str,
    tag: str,
    target: str,
    deployment: str,
    run_root: Path,
    profile: str,
    *,
    assets_required: bool,
) -> None:
    """Build the tested commit's wheel in the persistent warm worktree."""
    cargo = Path.home() / ".cargo" / "bin"
    if shutil.which("cargo") is None and not (cargo / "cargo").is_file():
        raise RuntimeError("a cold wheel build requires cargo on PATH or under ~/.cargo/bin")
    if shutil.which("jq") is None:
        raise RuntimeError("a cold wheel build requires jq on PATH")
    cache_root = store.parent.parent
    setup_log = run_root / "logs" / "setup.log"
    git_env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1"}
    with file_lock(cache_root / "locks" / "build.lock"):
        cached = _cached_wheel(store, assets_required=assets_required)
        if cached is not None:
            return
        print("qualify: building wheel (cold builds take several minutes)", file=sys.stderr, flush=True)
        worktree = cache_root / "build-worktree"
        if not (worktree / ".git").exists():
            run_logged(
                ["git", "worktree", "add", "--detach", str(worktree), sha],
                cwd=repo,
                env=git_env,
                log=setup_log,
            )
        else:
            run_logged(["git", "checkout", "--detach", "--force", sha], cwd=worktree, env=git_env, log=setup_log)
            run_logged(
                ["git", "clean", "-ffdx", "-e", "rust/target", "-e", ".venv"],
                cwd=worktree,
                env=git_env,
                log=setup_log,
            )
        env = {name: value for name, value in os.environ.items() if name != "VIRTUAL_ENV"}
        run_logged(
            ["uv", "sync", "--frozen", "--no-dev", "--group", "ci-test", "--no-install-project", "--python", "3.12"],
            cwd=worktree,
            env=env,
            log=setup_log,
        )
        if profile == "dev":
            if not _dev_profile_supported(worktree):
                raise RuntimeError("candidate wheel build script does not support the development profile")
        else:
            for name in DEV_WHEEL_ENV:
                env.pop(name, None)
            stale_config = worktree / ".cargo" / "config.toml"
            if stale_config.exists():
                stale_config.unlink()
        # The candidate's optional packs, served to extension-control cases
        # before their extension-data release exists.
        assets = store / RELEASE_ASSETS_DIRECTORY
        shutil.rmtree(assets, ignore_errors=True)
        build_env = {
            **env,
            "HOL_GUARD_BUNDLE_ASSET_OUTPUT": str(assets),
            "HOL_GUARD_BUILD_SHA": sha,
            "PLATFORM_TAG": tag,
            "TARGET": target,
            "PATH": os.pathsep.join(
                [str(worktree / ".venv" / "bin"), str(cargo) if cargo.is_dir() else "", env.get("PATH", "")]
            ).strip(os.pathsep),
        }
        if deployment:
            build_env["MACOSX_DEPLOYMENT_TARGET"] = deployment
        _pin_rust_toolchain(worktree, build_env)
        if profile == "dev":
            build_env.update(DEV_WHEEL_ENV)
            # Same PATH as the build, so a cargo that lives only under ~/.cargo/bin is found.
            _write_dev_cargo_config(worktree, env=build_env)
        # nice keeps a cold Rust build from starving live Gauntlet cases on this host.
        run_logged(
            ["nice", "-n", "10", "bash", "scripts/ci/build-native-wheel-macos.sh"],
            cwd=worktree,
            env=build_env,
            log=run_root / "logs" / "wheel-build.log",
        )
        built = list((worktree / "native-dist").glob(f"hol_guard-*-{tag}.whl"))
        if len(built) != 1:
            raise RuntimeError("native wheel build did not produce exactly one platform wheel")
        for stale in store.glob("*.whl"):
            stale.unlink()
        destination = store / built[0].name
        shutil.copy2(built[0], destination)
        (store / "wheel.sha256").write_text(digest_file(destination) + "\n")


def ensure_wheel(
    cache_root: Path,
    repo: Path,
    sha: str,
    run_root: Path,
    *,
    wheel: Path | None = None,
    release_assets: Path | None = None,
    release_profile: bool = False,
) -> dict[str, Any]:
    """The tested commit's platform wheel: supplied, cache-hit, or built under one host lock."""
    assets_required = _exports_release_assets(repo, sha)
    if wheel is not None:
        if release_assets is None:
            if assets_required:
                raise RuntimeError(
                    "this candidate exports its optional command packs, so --wheel also needs "
                    "--wheel-release-assets naming the directory that build exported"
                )
        elif not release_assets.is_dir():
            raise RuntimeError(f"--wheel-release-assets is not a directory: {release_assets}")
        return {
            "path": str(wheel),
            "sha256": digest_file(wheel),
            "cached": False,
            "profile": "supplied",
            "release_assets": str(release_assets) if release_assets is not None else None,
        }
    tag, target, deployment = host_platform()
    profile = "release" if release_profile else "dev"
    if profile == "dev" and DEV_WHEEL_MARKER.encode() not in git_show(repo, sha, WHEEL_BUILD_SCRIPT):
        # Candidates older than the dev-profile switch build the release profile.
        profile = "release"
    if (
        profile == "release"
        and tag == LINUX_LOCAL_TAG
        and SIZE_CHECK_MARKER.encode() in git_show(repo, sha, WHEEL_BUILD_SCRIPT)
    ):
        # A candidate from before the size check was removed still runs it, and
        # its budgets have no local Linux entry. Refuse before the build, not after.
        raise RuntimeError(
            "this candidate's wheel script runs the published size check, which has no budget for the "
            "local linux_x86_64 wheel; build the development profile or pass --wheel"
        )
    private_dir(cache_root / "wheels", tighten=driver_owned(cache_root / "wheels"))
    store = cache_root / "wheels" / f"{sha}-{tag}{'-dev' if profile == 'dev' else ''}"
    store.mkdir(parents=True, exist_ok=True)
    cached = _cached_wheel(store, assets_required=assets_required)
    if cached is not None:
        return {**cached, "profile": profile}
    _build_wheel(store, repo, sha, tag, target, deployment, run_root, profile, assets_required=assets_required)
    cached = _cached_wheel(store, assets_required=assets_required)
    if cached is None:
        raise RuntimeError("native wheel build produced no verifiable wheel")
    return {**cached, "cached": False, "profile": profile}

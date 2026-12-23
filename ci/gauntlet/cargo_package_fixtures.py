"""Disposable synthetic Cargo package fixtures for Guard Gauntlet."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

CARGO_MANIFEST_CASE = "omp-native-shell-cargo-manifest-question"
CARGO_TEST_NAME_CASE = "omp-native-cargo-test-name-filters-with-credential-words"
# The manifest questions asked below a home `~/.cargo/config.toml` whose
# `[build]` table only caps parallel builds, as on a shared laptop.
CARGO_HOME_BUILD_CASE = "omp-native-cargo-manifest-queries-below-a-home-build-setting"
# rustfmt run on the package's own entry point after a `cd` into its source
# folder, which formats the same file the workspace-root spelling does.
CARGO_FORMAT_CASE = "omp-native-cd-source-folder-rustfmt"
CARGO_FORMAT_CHAIN_CASE = "omp-native-rustfmt-check-leads-a-chain"
# rustfmt modes that only print: a check, standard input and `--emit stdout`.
CARGO_FORMAT_PRINT_CASE = "omp-native-rustfmt-prints-without-writing"
CARGO_HOME_CD_CASE = "omp-native-cargo-test-home-worktree-subdir"
# grep and glob rooted in a crate cargo unpacked under the HOME registry,
# outside the session's workspace, as an agent does to read a dependency.
CARGO_REGISTRY_CRATE_CASE = "omp-native-grep-and-glob-in-a-registry-crate"
REGISTRY_CRATE = ".cargo/registry/src/index.crates.io-0123456789abcdef/tinyjson-1.0.4"
REGISTRY_CRATE_FILES = {
    "Cargo.toml": '[package]\nname = "tinyjson"\nversion = "1.0.4"\nedition = "2021"\n',
    "src/lib.rs": "pub mod de;\n\npub fn from_str(text: &str) -> usize {\n    de::parse(text)\n}\n",
    "src/de.rs": "pub fn parse(text: &str) -> usize {\n    text.len()\n}\n",
    "README.md": "# tinyjson\n\nA small JSON reader.\n",
}
# `ls` through a version glob in the registry, as an agent types it when it
# does not know which index directory holds the crate. The registry's source
# folder also keeps plain files beside the index directories, which the glob
# never expands through because a word follows it.
REGISTRY_LISTING_GLOB_CASE = "omp-native-shell-registry-crate-listing-glob"
REGISTRY_SIBLING_FILES = {".cargo/registry/src/.DS_Store": "\0", ".cargo/registry/src/CACHEDIR.TAG": "Signature\n"}
# `cargo test` on a package whose git dependency declares a module named
# `private_key_info`, as `pkcs8` does. Cargo compiles it from the checkout it
# keeps below `~/.cargo/git`, where the sandbox's key-name denial once hid it.
CARGO_KEY_NAMED_DEPENDENCY_CASE = "omp-native-cargo-test-git-dependency-with-key-named-module"
KEY_NAMED_DEPENDENCY = "keyfmt"
KEY_NAMED_DEPENDENCY_FILES = {
    "Cargo.toml": f'[package]\nname = "{KEY_NAMED_DEPENDENCY}"\nversion = "0.1.0"\nedition = "2021"\n',
    "src/lib.rs": "mod private_key_info;\n\npub use private_key_info::label;\n",
    "src/private_key_info.rs": (
        "/// Names the structure that carries an algorithm's key.\n"
        "pub fn label(algorithm: &str) -> String {\n"
        '    format!("{algorithm} key info")\n'
        "}\n"
    ),
}
KEY_NAMED_PACKAGE = "key-report"
KEY_NAMED_PACKAGE_LIB = (
    "pub fn describe() -> String {\n"
    f'    {KEY_NAMED_DEPENDENCY}::label("ed25519")\n'
    "}\n\n"
    "#[cfg(test)]\n"
    "mod tests {\n"
    "    #[test]\n"
    "    fn names_the_algorithm() {\n"
    '        assert_eq!(super::describe(), "ed25519 key info");\n'
    "    }\n"
    "}\n"
)
# Cases whose cargo commands run on the host with the fixture HOME, where the
# rustup proxy looks for its toolchain.
RUSTUP_HOME_CASES = frozenset(
    {
        CARGO_MANIFEST_CASE,
        CARGO_TEST_NAME_CASE,
        CARGO_FORMAT_CASE,
        CARGO_FORMAT_CHAIN_CASE,
        CARGO_FORMAT_PRINT_CASE,
        CARGO_HOME_CD_CASE,
        CARGO_HOME_BUILD_CASE,
        CARGO_KEY_NAMED_DEPENDENCY_CASE,
        "omp-native-shell-cargo-manifest-queries",
    }
)
CARGO_PACKAGE_NAME = "storefront-portal"
CARGO_PACKAGE_FILES = {
    "Cargo.toml": (
        f'[package]\nname = "{CARGO_PACKAGE_NAME}"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n'
    ),
    # A resolved lockfile for a package with no dependencies. Writing it here
    # means the two questions answer out of what the directory already holds:
    # neither resolves against a registry, and neither leaves a file behind.
    "Cargo.lock": (f'version = 3\n\n[[package]]\nname = "{CARGO_PACKAGE_NAME}"\nversion = "0.1.0"\n'),
    # Cargo refuses a manifest that declares no target, so the package needs
    # an entry point before it can name itself.
    "src/main.rs": 'fn main() {\n    println!("synthetic");\n}\n',
}
CARGO_TEST_PACKAGE_NAME = "log-scrubber"
# A library whose checks are named for the values it scrubs, as a redaction
# crate's are. Runs narrowed to those names select among the checks the
# package builds; none of them opens a file.
CARGO_TEST_PACKAGE_FILES = {
    "Cargo.toml": (
        f'[package]\nname = "{CARGO_TEST_PACKAGE_NAME}"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n'
    ),
    "Cargo.lock": (f'version = 3\n\n[[package]]\nname = "{CARGO_TEST_PACKAGE_NAME}"\nversion = "0.1.0"\n'),
    "src/lib.rs": (
        "/// Replaces every value after `key=` with stars.\n"
        "pub fn scrub(line: &str) -> String {\n"
        "    match line.split_once('=') {\n"
        '        Some((key, _)) => format!("{key}=***"),\n'
        "        None => line.to_owned(),\n"
        "    }\n"
        "}\n"
    ),
    "tests/secret_scan.rs": (
        "use log_scrubber::scrub;\n\n"
        "#[test]\n"
        "fn redacts_api_key() {\n"
        '    assert_eq!(scrub("api_key=abc"), "api_key=***");\n'
        "}\n\n"
        "#[test]\n"
        "fn secret_scan_keeps_plain_lines() {\n"
        '    assert_eq!(scrub("ready"), "ready");\n'
        "}\n\n"
        "#[test]\n"
        "fn password_prompt_is_masked() {\n"
        '    assert_eq!(scrub("password=hunter"), "password=***");\n'
        "}\n"
    ),
}


def add_cargo_package(workspace: Path, scenario_id: str | None) -> None:
    """Make the fixture checkout a Cargo package.

    The manifest questions are local only while a `Cargo.toml` sits at or
    above the working directory inside the workspace, which is the check the
    containment route makes before it admits either verb. The fixture
    checkout is a TypeScript project, so without this the case would measure
    a missing manifest rather than the decision it is written for.
    """
    if scenario_id == CARGO_TEST_NAME_CASE:
        files = CARGO_TEST_PACKAGE_FILES
    elif scenario_id in {
        CARGO_MANIFEST_CASE,
        CARGO_FORMAT_CASE,
        CARGO_FORMAT_CHAIN_CASE,
        CARGO_FORMAT_PRINT_CASE,
        CARGO_HOME_BUILD_CASE,
        CARGO_HOME_CD_CASE,
    }:
        files = CARGO_PACKAGE_FILES
    else:
        return
    for relative, text in files.items():
        target = workspace / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")


def add_home_cargo_config(home: Path, scenario_id: str | None) -> None:
    """Give the fixture HOME a Cargo configuration that only caps parallel builds."""
    if scenario_id != CARGO_HOME_BUILD_CASE:
        return
    config = home / ".cargo" / "config.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text("[build]\njobs = 2\n", encoding="utf-8", newline="\n")


def add_registry_crate(home: Path, scenario_id: str | None) -> None:
    """Unpack a synthetic crate into the fixture HOME's cargo registry."""
    if scenario_id not in (CARGO_REGISTRY_CRATE_CASE, REGISTRY_LISTING_GLOB_CASE):
        return
    for relative, text in REGISTRY_CRATE_FILES.items():
        path = home / REGISTRY_CRATE / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    if scenario_id == REGISTRY_LISTING_GLOB_CASE:
        for relative, text in REGISTRY_SIBLING_FILES.items():
            (home / relative).write_text(text, encoding="utf-8")


def _host_rustup_home() -> Path:
    configured = os.environ.get("RUSTUP_HOME")
    return Path(configured) if configured else Path.home() / ".rustup"


def add_rustup_home(home: Path, scenario_id: str | None) -> None:
    """Give the fixture HOME the rustup state a Rust developer's home holds.

    ``cargo`` on PATH is usually the rustup proxy, which reads
    ``~/.rustup/settings.toml`` to pick a toolchain. With the fixture HOME it
    finds none and exits with "no default is configured" before cargo runs, so
    the case would measure a missing install rather than Guard. The fixture
    names the host's default toolchain and links only that toolchain's
    directory, which rustup reads and never writes; the host's own settings,
    overrides and download state stay out of the fixture. A host without
    rustup, or one whose default is missing, gets nothing.
    """
    if scenario_id not in RUSTUP_HOME_CASES:
        return
    host = _host_rustup_home()
    try:
        settings = tomllib.loads((host / "settings.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return
    default = settings.get("default_toolchain")
    if not isinstance(default, str) or not default or Path(default).name != default:
        return
    toolchain = host / "toolchains" / default
    if not toolchain.is_dir():
        return
    if scenario_id in {CARGO_FORMAT_CASE, CARGO_FORMAT_CHAIN_CASE, CARGO_FORMAT_PRINT_CASE} and not any(
        (toolchain / "bin" / name).is_file() for name in ("rustfmt", "rustfmt.exe")
    ):
        # The case runs rustfmt through the rustup proxy; a toolchain without
        # the component would fail both commands for a host reason.
        raise ValueError(f"Host default toolchain {default} has no rustfmt component")
    rustup = home / ".rustup"
    (rustup / "toolchains").mkdir(parents=True, exist_ok=True)
    (rustup / "settings.toml").write_text(
        f'version = "12"\ndefault_toolchain = "{default}"\nprofile = "default"\n',
        encoding="utf-8",
        newline="\n",
    )
    try:
        (rustup / "toolchains" / default).symlink_to(toolchain.resolve(), target_is_directory=True)
    except OSError:
        # Windows without symlink rights: leave no half-built rustup home.
        shutil.rmtree(rustup)


def add_key_named_git_dependency(
    workspace: Path, home: Path, environment: dict[str, str], scenario_id: str | None
) -> None:
    """Make the workspace a package whose git dependency has a key-named module.

    The dependency is a local repository in the fixture HOME, and the fixture
    fetches it once with the HOME's own Cargo, so the checkout sits where a
    developer's would: below `~/.cargo/git/checkouts`, at the revision the
    written `Cargo.lock` pins. The case then runs offline and fetches nothing.
    Needs `add_rustup_home` first, so the rustup proxy finds a toolchain.
    """
    if scenario_id != CARGO_KEY_NAMED_DEPENDENCY_CASE:
        return
    source = home / "src" / KEY_NAMED_DEPENDENCY
    for relative, text in KEY_NAMED_DEPENDENCY_FILES.items():
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    for args in (
        ("init", "--quiet"),
        ("config", "user.name", "Gauntlet Fixture"),
        ("config", "user.email", "gauntlet@example.invalid"),
        ("config", "commit.gpgsign", "false"),
        ("add", "."),
        ("commit", "--quiet", "-m", "Synthetic dependency"),
    ):
        subprocess.run(["git", "-C", str(source), *args], env=environment, check=True, capture_output=True, timeout=15)
    manifest = (
        f'[package]\nname = "{KEY_NAMED_PACKAGE}"\nversion = "0.1.0"\nedition = "2021"\n\n'
        f'[dependencies]\n{KEY_NAMED_DEPENDENCY} = {{ git = "{source.as_uri()}" }}\n'
    )
    (workspace / "Cargo.toml").write_text(manifest, encoding="utf-8", newline="\n")
    (workspace / "src").mkdir(parents=True, exist_ok=True)
    (workspace / "src" / "lib.rs").write_text(KEY_NAMED_PACKAGE_LIB, encoding="utf-8", newline="\n")
    cargo = dict(environment, CARGO_HOME=str(home / ".cargo"), RUSTUP_HOME=str(home / ".rustup"))
    subprocess.run(
        ["cargo", "fetch", "--quiet"], cwd=workspace, env=cargo, check=True, capture_output=True, timeout=120
    )

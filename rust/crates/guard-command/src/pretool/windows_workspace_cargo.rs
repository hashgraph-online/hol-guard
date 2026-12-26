//! The `cargo build|check|test` step of a Windows workspace command list.
//!
//! The sink runs the crate's own toolchain on a private copy of the root,
//! with no network, a private home and a private target folder, so the step
//! stays inside the workspace. What the sandbox cannot answer for stays with
//! the review: a crate that needs a registry or Git source, a `.cargo`
//! configuration or toolchain file that changes what cargo runs, and every
//! option that moves cargo's configuration, manifest or output.
use super::{plain, Action, Chain, Program};
use std::path::{Component, Path};

/// The verbs that compile or test the crate in place.
const BUILD_VERBS: &[&str] = &["build", "b", "check", "c"];
const TEST_VERBS: &[&str] = &["test", "t"];
/// Options in front of the verb that only say how cargo reports or how
/// strictly it treats the lockfile and the network.
const GLOBAL_FLAGS: &[&str] = &[
    "-q",
    "--quiet",
    "-v",
    "-vv",
    "--verbose",
    "--locked",
    "--offline",
    "--frozen",
];
/// Options of the verb that take no value.
const FLAGS: &[&str] = &[
    "-q",
    "--quiet",
    "-v",
    "-vv",
    "--verbose",
    "--locked",
    "--offline",
    "--frozen",
    "-r",
    "--release",
    "--lib",
    "--bins",
    "--examples",
    "--tests",
    "--benches",
    "--all-targets",
    "--doc",
    "--no-run",
    "--no-fail-fast",
    "--workspace",
    "--all",
    "--all-features",
    "--no-default-features",
    "--keep-going",
    "--ignore-rust-version",
];
/// Options of the verb that name one target, package or feature.
const NAMED: &[&str] = &[
    "--test",
    "--bin",
    "--example",
    "--bench",
    "-p",
    "--package",
    "--exclude",
    "-F",
    "--features",
];
const MAX_LOCKFILE_BYTES: u64 = 4 * 1024 * 1024;

/// The cargo program and its arguments for `cargo [+toolchain] <words>`, when
/// the words are a local build, check or test of a crate the workspace holds.
pub(super) fn program<'a>(
    words: &'a [&'a str],
    current: &Path,
    root: &Path,
) -> Option<(Program, &'a [&'a str])> {
    let (toolchain, arguments) = match words.split_first() {
        Some((first, tail)) if first.starts_with('+') => {
            (Some(toolchain_name(&first[1..])?.to_owned()), tail)
        }
        _ => (None, words),
    };
    arguments_admitted(arguments)?;
    workspace_admitted(arguments, current, root)?;
    Some((Program::Cargo { toolchain }, arguments))
}

/// Whether the sandbox can run a compiler on this machine. Cargo and Go start
/// theirs with the null device as its input, and Windows Server 2025 does not
/// let a low-privilege container open that device.
pub fn builds_start_in_the_sandbox() -> bool {
    #[cfg(windows)]
    {
        guard_runtime_windows_process::low_privilege_container_opens_null_device()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Whether `chain` holds a Cargo or Go step this machine's sandbox cannot run.
/// Such a list keeps the review it has outside the sandbox.
pub(in crate::pretool) fn has_unstartable_build(chain: &Chain) -> bool {
    chain.steps.iter().any(|step| {
        matches!(&step.action, Action::Run(run)
            if matches!(run.program, Program::Cargo { .. } | Program::Go))
    }) && !builds_start_in_the_sandbox()
}

fn toolchain_name(name: &str) -> Option<&str> {
    (!name.is_empty()
        && name.len() <= 80
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)))
    .then_some(name)
}

/// Whether the words are `[global options] <verb> [options] [-- test args]`
/// made only of options this step reads.
pub fn arguments_admitted(arguments: &[&str]) -> Option<()> {
    let mut words = arguments.iter().copied();
    let verb = loop {
        let word = words.next()?;
        if word == "--color" {
            color(words.next()?)?;
            continue;
        }
        if let Some(value) = word.strip_prefix("--color=") {
            color(value)?;
            continue;
        }
        if word.starts_with('-') {
            GLOBAL_FLAGS.contains(&word).then_some(())?;
            continue;
        }
        break word;
    };
    let test = if TEST_VERBS.contains(&verb) {
        true
    } else if BUILD_VERBS.contains(&verb) {
        false
    } else {
        return None;
    };
    while let Some(word) = words.next() {
        if word == "--" {
            // The harness reads what follows; for a build it would be a
            // rustc flag.
            return test.then_some(());
        }
        if word == "--manifest-path" {
            relative_manifest(words.next()?)?;
            continue;
        }
        if let Some(value) = word.strip_prefix("--manifest-path=") {
            relative_manifest(value)?;
            continue;
        }
        if word == "--color" {
            color(words.next()?)?;
            continue;
        }
        if let Some(value) = word.strip_prefix("--color=") {
            color(value)?;
            continue;
        }
        if word == "-j" || word == "--jobs" {
            jobs(words.next()?)?;
            continue;
        }
        if let Some(value) = word.strip_prefix("--jobs=") {
            jobs(value)?;
            continue;
        }
        if NAMED.contains(&word) {
            name(words.next()?)?;
            continue;
        }
        if let Some((option, value)) = word.split_once('=') {
            if option.starts_with("--") && NAMED.contains(&option) {
                name(value)?;
                continue;
            }
            return None;
        }
        if word.starts_with('-') {
            FLAGS.contains(&word).then_some(())?;
            continue;
        }
        // A test name filter is the only bare word cargo reads.
        if !test || name(word).is_none() {
            return None;
        }
    }
    Some(())
}

fn color(value: &str) -> Option<()> {
    matches!(value, "auto" | "always" | "never").then_some(())
}

fn jobs(value: &str) -> Option<()> {
    (!value.is_empty() && value.len() <= 3 && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then_some(())
}

/// A target, package, feature list or test filter: plain words, never an
/// option and never a path.
fn name(value: &str) -> Option<()> {
    (plain(value)
        && !value.starts_with('-')
        && !value.contains(['/', ':', '%', '@'])
        && !value.starts_with('.'))
    .then_some(())
}

/// A manifest named relative to the run's directory, without a drive, root or
/// parent step, that ends in `Cargo.toml`.
fn relative_manifest(value: &str) -> Option<()> {
    let path = Path::new(value);
    (plain(value)
        && !value.contains([':', '%', '@'])
        && path.file_name().is_some_and(|name| name == "Cargo.toml")
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir)))
    .then_some(())
}

/// The manifest the step builds: the one `--manifest-path` names, or the
/// nearest `Cargo.toml` from `current` up to `root`.
fn manifest_directory(
    arguments: &[&str],
    current: &Path,
    root: &Path,
) -> Option<std::path::PathBuf> {
    // What follows `--` belongs to the test harness, not to cargo.
    let options = arguments
        .split(|word| *word == "--")
        .next()
        .unwrap_or(arguments);
    let named = options.iter().enumerate().find_map(|(index, word)| {
        if *word == "--manifest-path" {
            options.get(index + 1).copied()
        } else {
            word.strip_prefix("--manifest-path=")
        }
    });
    let root = root.canonicalize().ok()?;
    if let Some(manifest) = named {
        let manifest = current.join(manifest).canonicalize().ok()?;
        return (manifest.is_file() && manifest.starts_with(&root))
            .then(|| manifest.parent().map(Path::to_path_buf))
            .flatten();
    }
    let mut probe = current.canonicalize().ok()?;
    loop {
        if !probe.starts_with(&root) {
            return None;
        }
        if probe.join("Cargo.toml").is_file() {
            return Some(probe);
        }
        if probe == root {
            return None;
        }
        probe = probe.parent()?.to_path_buf();
    }
}

/// Whether the crate the step builds needs nothing the sandbox lacks: a
/// lockfile naming no registry or Git source, manifests naming only path
/// dependencies inside the root, and nothing in `.cargo` or
/// `rust-toolchain` that changes which cargo or compiler runs.
pub fn workspace_admitted(arguments: &[&str], current: &Path, root: &Path) -> Option<()> {
    let root = root.canonicalize().ok()?;
    let manifest = manifest_directory(arguments, current, &root)?;
    let start = current.canonicalize().ok()?;
    for base in [manifest.as_path(), start.as_path()] {
        let mut probe = base.to_path_buf();
        loop {
            if !probe.starts_with(&root) {
                return None;
            }
            if ["config", "config.toml"]
                .iter()
                .any(|name| probe.join(".cargo").join(name).exists())
                || ["rust-toolchain", "rust-toolchain.toml"]
                    .iter()
                    .any(|name| probe.join(name).exists())
                || probe.join(".cargo").is_file()
            {
                return None;
            }
            if probe == root {
                break;
            }
            probe = probe.parent()?.to_path_buf();
        }
    }
    let locks = manifest::lockfiles(&manifest, &root)?;
    if locks.is_empty() {
        return None;
    }
    for lock in &locks {
        lockfile_is_local(lock)?;
    }
    manifest::dependencies_are_local(&manifest, &root)
}

/// A lockfile that names no package from a registry or Git, so nothing has to
/// be downloaded for the build.
fn lockfile_is_local(lock: &Path) -> Option<()> {
    let metadata = std::fs::symlink_metadata(lock).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_LOCKFILE_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(lock).ok()?;
    text.lines()
        .map(str::trim_start)
        .all(|line| !line.starts_with("source") && !line.starts_with("[[patch"))
        .then_some(())
}

#[path = "windows_workspace_cargo_manifest.rs"]
mod manifest;

#[cfg(test)]
#[path = "windows_workspace_cargo_tests.rs"]
mod tests;

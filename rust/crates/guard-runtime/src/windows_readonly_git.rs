//! The repository state an inline Python run reads through Git.
//!
//! The read-only snapshot never copies `.git`, so `git status` started from
//! inline Python had no repository to read. A run whose code names Git gets
//! the part of `.git` that describes the repository's state: `HEAD`, the
//! index, refs, and the exclude and attributes files. The object store is not
//! copied: it holds the contents of every committed and staged file, including
//! files the snapshot withholds such as `.env`. In its place the copy gets a
//! pack of the current commit and its trees, which name files and their
//! hashes but hold no contents. The live
//! configuration is never copied, because it can carry credentials, remote
//! URLs, helpers and programs Git would start (`core.fsmonitor`,
//! `core.sshCommand`). In its place the copy gets a configuration holding only
//! the settings that change how Git reads the working tree, with the values
//! the user's Git uses for this repository.
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Settings that decide how Git compares the working tree with the index and
/// how it lays out the repository. None of them names a program, a path or a
/// remote.
const READ_SETTINGS: &str = "^(core\\.(repositoryformatversion|bare|filemode|ignorecase|symlinks|autocrlf|eol|safecrlf|precomposeunicode|checkstat|trustctime|quotepath|longpaths)|extensions\\.(objectformat|refstorage))$";

/// The longest setting value copied; every admitted value is a word or number.
const MAX_VALUE: usize = 16;

/// Whether the inline code mentions Git at all. Copying the repository costs
/// time on every run, so a run that never starts Git does not pay for it.
pub(super) fn reads_git(arguments: &[OsString]) -> bool {
    arguments.iter().any(|argument| {
        argument
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains("git")
    })
}

/// The `.git`-relative paths copied into the snapshot.
pub(super) fn kept(relative: &Path) -> bool {
    let parts: Vec<String> = relative
        .components()
        .map(|part| part.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    match parts
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["head" | "index" | "packed-refs" | "shallow"] => true,
        // A split index keeps most entries in a shared file beside `index`.
        [name] if name.starts_with("sharedindex.") => true,
        ["refs" | "reftable", ..] => true,
        ["info"] => true,
        ["info", "exclude" | "attributes" | "sparse-checkout"] => true,
        _ => false,
    }
}

/// The configuration written into the copy: the admitted settings as `git`
/// reads them for `workspace`, from every scope. When Git cannot answer, the
/// copy gets Git's defaults.
pub(super) fn configuration(git: &Path, workspace: &Path) -> Vec<u8> {
    let mut command = git_command(git, workspace);
    command.args(["config", "--get-regexp", READ_SETTINGS]);
    let listing = bounded_output(command, &[], MAX_LISTING_BYTES)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    written(&listing)
}

/// `git config --get-regexp` output as a configuration file. A later line for
/// a key replaces an earlier one, as the later scope wins in Git. A key or
/// value outside the admitted shapes is dropped.
pub(super) fn written(listing: &str) -> Vec<u8> {
    let pattern = regex::Regex::new(READ_SETTINGS).expect("read settings pattern");
    let mut settings: Vec<(String, String, String)> = Vec::new();
    for line in listing.lines() {
        // A setting written without `=` is a boolean set to true, and Git
        // lists it as the key alone.
        let (key, value) = line.split_once(' ').unwrap_or((line, "true"));
        let key = key.to_ascii_lowercase();
        if !pattern.is_match(&key)
            || value.is_empty()
            || value.len() > MAX_VALUE
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            continue;
        }
        let Some((section, _)) = key.split_once('.') else {
            continue;
        };
        settings.retain(|(_, existing, _)| *existing != key);
        settings.push((section.to_owned(), key.clone(), value.to_owned()));
    }
    // Finding a renamed file compares contents, which the copy does not
    // hold, so the copy reports a rename as a deletion and an addition.
    let mut text = String::from("[status]\n\trenames = false\n[diff]\n\trenames = false\n");
    for section in ["core", "extensions"] {
        let entries: Vec<_> = settings
            .iter()
            .filter(|(owner, _, _)| owner == section)
            .collect();
        if entries.is_empty() {
            continue;
        }
        text.push_str(&format!("[{section}]\n"));
        for (_, key, value) in entries {
            let name = &key[section.len() + 1..];
            text.push_str(&format!("\t{name} = {value}\n"));
        }
    }
    text.into_bytes()
}

#[cfg(test)]
#[path = "windows_readonly_git_tests.rs"]
mod tests;

/// How long each Git command started to prepare the copy may run.
const GIT_DEADLINE: Duration = Duration::from_secs(5);

/// The most output read from a listing.
const MAX_LISTING_BYTES: usize = 1024 * 1024;

/// Git started for the copy, with the repository's own monitor and the
/// system configuration left out, and nothing on the terminal.
fn git_command(git: &Path, workspace: &Path) -> Command {
    let mut command = Command::new(git);
    command
        .arg("-C")
        .arg(workspace)
        .args(["-c", "core.fsmonitor=false"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_COMMON_DIR")
        .stderr(Stdio::null());
    command
}

#[cfg(test)]
#[test]
fn preparation_git_removes_inherited_repository_locations() {
    let command = git_command(Path::new("git"), Path::new("."));
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
    ] {
        assert!(
            command
                .get_envs()
                .any(|(name, value)| name == std::ffi::OsStr::new(key) && value.is_none()),
            "repository location must be removed: {key}"
        );
    }
    assert!(
        command.get_envs().any(
            |(name, value)| name == std::ffi::OsStr::new("GIT_NO_LAZY_FETCH")
                && value == Some(std::ffi::OsStr::new("1"))
        ),
        "preparation Git must never fetch missing objects"
    );
}

/// The output of `command` fed `input`, when it succeeds within
/// `GIT_DEADLINE` and writes at most `limit` bytes. A slow or stuck Git is
/// stopped, so preparing the copy never holds the run up for long.
fn bounded_output(mut command: Command, input: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.take(limit as u64 + 1).read_to_end(&mut bytes);
        bytes
    });
    let deadline = Instant::now() + GIT_DEADLINE;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let _ = writer.join();
    let bytes = reader.join().ok()?;
    (status?.success() && bytes.len() <= limit).then_some(bytes)
}

/// The files written into the copy's `.git` in place of the object store: a
/// pack of the current commit and its trees and the pack's index, at most
/// `limit` bytes together. An empty list for a repository with no commit
/// yet. `None` when Git cannot build them in time, and the run then gets no
/// repository at all.
///
/// A commit and its trees name files and the hash of each, never their
/// contents, and that is all `git status` reads from the object store: it
/// compares those hashes with the index and the index with the working tree.
pub(super) fn history_without_contents(
    git: &Path,
    workspace: &Path,
    limit: usize,
) -> Option<Vec<(PathBuf, Vec<u8>)>> {
    let mut command = git_command(git, workspace);
    command.args(["rev-parse", "--verify", "-q", "HEAD"]);
    if bounded_output(command, &[], MAX_LISTING_BYTES).is_none() {
        return Some(Vec::new());
    }
    let mut command = git_command(git, workspace);
    command.args([
        "rev-list",
        "--objects",
        "--no-object-names",
        "--filter=blob:none",
        "--max-count=1",
        "HEAD",
    ]);
    let objects = bounded_output(command, &[], MAX_LISTING_BYTES)?;
    let mut command = git_command(git, workspace);
    command.args(["pack-objects", "--stdout", "-q"]);
    let pack = bounded_output(command, &objects, limit)?;
    let directory = tempfile::tempdir().ok()?;
    let pack_path = directory.path().join("history.pack");
    fs::write(&pack_path, &pack).ok()?;
    let mut command = git_command(git, workspace);
    command.arg("index-pack").arg(&pack_path);
    let printed = bounded_output(command, &[], 256)?;
    let name = String::from_utf8(printed).ok()?;
    let name = name.split_whitespace().last()?.to_owned();
    if !matches!(name.len(), 40 | 64) || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let index = fs::read(directory.path().join("history.idx")).ok()?;
    if pack.len() + index.len() > limit {
        return None;
    }
    let folder = Path::new("objects").join("pack");
    Some(vec![
        (folder.join(format!("pack-{name}.pack")), pack),
        (folder.join(format!("pack-{name}.idx")), index),
    ])
}

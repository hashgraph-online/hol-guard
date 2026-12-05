//! The repository state an inline Python run reads through Git.
//!
//! The read-only snapshot never copies `.git`, so `git status` started from
//! inline Python had no repository to read. A run whose code names Git gets
//! the part of `.git` that describes the repository's state: `HEAD`, the
//! index, refs and objects, and the exclude and attributes files. The live
//! configuration is never copied, because it can carry credentials, remote
//! URLs, helpers and programs Git would start (`core.fsmonitor`,
//! `core.sshCommand`). In its place the copy gets a configuration holding only
//! the settings that change how Git reads the working tree, with the values
//! the user's Git uses for this repository.
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};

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
        ["refs" | "reftable", ..] => true,
        // Alternates name object folders outside the repository, which the
        // container cannot read.
        ["objects", "info", "alternates" | "http-alternates"] => false,
        ["objects", ..] => true,
        ["info"] => true,
        ["info", "exclude" | "attributes" | "sparse-checkout"] => true,
        _ => false,
    }
}

/// The configuration written into the copy: the admitted settings as `git`
/// reads them for `workspace`, from every scope. When Git cannot answer, the
/// copy gets Git's defaults.
pub(super) fn configuration(git: &Path, workspace: &Path) -> Vec<u8> {
    let listing = Command::new(git)
        .arg("-C")
        .arg(workspace)
        .args(["config", "--get-regexp", READ_SETTINGS])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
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
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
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
    let mut text = String::new();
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

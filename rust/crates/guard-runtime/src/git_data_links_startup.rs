//! Repositories a run left behind that would start a program: each holds a
//! hook, or a setting that is not known to be harmless.

use std::collections::HashSet;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::quarantine::Quarantine;
use super::record::Record;
use super::walk::{self, unreadable, Budget};
use super::Unchecked;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Move out every repository that was not there before the run and would start
/// a program. One without hooks or such settings is the run's own work.
pub(super) fn take_new_repositories(
    roots: &[PathBuf],
    written: &Record,
    budget: &mut Budget,
    quarantine: &mut Quarantine,
) -> Result<(), Unchecked> {
    let known: HashSet<(u64, u64)> = written
        .folders
        .iter()
        .map(|folder| (folder.dev, folder.ino))
        .collect();
    // Again after one was moved, since it may have been in front of another.
    let mut again = true;
    while again {
        again = false;
        for root in roots {
            for folder in walk::git_folders(root, budget, true)? {
                // Also opens again what the run closed to its owner.
                let Some(found) = walk::links(&folder, budget, true)? else {
                    continue;
                };
                if !known.contains(&(found.dev, found.ino)) && starts_a_program(&folder, budget)? {
                    again |= quarantine.take_repository(&folder)?;
                }
            }
        }
    }
    Ok(())
}

/// Whether Git, used in `folder` or in a repository inside it, could start a
/// program that the folder names. What cannot be judged counts.
pub(super) fn starts_a_program(folder: &Path, budget: &mut Budget) -> Result<bool, Unchecked> {
    let mut pending = vec![folder.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let mut entries: Vec<(Vec<u8>, PathBuf, bool)> = Vec::new();
        for entry in std::fs::read_dir(&directory).map_err(|_| unreadable(&directory))? {
            budget.spend()?;
            let entry = entry.map_err(|_| unreadable(&directory))?;
            let kind = entry.file_type().map_err(|_| unreadable(&entry.path()))?;
            let name = entry.file_name().as_bytes().to_ascii_lowercase();
            entries.push((name, entry.path(), kind.is_dir()));
        }
        // Branches and tags are files too, and may have any of these names.
        let repository = directory == folder
            || entries.iter().any(|(name, path, _)| {
                name == b"head" && guard_command::restricted_pytest::is_git_folder_head(path)
            });
        for (name, path, is_directory) in entries {
            if repository && names_a_program(&name, &path, is_directory) {
                return Ok(true);
            }
            if is_directory {
                pending.push(path);
            }
        }
    }
    Ok(false)
}

fn names_a_program(name: &[u8], path: &Path, is_directory: bool) -> bool {
    match name {
        b"hooks" => {
            !is_directory
                || !std::fs::read_dir(path).is_ok_and(|mut hooks| {
                    hooks.all(|hook| {
                        hook.is_ok_and(|hook| hook.file_name().as_bytes().ends_with(b".sample"))
                    })
                })
        }
        b"config" | b"config.worktree" => !text(path).is_some_and(|text| harmless(&text)),
        // Git's own linked worktrees lead back to their repository.
        b"commondir" => text(path).as_deref().map(str::trim_end) != Some("../.."),
        _ => false,
    }
}

/// The text of a small regular file, reached through no link.
fn text(path: &Path) -> Option<String> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// Whether every line of a Git configuration is one Git or an ordinary test
/// writes and none can name a program. Anything else is not harmless.
fn harmless(text: &str) -> bool {
    let mut section = String::new();
    text.split('\n').all(|line| {
        let line = line.trim_matches([' ', '\t', '\r']);
        if line.is_empty() || line.starts_with(['#', ';']) {
            return true;
        }
        if line.ends_with('\\') || line.chars().any(|c| c.is_control() && c != '\t') {
            return false;
        }
        if let Some(header) = line.strip_prefix('[') {
            let Some(header) = header.strip_suffix(']') else {
                return false;
            };
            section = header
                .split(' ')
                .next()
                .unwrap_or(header)
                .to_ascii_lowercase();
            // A header that closed earlier has a setting after it.
            return !header.contains(']');
        }
        let (key, value) = line.split_once('=').unwrap_or((line, "true"));
        harmless_setting(
            &section,
            &key.trim().to_ascii_lowercase(),
            value.trim().trim_matches('"'),
        )
    })
}

fn harmless_setting(section: &str, key: &str, value: &str) -> bool {
    let off = || ["false", "no", "off", "0"].contains(&value.to_ascii_lowercase().as_str());
    match (section, key) {
        (
            "core",
            "repositoryformatversion"
            | "filemode"
            | "bare"
            | "logallrefupdates"
            | "ignorecase"
            | "precomposeunicode"
            | "symlinks"
            | "autocrlf"
            | "eol"
            | "safecrlf"
            | "quotepath"
            | "longpaths"
            | "worktree",
        )
        | ("user", "name" | "email")
        | ("init", "defaultbranch")
        | ("extensions", "objectformat" | "refstorage" | "worktreeconfig")
        | ("gc" | "maintenance", "auto")
        | ("branch", "remote" | "merge" | "rebase")
        | ("remote", "fetch")
        | ("submodule", "active")
        | ("receive", "denycurrentbranch")
        | ("pull", "rebase") => true,
        // `<helper>::<address>` names a program, however it is quoted.
        ("remote", "url" | "pushurl") | ("submodule", "url") => {
            !value.contains("::") && !value.contains(['"', '\\']) && !value.starts_with('-')
        }
        ("core", "fsmonitor") | ("commit" | "tag", "gpgsign") => off(),
        _ => false,
    }
}

#[cfg(test)]
#[path = "git_data_links_startup_tests.rs"]
mod tests;

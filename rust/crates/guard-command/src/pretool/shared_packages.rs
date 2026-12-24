//! Node packages the read-only profiles cannot open.
//!
//! pnpm and Bun install a package on Linux as hard links into one store all
//! projects share. The read-only profiles there open a file only when its name
//! is the one it has, since a second name may be a protected file's, so in such
//! a project every package is hidden and `pnpm test` ends before it starts.
//! The workspace sandbox looks for the protected files themselves and hides
//! those under each of their names, so it can read these packages. Such a call
//! is left to it, with the review it had where that sandbox does not take it.
use std::fs::{metadata, read_dir};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Profiles that load the project's packages under Node or Bun.
const LOADS_PACKAGES: [&str; 7] = [
    "native_node_eval_readonly_containment_required",
    "native_bun_eval_readonly_containment_required",
    "native_node_test_readonly_containment_required",
    "native_package_test_readonly_containment_required",
    "native_node_tool_readonly_containment_required",
    "native_node_build_output_containment_required",
    "native_vitest_readonly_containment_required",
];
/// A manager links every package or none, so a few of them answer for all.
/// The first ones may be the project's own, which no manager links.
const MAX_PACKAGES: usize = 64;
/// Folders above the command's own whose packages Node would find.
const MAX_FOLDERS: usize = 12;

/// Whether the profile `reason` names would find the packages of the project
/// `command` runs in, and be refused them.
pub(super) fn unreadable(reason: Option<&str>, command: Option<&str>, cwd: Option<&str>) -> bool {
    let (Some(reason), Some(cwd)) = (reason, cwd) else {
        return false;
    };
    if !LOADS_PACKAGES.contains(&reason) {
        return false;
    }
    let start = entered(command.unwrap_or_default(), Path::new(cwd));
    let mut left = MAX_PACKAGES;
    start
        .ancestors()
        .take(MAX_FOLDERS)
        .any(|folder| linked(&folder.join("node_modules"), &mut left))
}

/// The folder a leading `cd <folder> &&` moves to, else the session's own.
fn entered(command: &str, cwd: &Path) -> PathBuf {
    let moved = command
        .trim_start()
        .strip_prefix("cd ")
        .and_then(|rest| rest.split_once("&&"))
        .map(|(folder, _)| folder.trim().trim_matches(['"', '\'']))
        .map(|folder| cwd.join(folder))
        .filter(|folder| folder.is_dir());
    let folder = moved.unwrap_or_else(|| cwd.to_owned());
    folder.canonicalize().unwrap_or(folder)
}

/// Whether a package installed in `modules` has its manifest under a second
/// name. A scope folder holds packages of its own.
fn linked(modules: &Path, left: &mut usize) -> bool {
    let Ok(entries) = read_dir(modules) else {
        return false;
    };
    for entry in entries.flatten() {
        if *left == 0 {
            return false;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        if name.starts_with('@') {
            if linked(&entry.path(), left) {
                return true;
            }
            continue;
        }
        *left -= 1;
        // Follows the link a manager puts here for the package's own folder.
        if metadata(entry.path().join("package.json"))
            .is_ok_and(|found| found.is_file() && found.nlink() > 1)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[path = "shared_packages_tests.rs"]
mod tests;

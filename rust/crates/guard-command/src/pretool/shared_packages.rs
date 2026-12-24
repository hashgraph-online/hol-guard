//! Node packages the read-only profiles cannot open.
//!
//! pnpm and Bun install a package on Linux as hard links into one store all
//! projects share. The read-only profiles there open a file only when its name
//! is the one it has, since a second name may be a protected file's, so in such
//! a project every package is hidden and `pnpm test` ends before it starts.
//! The workspace sandbox looks for the protected files themselves and hides
//! those under each of their names, so it can read these packages. Such a call
//! is left to it, with the review it had where that sandbox does not take it.
use std::cell::Cell;
use std::collections::HashSet;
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
/// Where pnpm and Bun keep the packages a project installs, each in a
/// `node_modules` of its own. It answers for every member of a workspace.
const KEPT: [&str; 2] = [".pnpm", ".bun"];
/// A manager links every package or none, so a few entries answer for all.
/// The first ones may be the project's own, which no manager links. Every
/// entry read counts, so a crowded folder costs no more than another.
const MAX_ENTRIES: usize = 64;
/// Folders above one the command uses whose packages Node would find.
const MAX_ABOVE: usize = 12;
/// `node_modules` folders looked into for one command.
const MAX_FOLDERS: usize = 32;
/// Words of the command that are looked up as a path.
const MAX_WORDS: usize = 64;
/// Options that take a folder or a file, also behind a `=`.
const NAMES_PATH: [&str; 9] = [
    "--config",
    "--cwd",
    "--dir",
    "--filter",
    "--import",
    "--prefix",
    "--project",
    "--require",
    "--root",
];
/// Options that take a name, or a module's path. `--test-reporter web/lines.mjs`
/// asks for a file of the package `web`, `--test-reporter ./web/lines.mjs` for
/// one of the project's.
const NAMES_MODULE: [&str; 4] = ["--environment", "--pool", "--reporter", "--test-reporter"];
/// Options whose value is no path, whatever folder has its name: a mode, or
/// text to find in a test's name.
const NAMES_NO_PATH: [&str; 7] = [
    "--grep",
    "--mode",
    "--test-name-pattern",
    "--test-skip-pattern",
    "--testNamePattern",
    "-g",
    "-t",
];

/// Whether the profile `reason` names would find the packages of the project
/// `command` runs in, and be refused them.
pub(super) fn unreadable(reason: Option<&str>, command: Option<&str>, cwd: Option<&str>) -> bool {
    let (Some(reason), Some(cwd)) = (reason, cwd) else {
        return false;
    };
    if !LOADS_PACKAGES.contains(&reason) {
        return false;
    }
    let mut seen = HashSet::new();
    used(command.unwrap_or_default(), Path::new(cwd))
        .iter()
        .flat_map(|folder| folder.ancestors().take(MAX_ABOVE))
        .filter(|folder| seen.insert(folder.to_path_buf()))
        .take(MAX_FOLDERS)
        .any(|folder| linked(&folder.join("node_modules")))
}

/// The folder the command runs in, then those of the paths it names below the
/// session's own: `pnpm -C web test` runs in `web`, and Node looks for what
/// `web/test/one.mjs` imports from there up.
fn used(command: &str, cwd: &Path) -> Vec<PathBuf> {
    let own = entered(command, cwd);
    let session = cwd.canonicalize().unwrap_or_else(|_| cwd.to_owned());
    let words = crate::command_launcher_floors::shlex_split(command).unwrap_or_default();
    let named = words.iter().enumerate().take(MAX_WORDS);
    let named = named.filter_map(|(at, word)| {
        let before = at.checked_sub(1).map(|before| words[before].as_str());
        let word = path_in(before, word)?;
        let path = own.join(word).canonicalize();
        let path = path.or_else(|_| own.join(literal_folder(word)).canonicalize());
        let path = path.ok()?;
        let folder = if path.is_dir() {
            path
        } else {
            path.parent()?.to_owned()
        };
        folder.starts_with(&session).then_some(folder)
    });
    let named: Vec<PathBuf> = named.collect();
    std::iter::once(own).chain(named).collect()
}

/// The path `word` may name, given the word before it.
fn path_in<'a>(before: Option<&str>, word: &'a str) -> Option<&'a str> {
    let (option, path) = match word.split_once('=') {
        Some((option, path)) if option.starts_with('-') => {
            let known = NAMES_PATH.contains(&option) || NAMES_MODULE.contains(&option);
            (known.then_some(option)?, path)
        }
        // After another option this may be a path: it may take no value at all.
        _ => (before.unwrap_or_default(), word),
    };
    let is_path = match option {
        "--test-reporter" => path.starts_with(['.', '/']),
        // Vitest and Mocha look for a file of the project where no package has
        // the name.
        _ if NAMES_MODULE.contains(&option) => path.contains('/'),
        _ => !NAMES_NO_PATH.contains(&option),
    };
    is_path.then_some(path)
}

/// The folder the literal part of a pattern ends in, since no file has the
/// pattern's own name. A word without a pattern stays as it is.
fn literal_folder(word: &str) -> &str {
    match word.find(['*', '?', '[', '{']) {
        Some(at) => word[..at]
            .rsplit_once('/')
            .map_or(".", |(folder, _)| folder),
        None => word,
    }
}

/// The folder a leading `cd` moves to, else the session's own.
fn entered(command: &str, cwd: &Path) -> PathBuf {
    let moved = command
        .trim_start()
        .strip_prefix("cd")
        .filter(|rest| rest.starts_with([' ', '\t']))
        .and_then(|rest| crate::command_launcher_floors::shlex_split(first_step(rest)).ok())
        .and_then(|words| words.first().map(|folder| cwd.join(folder)))
        .filter(|folder| folder.is_dir());
    let folder = moved.unwrap_or_else(|| cwd.to_owned());
    folder.canonicalize().unwrap_or(folder)
}

/// `text` up to the first `&`, `;` or line break the shell reads as one.
fn first_step(text: &str) -> &str {
    let (mut quote, mut escaped) = (None, false);
    let end = text.find(|character| {
        if std::mem::take(&mut escaped) {
            return false;
        }
        match (quote, character) {
            (None | Some('"'), '\\') => escaped = true,
            (None, '"' | '\'') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            (None, '&' | ';' | '\n') => return true,
            _ => {}
        }
        false
    });
    &text[..end.unwrap_or(text.len())]
}

/// Whether a package installed in `modules` has its manifest under a second
/// name. `false` once the entries to read run out, which leaves the call to
/// the stricter profile.
fn linked(modules: &Path) -> bool {
    let left = Cell::new(MAX_ENTRIES);
    KEPT.iter().any(|kept| {
        entries(&modules.join(kept), &left)
            .any(|package| any_linked(&package.join("node_modules"), &left))
    }) || any_linked(modules, &left)
}

/// Whether one of the packages in `modules`, or in a scope folder there, is
/// linked. A scope folder holds packages only, so none is entered inside one.
fn any_linked(modules: &Path, left: &Cell<usize>) -> bool {
    entries(modules, left).any(|entry| {
        if starts_with(&entry, '@') {
            entries(&entry, left).any(|package| manifest_linked(&package))
        } else {
            manifest_linked(&entry)
        }
    })
}

/// Follows the link a manager puts here for the package's own folder.
fn manifest_linked(package: &Path) -> bool {
    metadata(package.join("package.json")).is_ok_and(|found| found.is_file() && found.nlink() > 1)
}

/// What `folder` holds besides hidden names. Each entry read, hidden or not,
/// takes one from `left`, and none is read after the last.
fn entries<'a>(folder: &Path, left: &'a Cell<usize>) -> impl Iterator<Item = PathBuf> + 'a {
    let found = read_dir(folder).into_iter().flatten();
    found
        .map_while(|entry| {
            left.set(left.get().checked_sub(1)?);
            Some(entry)
        })
        .flatten()
        .map(|entry| entry.path())
        .filter(|entry| !starts_with(entry, '.'))
}

fn starts_with(entry: &Path, mark: char) -> bool {
    entry
        .file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with(mark))
}

#[cfg(test)]
#[path = "shared_packages_tests.rs"]
mod tests;
